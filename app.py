import streamlit as st
import cv2
import numpy as np
from PIL import Image, ExifTags
import matplotlib.pyplot as plt
import pandas as pd
import math
import hashlib

st.set_page_config(page_title="Image Histogram & Compare Analyzer", layout="wide")

st.markdown("""
    <style>
        .block-container {
            padding-top: 2.5rem;
            padding-bottom: 1rem;
        }
        h1 {
            font-size: 1.6rem !important;
            margin-bottom: 0.2rem !important;
        }
        div[data-testid="stFileUploader"] section {
            padding: 0.4rem 0.8rem;
        }
    </style>
""", unsafe_allow_html=True)

def analyze_image(uploaded_file):
    raw_image = Image.open(uploaded_file)
        # Source, Edited & AI-Generated Metadata Detection
    exif_data = raw_image.getexif()
    metadata = {}
    if exif_data:
        for tag_id, value in exif_data.items():
            tag_name = ExifTags.TAGS.get(tag_id, tag_id)
            metadata[tag_name] = str(value)

    # PNG chunks aur raw file bytes mein AI/C2PA signatures check karein
    info_text = " ".join([f"{k} {v}" for k, v in raw_image.info.items()]).lower()
    exif_text = " ".join([f"{k} {v}" for k, v in metadata.items()]).lower()
    uploaded_file.seek(0)
    raw_header = uploaded_file.read(8192).decode("latin-1", errors="ignore").lower()
    uploaded_file.seek(0)
    
    combined_meta = f"{info_text} {exif_text} {raw_header}"

    make = metadata.get("Make", "")
    model = metadata.get("Model", "")
    software = metadata.get("Software", "")
    date_taken = metadata.get("DateTimeOriginal", metadata.get("DateTime", ""))

    ai_keywords = (
        "midjourney", "dall-e", "dall·e", "stable diffusion", "stablediffusion",
        "firefly", "generative", "ai generated", "trainedalgorithmicmedia",
        "c2pa", "imagen", "bing image creator", "leonardo.ai", "comfyui", "automatic1111"
    )
    edited_keywords = (
        "photoshop", "lightroom", "gimp", "snapseed", "picsart",
        "canva", "editor", "illustrator", "premiere", "affinity"
    )

    if any(k in combined_meta for k in ai_keywords):
        source_status = "🤖 AI Generated Image (Metadata/C2PA Signature Found)"
    elif any(k in software.lower() for k in edited_keywords) or any(k in info_text for k in edited_keywords):
        source_status = f"🎨 Edited Image ({software if software else 'Editing Software Detected'})"
    elif make or model:
        source_status = f"📷 Original Camera ({make} {model})".strip()
    elif "whatsapp" in uploaded_file.name.lower() or "screenshot" in uploaded_file.name.lower():
        source_status = "💬 Social Media / Screenshot (Metadata Stripped)"
    elif not metadata and not raw_image.info:
        source_status = "🌐 Downloaded / Web Image (No EXIF)"
    else:
        source_status = "ℹ️ Standard / Unspecified"

    


    width, height = raw_image.size
    img_format = raw_image.format if raw_image.format else uploaded_file.name.split('.')[-1].upper()
    color_mode = raw_image.mode
    
    file_size_bytes = uploaded_file.size
    if file_size_bytes >= 1024 * 1024:
        file_size_str = f"{file_size_bytes / (1024 * 1024):.2f} MB"
    else:
        file_size_str = f"{file_size_bytes / 1024:.2f} KB"
    
    total_pixels = width * height
    megapixels = total_pixels / 1_000_000
    divisor = math.gcd(width, height)
    aspect_ratio = f"{width // divisor}:{height // divisor}"
    orientation = "Landscape" if width > height else ("Portrait" if height > width else "Square")

    image = raw_image.convert("RGB")
    img_array = np.array(image)
    gray = cv2.cvtColor(img_array, cv2.COLOR_RGB2GRAY)

    avg_brightness = float(np.mean(gray))
    contrast = float(np.std(gray))
    sharpness = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    
    p5 = float(np.percentile(gray, 5))
    p95 = float(np.percentile(gray, 95))
    dynamic_range = p95 - p5

    underexposed_pct = float(np.sum(gray < 15) / total_pixels * 100)
    overexposed_pct = float(np.sum(gray > 240) / total_pixels * 100)

    res_score = min(megapixels / 8.0, 1.0) * 25
    sharp_score = min(sharpness / 500.0, 1.0) * 30
    contrast_score = min(contrast / 70.0, 1.0) * 25
    exposure_penalty = (underexposed_pct + overexposed_pct) * 0.4
    exposure_score = max(0.0, 20.0 - exposure_penalty)
    total_score = round(res_score + sharp_score + contrast_score + exposure_score, 1)

    # Forensic Tampering & Transfer Clues
    tamper_clues = list()
    date_orig = metadata.get("DateTimeOriginal", "")
    date_mod = metadata.get("DateTime", "")
    
    # Clue 1: Date Mismatch (Edit/Re-save proof)
    if date_orig and date_mod and date_orig != date_mod:
        tamper_clues.append(f"⚠️ Modified After Capture (Original: {date_orig} → Modified: {date_mod})")
    
    # Clue 2: Stripped Metadata on High-Res Photo
    if megapixels > 2.0 and len(metadata) == 0:
        tamper_clues.append("⚠️ Metadata Stripped / Deleted (High-res photo with 0 EXIF tags)")
        
    # Clue 3: Heavy Re-compression (Social Media / WhatsApp Forward clue)
    bytes_per_pixel = file_size_bytes / total_pixels
    if img_format in ("JPEG", "JPG") and bytes_per_pixel < 0.15 and len(metadata) == 0:
        tamper_clues.append("⚠️ Heavy Re-Compression Detected (Likely transferred via WhatsApp/Social Media)")
        
    if not tamper_clues:
        tamper_status = "✅ No Obvious Metadata Tampering Detected"
    else:
        tamper_status = " | ".join(tamper_clues)

        # 1. SHA-256 Forensic Hash & DPI
    uploaded_file.seek(0)
    sha256_hash = hashlib.sha256(uploaded_file.read()).hexdigest()
    uploaded_file.seek(0)
    dpi_info = raw_image.info.get("dpi", ("72", "72"))
    dpi_str = f"{round(float(dpi_info[0]))} DPI" if isinstance(dpi_info, tuple) else str(dpi_info)

    # 2. Camera Pro Settings (ISO, Aperture, Shutter Speed, Focal Length)
    exif_ifd = exif_data.get_ifd(0x8769) if exif_data else {}
    iso_val = exif_ifd.get(34855, metadata.get("ISOSpeedRatings", "N/A"))
    f_num = exif_ifd.get(33437, metadata.get("FNumber", None))
    aperture_str = f"f/{round(float(f_num), 1)}" if f_num else "N/A"
    
    exp_time = exif_ifd.get(33434, metadata.get("ExposureTime", None))
    if exp_time:
        exp_float = float(exp_time)
        shutter_str = f"1/{round(1/exp_float)}s" if 0 < exp_float < 1 else f"{round(exp_float, 2)}s"
    else:
        shutter_str = "N/A"
        
    focal = exif_ifd.get(37386, metadata.get("FocalLength", None))
    focal_str = f"{round(float(focal), 1)} mm" if focal else "N/A"

    # 3. GPS Location Coordinates -> Google Maps Link
    gps_ifd = exif_data.get_ifd(0x8825) if exif_data else {}
    gps_link = None
    lat = None
    lon = None
    if gps_ifd and 2 in gps_ifd and 4 in gps_ifd:
        try:
            def to_deg(val):
                t = tuple(val)
                return float(t.__getitem__(0)) + float(t.__getitem__(1)) / 60.0 + float(t.__getitem__(2)) / 3600.0
            
            lat = to_deg(gps_ifd.get(2))
            if str(gps_ifd.get(1, "")).strip() == "S":
                lat = -lat
                
            lon = to_deg(gps_ifd.get(4))
            if str(gps_ifd.get(3, "")).strip() == "W":
                lon = -lon
                
            if not (math.isnan(lat) or math.isnan(lon)):
                gps_link = "https://google.com" + f"{lat:.6f},{lon:.6f}"
        except Exception:
            gps_link = None
            lat = None
            lon = None


    # 4. Top 5 Dominant Colors (HEX Codes)
    small_pixels = cv2.resize(img_array, (80, 80)).reshape(-1, 3).astype(np.float32)
    _, labels, centers = cv2.kmeans(
        small_pixels, 5, None,
        (cv2.TERM_CRITERIA_EPS + cv2.TERM_CRITERIA_MAX_ITER, 10, 1.0),
        3, cv2.KMEANS_RANDOM_CENTERS
    )
    counts = np.bincount(labels.flatten())
    sorted_idx = np.argsort(-counts)
    dominant_hex = [f"#{int(c[0]):02X}{int(c[1]):02X}{int(c[2]):02X}" for c in centers[sorted_idx]]



    return {
        "name": uploaded_file.name,
        "image": image,
        "img_array": img_array,
        "gray": gray,
        "width": width,
        "height": height,
        "megapixels": megapixels,
        "total_pixels": total_pixels,
        "aspect_ratio": aspect_ratio,
        "orientation": orientation,
        "format": img_format,
        "color_mode": color_mode,
        "file_size": file_size_str,
        "brightness": avg_brightness,
        "contrast": contrast,
        "sharpness": sharpness,
        "dynamic_range": dynamic_range,
        "underexposed": underexposed_pct,
        "overexposed": overexposed_pct,
        "score": total_score,
        "source_status": source_status,
        "device": f"{make} {model}".strip() if (make or model) else "Not Available",
        "software": software if software else "None",
        "date_taken": date_taken if date_taken else "Unknown",
        "raw_metadata": {**metadata, **{k: str(v) for k, v in raw_image.info.items()}},
        "tamper_status": tamper_status,
        "sha256": sha256_hash,
        "dpi": dpi_str,
        "iso": str(iso_val),
        "aperture": aperture_str,
        "shutter": shutter_str,
        "focal": focal_str,
        "gps_link": gps_link,
        "lat": lat,
        "lon": lon,
        "dominant_colors": dominant_hex
    }

head_left, head_right = st.columns([1.4, 1], vertical_alignment="center")
with head_left:
    st.title("📊 Image Histogram & Compare Analyzer")
with head_right:
    mode = st.radio(
        "Mode",
        ["🖼️ Single Image Analyzer", "⚖️ Compare Multiple Images"],
        horizontal=True,
        label_visibility="collapsed"
    )

if mode == "🖼️ Single Image Analyzer":
    top_left, top_right = st.columns([1, 1], gap="medium", vertical_alignment="center")

    with top_left:
        uploaded_file = st.file_uploader(
            "Upload Single Image",
            type=["jpg", "jpeg", "png", "webp"],
            label_visibility="collapsed"
        )

    if uploaded_file is not None:
        data = analyze_image(uploaded_file)

        @st.dialog("📋 Complete Image Details", width="large")
        def show_details_popup():
            st.write(f"**File Name:** `{data['name']}`")
            st.divider()
            c1, c2, c3 = st.columns(3)
            with c1:
                st.metric("Width", f"{data['width']} px")
                st.metric("File Size", data['file_size'])
                st.metric("Format", data['format'])
            with c2:
                st.metric("Height", f"{data['height']} px")
                st.metric("Resolution", f"{data['megapixels']:.2f} MP")
                st.metric("Color Mode", data['color_mode'])
            with c3:
                st.metric("Aspect Ratio", data['aspect_ratio'])
                st.metric("Sharpness", f"{data['sharpness']:.1f}")
                st.metric("Avg Brightness", f"{data['brightness']:.1f} / 255")
            st.divider()
            st.info(f"**Total Pixels:** {data['total_pixels']:,} | **Contrast:** {data['contrast']:.1f} | **Orientation:** {data['orientation']}")
            st.success(f"**Detected Source:** {data['source_status']}")
            st.caption(f"**Camera/Device:** {data['device']}  |  **Software Tag:** {data['software']}  |  **Date Taken:** {data['date_taken']}")
            
            if "✅" in data["tamper_status"]:
                st.info(f"**Forensic Check:** {data['tamper_status']}")
            else:
                st.warning(f"**Forensic Alert:** {data['tamper_status']}")

            st.markdown("#### 📸 Camera Pro Specs & Forensics")
            p1, p2, p3, p4 = st.columns(4)
            p1.metric("ISO", data["iso"])
            p2.metric("Aperture", data["aperture"])
            p3.metric("Shutter Speed", data["shutter"])
            p4.metric("Focal Length", data["focal"])

            if data.get("gps_link"):
                st.success(f"📍 **GPS Location Found:** `{data['lat']:.6f}, {data['lon']:.6f}`")
                
                # Popup ke andar hi Live Interactive Map dikhayein
                if data.get("lat") is not None and data.get("lon") is not None:
                    map_df = pd.DataFrame({"lat": [data["lat"]], "lon": [data["lon"]]})
                    st.map(map_df, zoom=14)
                
                st.caption("📋 **Google Maps Link (Click copy icon on right to open in new tab):**")
                st.code(data["gps_link"], language="text")
            else:
                st.caption("📍 **GPS Location:** Not embedded in this image.")




            st.markdown("#### 🎨 Top 5 Dominant Colors")
            color_cols = st.columns(5)
            for c_col, hex_code in zip(color_cols, data["dominant_colors"]):
                with c_col:
                    st.markdown(
                        f"<div style='background-color:{hex_code}; height:32px; border-radius:6px; border:1px solid #ccc;'></div>"
                        f"<p style='text-align:center; font-size:12px; margin-top:4px;'><b>{hex_code}</b></p>",
                        unsafe_allow_html=True
                    )

            st.caption(f"**Print Density:** {data['dpi']}  |  **SHA-256 Hash:** `{data['sha256'][:24]}...`")


            with st.expander("🔎 View All Hidden Metadata Tags (EXIF / AI Info)"):
                if data["raw_metadata"]:
                    meta_df = pd.DataFrame(list(data["raw_metadata"].items()), columns=["Tag Name", "Value"])
                    st.dataframe(meta_df, width="stretch", hide_index=True)
                else:
                    st.write("In this image there is no metadata tags (Stripped / Downloaded).")


        with top_right:
            if st.button("🔍 View Complete Image Details", type="primary", width="stretch"):
                show_details_popup()

        left_col, right_col = st.columns([1, 1], gap="medium")

        with left_col:
            with st.container(height=440, border=True):
                st.markdown("#### 🖼️ Uploaded Image")
                display_img = data["image"].copy()
                display_img.thumbnail((800, 350))
                st.image(display_img, width="stretch")

        with right_col:
            with st.container(height=440, border=True):
                h_col1, h_col2 = st.columns([1, 1.3], vertical_alignment="center")
                with h_col1:
                    st.markdown("#### 📈 Histogram")
                with h_col2:
                    option = st.radio("Type", ("Color (RGB)", "Grayscale"), horizontal=True, label_visibility="collapsed")
                
                fig, ax = plt.subplots(figsize=(6.5, 3.5))
                if option == "Grayscale":
                    hist = cv2.calcHist([data["gray"]], [0], None, [256], [0, 256])
                    ax.plot(hist, color='black', linewidth=1.5)
                    ax.fill_between(range(256), hist.flatten(), color='gray', alpha=0.3)
                    ax.set_title("Grayscale Intensity Distribution", fontsize=10)
                else:
                    colors = ('#ff4b4b', '#21c354', '#1c83e1')
                    for i, col in enumerate(colors):
                        hist = cv2.calcHist([data["img_array"]], [i], None, [256], [0, 256])
                        ax.plot(hist, color=col, linewidth=1.5)
                    ax.set_title("Color (RGB) Intensity Distribution", fontsize=10)

                ax.set_xlabel("Pixel Intensity (0 = Dark, 255 = Bright)", fontsize=9)
                ax.set_ylabel("Number of Pixels", fontsize=9)
                ax.set_xlim([0, 256])
                ax.grid(alpha=0.2, linestyle='--')
                plt.tight_layout()
                st.pyplot(fig)
else:
    c_top1, c_top2 = st.columns((1, 1), gap="medium", vertical_alignment="center")
    with c_top1:
        uploaded_files = st.file_uploader(
            "Select 2 or more images to compare",
            type=("jpg", "jpeg", "png", "webp"),
            accept_multiple_files=True,
            label_visibility="collapsed"
        )

    if uploaded_files and len(uploaded_files) >= 2:
        results = list((analyze_image(f) for f in uploaded_files))
        
        best_img = max(results, key=lambda x: x["score"])
        highest_res = max(results, key=lambda x: x["total_pixels"])
        sharpest_img = max(results, key=lambda x: x["sharpness"])
        best_contrast = max(results, key=lambda x: x["contrast"])

        @st.dialog("🏆 Detailed Comparison & Quality Verdict", width="large")
        def show_compare_popup():
            st.success(f"**Overall Winner: `{best_img['name']}` (Quality Score: {best_img['score']} / 100)**")
            
            reasons = list()
            if best_img["name"] == highest_res["name"]:
                reasons.append(f"**Higher Resolution:** Image has larger pixels ({best_img['width']}x{best_img['height']} = {best_img['megapixels']:.2f} MP) , this will make them appear cleaner when zoomed in.")
            if best_img["name"] == sharpest_img["name"]:
                reasons.append(f"**Better Sharpness:** Image sharpness score ({best_img['sharpness']:.1f}) is highest, means image edges are much crisper and less blurry.")
            if best_img["name"] == best_contrast["name"]:
                reasons.append(f"**Richer Contrast:** It's contrast ({best_img['contrast']:.1f}) and dynamic range ({best_img['dynamic_range']:.0f}) are better, Which makes the colors and depth stand out more.")
            if (best_img["underexposed"] + best_img["overexposed"]) < 5.0:
                reasons.append(f"**Balanced Exposure:** It's has low pixels pure black ({best_img['underexposed']:.1f}%) or over-bright ({best_img['overexposed']:.1f}%) , That is why the details in the shadow aur highlights are preserved.")
            
            if not reasons:
                reasons.append("**Balanced Overall Performance:** Resolution, sharpness, contrast aur exposure, In terms of overall balance, this image stands ahead of the rest.")

            st.markdown("#### 💡 Why this Image Better ?")
            for r in reasons:
                st.markdown(f"- {r}")

            st.divider()
            st.markdown("#### 📊 Side-by-Side Technical Comparison Table")
            table_data = list()
            for r in results:
                table_data.append({
                    "Image Name": r["name"],
                    "Quality Score": f"{r['score']} / 100",
                    "Resolution": f"{r['width']}x{r['height']} ({r['megapixels']:.2f} MP)",
                    "Sharpness": round(r["sharpness"], 1),
                    "Contrast": round(r["contrast"], 1),
                    "Brightness": f"{r['brightness']:.1f} / 255",
                    "Dynamic Range": round(r["dynamic_range"], 0),
                    "File Size": r["file_size"],
                    "Source": r["source_status"]
                })
            df = pd.DataFrame(table_data)
            st.dataframe(df, width="stretch", hide_index=True)

        with c_top2:
            if st.button("🏆 View Detailed Comparison & Winner", type="primary", width="stretch"):
                show_compare_popup()

        st.info(f"🏆 **Recommended Better Image:** `{best_img['name']}` (Score: **{best_img['score']}/100**) — *For all details aur reason, Please click above button.*")

        cols = st.columns(len(results), gap="medium")
        bins = list((256,))
        rng = list((0, 256))
        for col, r in zip(cols, results):
            with col:
                with st.container(height=470, border=True):
                    badge = "🏆 " if r["name"] == best_img["name"] else ""
                    st.markdown(f"**{badge}{r['name']}** (`{r['score']}/100`)")
                    
                    thumb = r["image"].copy()
                    thumb.thumbnail((500, 180))
                    st.image(thumb, width="stretch")
                    
                    fig, ax = plt.subplots(figsize=(4.5, 2.2))
                    for i, c in enumerate(('#ff4b4b', '#21c354', '#1c83e1')):
                        ch = list((i,))
                        hist = cv2.calcHist(list((r["img_array"],)), ch, None, bins, rng)
                        ax.plot(hist, color=c, linewidth=1.2)
                    ax.set_xlim(0, 256)
                    ax.set_yticks(())
                    ax.set_xlabel("Intensity (0-255)", fontsize=8)
                    ax.grid(alpha=0.2, linestyle='--')
                    plt.tight_layout()
                    st.pyplot(fig)

    elif uploaded_files and len(uploaded_files) == 1:
        st.warning("⚠️ To Compare atleast select **2 images**.")
