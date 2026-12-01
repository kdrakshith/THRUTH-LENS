import os
import io
import re
import cv2
import numpy as np
from PIL import Image, ExifTags
from models.ai_detector import AIManipulationDetector

class ForensicService:
    """
    Comprehensive Digital Image Forensic Analysis Suite:
    - Error Level Analysis (ELA)
    - Metadata & EXIF Analysis
    - Noise Inconsistency Analysis
    - Copy-Move Forgery Detection
    - AI-Based Splicing & Artifact Detection
    """

    @staticmethod
    def run_full_forensics(pil_image, cache_dir, analysis_id, filename=None, max_dim=1024):
        """
        Runs all forensic tests and generates visual heatmap images.
        Returns a dictionary containing all scores, indicators, and image paths.
        """
        os.makedirs(cache_dir, exist_ok=True)
        
        ela_path = os.path.join(cache_dir, f"ela_{analysis_id}.jpg")
        noise_path = os.path.join(cache_dir, f"noise_{analysis_id}.jpg")
        copymove_path = os.path.join(cache_dir, f"copymove_{analysis_id}.jpg")
        ai_path = os.path.join(cache_dir, f"ai_{analysis_id}.jpg")

        # 2. Metadata / EXIF Analysis (must inspect original pil_image before resizing)
        metadata_results = ForensicService.analyze_metadata(pil_image, filename=filename)

        # Cap working dimensions for pixel/heatmap forensic algorithms to keep RAM low on HD/4K images
        w, h = pil_image.size
        scale = min(1.0, float(max_dim) / max(w, h))
        if scale < 1.0:
            work_img = pil_image.resize((max(16, int(round(w * scale))), max(16, int(round(h * scale)))), Image.Resampling.LANCZOS)
        else:
            work_img = pil_image

        # 1. Error Level Analysis (ELA)
        ela_results = ForensicService.error_level_analysis(work_img, ela_path)

        # 3. Noise Inconsistency Analysis
        noise_results = ForensicService.noise_analysis(work_img, noise_path)

        # 4. Copy-Move Forgery Detection
        copymove_results = ForensicService.copy_move_detection(work_img, copymove_path)

        # 5. AI-Based Manipulation & Artifact Detection
        ai_detector = AIManipulationDetector.get_instance()
        ai_results = ai_detector.analyze(work_img, ai_path)

        # Composite Forensic Suspicion Assessment
        # (Distinguishes suspicious indicators from confirmed findings without auto-classifying)
        suspicious_flags = []
        if ela_results['is_suspicious']:
            suspicious_flags.append("Localized JPEG compression inconsistency (ELA)")
        if metadata_results['editing_software_detected']:
            suspicious_flags.append(f"Image editing software detected in metadata ({metadata_results['software_name']})")
        if noise_results['is_suspicious']:
            suspicious_flags.append("Abnormal local sensor noise variance across image regions")
        if copymove_results['copymove_detected']:
            suspicious_flags.append(f"Duplicated content detected via copy-move analysis ({copymove_results['match_count']} keypoint clusters)")
        if ai_results['is_suspicious']:
            suspicious_flags.append("Spectral frequency or micro-texture anomalies detected by neural detector")

        overall_forensic_risk = float(round(
            0.25 * float(ela_results['anomaly_score']) +
            0.25 * float(noise_results['inconsistency_score']) +
            0.30 * (100.0 if copymove_results['copymove_detected'] else 0.0) +
            0.20 * float(ai_results['manipulation_score']),
            2
        ))
        if ai_results['is_suspicious']:
            overall_forensic_risk = float(max(overall_forensic_risk, round(float(ai_results['manipulation_score']) * 0.75, 2)))

        return {
            'ela': ela_results,
            'metadata': metadata_results,
            'noise': noise_results,
            'copymove': copymove_results,
            'ai': ai_results,
            'suspicious_flags': suspicious_flags,
            'overall_forensic_risk': float(overall_forensic_risk)
        }

    # =========================================================================
    # 1. Error Level Analysis (ELA)
    # =========================================================================
    @staticmethod
    def error_level_analysis(pil_image, output_path, quality=90, scale=15):
        """
        Performs Error Level Analysis:
        Recompresses the image at fixed quality Q=90 and calculates difference.
        Modifications or splices show distinct error levels due to mismatched compression history.
        """
        # Save temporary recompressed JPEG in memory
        buffer = io.BytesIO()
        rgb_img = pil_image.convert('RGB')
        rgb_img.save(buffer, 'JPEG', quality=quality)
        buffer.seek(0)
        recompressed = Image.open(buffer)

        # Calculate absolute difference
        orig_np = np.array(rgb_img, dtype=np.float32)
        recomp_np = np.array(recompressed, dtype=np.float32)
        diff = np.abs(orig_np - recomp_np)

        # Amplified difference
        diff_scaled = np.clip(diff * scale, 0, 255).astype(np.uint8)

        # Compute statistical anomaly metrics
        # Grayscale difference for block analysis
        diff_gray = cv2.cvtColor(diff_scaled, cv2.COLOR_RGB2GRAY)
        
        # Divide into 16x16 blocks and compute local variance
        h, w = diff_gray.shape
        block_size = 16
        block_records = []
        for y in range(0, h - block_size, block_size):
            for x in range(0, w - block_size, block_size):
                blk = diff_gray[y:y+block_size, x:x+block_size]
                v = float(np.var(blk))
                block_records.append((x, y, v))

        block_vars = np.array([r[2] for r in block_records]) if len(block_records) > 0 else np.array([0.0])
        max_var = float(np.max(block_vars)) if len(block_vars) > 0 else 0.0
        median_var = float(np.median(block_vars)) if len(block_vars) > 0 else 0.0
        mean_var = float(np.mean(block_vars)) if len(block_vars) > 0 else 0.0
        std_var = float(np.std(block_vars)) if len(block_vars) > 0 else 0.0
        
        # Outlier anomaly ratio against upper percentile:
        # In uniform JPEG compression, high-frequency blocks have consistent error spread.
        # In a spliced/edited image, anomalous patches have extreme outlier variance far above the 98th percentile.
        p90 = float(np.percentile(block_vars, 90)) if len(block_vars) > 0 else 0.0
        p98 = float(np.percentile(block_vars, 98)) if len(block_vars) > 0 else 0.0
        outlier_ratio = max_var / (p98 + 18.0)

        top_blocks = block_vars[block_vars > p90]
        top_std = float(np.std(top_blocks)) if len(top_blocks) > 0 else 0.0
        top_mean = float(np.mean(top_blocks)) if len(top_blocks) > 0 else 1.0
        top_cov = top_std / (top_mean + 1e-4)

        # Calibrated anomaly score: natural camera photos and uniform compressions score 5 - 25.
        # Spliced patches score > 50.
        raw_score = float((outlier_ratio - 2.8) * 35.0 + (top_cov - 0.75) * 40.0)
        anomaly_score = float(min(100.0, max(5.0, raw_score)))
        is_suspicious = bool(anomaly_score >= 50.0)

        # Create base visualization in BGR
        annotated_bgr = cv2.cvtColor(diff_scaled, cv2.COLOR_RGB2BGR)
        detected_regions = []

        # If genuinely suspicious, detect localized clusters of high error variance and draw HUD markings
        if is_suspicious and len(block_records) > 0:
            var_thresh = max(140.0, p98 * 1.6)
            anomaly_mask = np.zeros((h, w), dtype=np.uint8)

            for bx, by, bv in block_records:
                if bv >= var_thresh:
                    anomaly_mask[by:by+block_size, bx:bx+block_size] = 255

            # Morphological grouping of adjacent anomalous blocks
            kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (25, 25))
            closed_mask = cv2.morphologyEx(anomaly_mask, cv2.MORPH_CLOSE, kernel)
            closed_mask = cv2.dilate(closed_mask, np.ones((7, 7), np.uint8), iterations=1)

            contours, _ = cv2.findContours(closed_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            sorted_contours = sorted([cnt for cnt in contours if cv2.contourArea(cnt) > 400], 
                                     key=cv2.contourArea, reverse=True)[:5]

            color_bgr = (0, 195, 255) # Bright Neon Gold / Amber in BGR

            for idx, cnt in enumerate(sorted_contours):
                area = float(cv2.contourArea(cnt))
                rx, ry, rw, rh = cv2.boundingRect(cnt)

                # Pad slightly to comfortably enclose the region
                pad = 6
                px1 = max(0, rx - pad)
                py1 = max(0, ry - pad)
                px2 = min(w - 1, rx + rw + pad)
                py2 = min(h - 1, ry + rh + pad)
                pw = px2 - px1
                ph = py2 - py1

                # 1. Subtle translucent tint over the anomaly
                overlay = annotated_bgr.copy()
                cv2.rectangle(overlay, (px1, py1), (px2, py2), color_bgr, -1)
                cv2.addWeighted(overlay, 0.20, annotated_bgr, 0.80, 0, annotated_bgr)

                # 2. Main Neon Bounding Box
                cv2.rectangle(annotated_bgr, (px1, py1), (px2, py2), color_bgr, 2)

                # 3. Corner HUD Reticles
                L = max(8, min(20, min(pw, ph) // 3))
                # Top-Left
                cv2.line(annotated_bgr, (px1, py1), (px1 + L, py1), color_bgr, 3)
                cv2.line(annotated_bgr, (px1, py1), (px1, py1 + L), color_bgr, 3)
                # Top-Right
                cv2.line(annotated_bgr, (px2, py1), (px2 - L, py1), color_bgr, 3)
                cv2.line(annotated_bgr, (px2, py1), (px2, py1 + L), color_bgr, 3)
                # Bottom-Left
                cv2.line(annotated_bgr, (px1, py2), (px1 + L, py2), color_bgr, 3)
                cv2.line(annotated_bgr, (px1, py2), (px1, py2 - L), color_bgr, 3)
                # Bottom-Right
                cv2.line(annotated_bgr, (px2, py2), (px2 - L, py2), color_bgr, 3)
                cv2.line(annotated_bgr, (px2, py2), (px2, py2 - L), color_bgr, 3)

                # 4. HUD Label Badge
                label = f"SUSPECT EDITED REGION #{idx+1}"
                (lw, lh), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, 0.36, 1)
                lbl_y = max(lh + 6, py1 - 4)
                cv2.rectangle(annotated_bgr, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), (10, 16, 32), -1)
                cv2.rectangle(annotated_bgr, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), color_bgr, 1)
                cv2.putText(annotated_bgr, label, (px1 + 4, lbl_y - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.36, (255, 255, 255), 1, cv2.LINE_AA)

                detected_regions.append({
                    'id': idx + 1,
                    'x': int(px1),
                    'y': int(py1),
                    'width': int(pw),
                    'height': int(ph),
                    'area': int(area)
                })

        # Save ELA visualization
        cv2.imwrite(output_path, annotated_bgr)

        return {
            'anomaly_score': float(round(anomaly_score, 2)),
            'is_suspicious': bool(is_suspicious),
            'max_variance': float(round(max_var, 2)),
            'median_variance': float(round(median_var, 2)),
            'image_path': output_path,
            'marked_regions_count': int(len(detected_regions)),
            'has_markings': bool(len(detected_regions) > 0),
            'detected_regions': detected_regions,
            'explanation': (
                f"Detected {len(detected_regions)} localized region(s) with significant error divergence. Outlined with forensic bounding markings on the ELA heatmap."
                if is_suspicious and len(detected_regions) > 0 else
                ("High error divergence detected across blocks; indicative of localized editing."
                 if is_suspicious else
                 "Uniform JPEG error distribution across image surfaces; consistent with single compression history.")
            )
        }

    # =========================================================================
    # 2. Metadata & EXIF Analysis
    # =========================================================================
    @staticmethod
    def analyze_metadata(pil_image, filename=None):
        """
        Extracts EXIF metadata tags, camera parameters, timestamps,
        and inspects for signatures of editing software (Photoshop, Canva, GIMP, etc.).
        Also analyzes provenance signatures for messaging / social media transit (WhatsApp, Telegram, etc.)
        where platforms intentionally strip EXIF to preserve user privacy.
        """
        parsed_exif = {}
        has_exif = False

        try:
            exif_data = pil_image.getexif()
            if exif_data:
                def add_tags(tags, prefix=''):
                    for tag_id, value in tags.items():
                        tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        key = f'{prefix}{tag_name}'
                        # Nested IFDs are exposed as pointers by getexif(); resolve them
                        # so DateTimeOriginal, lens details, and GPS are actually read.
                        if isinstance(value, bytes):
                            value = value.decode('utf-8', errors='replace').rstrip('\x00')
                        elif isinstance(value, (tuple, list)):
                            value = ', '.join(str(part) for part in value)
                        else:
                            value = str(value)
                        parsed_exif[key] = value

                add_tags(exif_data)
                for ifd_id, prefix in ((34665, 'Exif.'), (34853, 'GPS.')):
                    try:
                        nested = exif_data.get_ifd(ifd_id)
                        if nested:
                            # Give common fields their conventional names for the UI.
                            for tag_id, value in nested.items():
                                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                                if prefix == 'Exif.' and tag_name in ('DateTimeOriginal', 'DateTimeDigitized', 'ExposureTime', 'FNumber', 'ISOSpeedRatings', 'LensModel'):
                                    key = tag_name
                                else:
                                    key = f'{prefix}{ExifTags.GPSTAGS.get(tag_id, tag_name) if prefix == "GPS." else tag_name}'
                                if isinstance(value, bytes):
                                    value = value.decode('utf-8', errors='replace').rstrip('\x00')
                                elif isinstance(value, (tuple, list)):
                                    value = ', '.join(str(part) for part in value)
                                parsed_exif[key] = str(value)
                    except Exception:
                        # Some formats expose only one of these IFDs.
                        continue
                if parsed_exif:
                    has_exif = True
        except Exception as e:
            parsed_exif['error'] = str(e)

        # Inspect for Editing Software Signatures
        known_software_indicators = [
            'photoshop', 'adobe', 'gimp', 'canva', 'lightroom', 
            'after effects', 'picsart', 'paint.net', 'procreate', 
            'snapseed', 'affinity', 'coreldraw', 'pixlr'
        ]

        software_found = None
        editing_detected = False
        software_tag = parsed_exif.get('Software', '') + ' ' + parsed_exif.get('ProcessingSoftware', '') + ' ' + parsed_exif.get('ImageDescription', '')
        
        for kw in known_software_indicators:
            if kw in software_tag.lower():
                editing_detected = True
                software_found = kw.capitalize()
                break

        # Check image info dictionary for Adobe Photoshop / editing markers
        if not editing_detected and pil_image.info.get('photoshop'):
            editing_detected = True
            software_found = "Adobe Photoshop"

        # Check timestamp differences
        date_original = parsed_exif.get('DateTimeOriginal')
        date_modified = parsed_exif.get('DateTime')
        timestamp_mismatch = bool(date_original and date_modified and date_original != date_modified)

        # -------------------------------------------------------------
        # Messaging / Social Media Transit Provenance Detection
        # (WhatsApp, Telegram, Instagram, Facebook strip all EXIF tags)
        # -------------------------------------------------------------
        transit_detected = False
        transit_platform = None
        transit_note = None
        extracted_transit_date = None

        # secure_filename() changes spaces to underscores; support both forms.
        fn_lower = os.path.basename(filename or '').lower()
        fn_normalized = re.sub(r'[^a-z0-9]+', ' ', fn_lower).strip()

        # WhatsApp patterns:
        # Android: IMG-20241114-WA0001.jpg
        # iOS / Web: WhatsApp Image 2024-11-14 at 14.30.22.jpeg
        wa_android = re.search(r'img[ _-]?(\d{4})(\d{2})(\d{2})[ _-]?wa\d+', fn_lower)
        wa_ios = re.search(
            r'whatsapp[ _-]+image[ _-]+(\d{4})-(\d{2})-(\d{2})[ _-]+at[ _-]+'
            r'(\d{1,2})[\.:_-](\d{2})[\.:_-](\d{2})(?:[ _-]*(am|pm))?',
            fn_lower,
        )
        
        if wa_android:
            transit_detected = True
            transit_platform = 'WhatsApp'
            y, m, d = wa_android.groups()
            extracted_transit_date = f"{y}-{m}-{d}"
            transit_note = f"Filename matches a WhatsApp naming pattern (possible transit date: {extracted_transit_date}); this is a clue, not proof of platform origin."
        elif wa_ios:
            transit_detected = True
            transit_platform = 'WhatsApp'
            y, m, d, hh, mm, ss, meridiem = wa_ios.groups()
            hour = int(hh)
            if meridiem:
                hour = hour % 12 + (12 if meridiem == 'pm' else 0)
            extracted_transit_date = f"{y}-{m}-{d} {hour:02d}:{mm}:{ss}"
            transit_note = f"Filename matches a WhatsApp naming pattern (possible transit timestamp: {extracted_transit_date}); this is a clue, not proof of platform origin."
        elif 'whatsapp' in fn_normalized.split() or ('wa' in fn_lower and 'img' in fn_lower):
            transit_detected = True
            transit_platform = 'WhatsApp'
            transit_note = "Filename matches a WhatsApp naming pattern; this is a clue, not proof of platform origin."
        elif re.search(r'photo_\d+@\d+', fn_lower) or re.search(r'file_\d+', fn_lower):
            transit_detected = True
            transit_platform = 'Telegram'
            transit_note = "Telegram photo transit signature identified from file naming convention."
        elif 'fb_img' in fn_lower or 'facebook' in fn_lower:
            transit_detected = True
            transit_platform = 'Facebook'
            transit_note = "Facebook media transit signature identified."
        elif 'instagram' in fn_lower:
            transit_detected = True
            transit_platform = 'Instagram'
            transit_note = "Instagram media transit signature identified."

        # If EXIF is completely stripped (standard on WhatsApp / Social Media)
        if not has_exif and transit_detected:
            transit_note += " EXIF camera tags are absent from this file."

        camera_make = parsed_exif.get('Make', 'Not Specified (Stripped in Transit)' if transit_detected else 'Not Specified')
        camera_model = parsed_exif.get('Model', 'Not Specified (Stripped in Transit)' if transit_detected else 'Not Specified')
        date_display = date_original or date_modified or (extracted_transit_date if extracted_transit_date else 'Not Available')

        return {
            'has_exif': bool(has_exif),
            'camera_make': camera_make,
            'camera_model': camera_model,
            'lens_model': parsed_exif.get('LensModel', 'Not Specified'),
            'date_time': date_display,
            'date_time_original': date_original or (extracted_transit_date if extracted_transit_date else 'Not Available'),
            'timestamp_mismatch': bool(timestamp_mismatch),
            'software_name': software_found or parsed_exif.get('Software', ('Platform Re-encoder (EXIF Sanitized)' if transit_detected else 'None detected')),
            'editing_software_detected': bool(editing_detected),
            'detected_software_category': software_found,
            'transit_detected': bool(transit_detected),
            'transit_platform': transit_platform,
            'transit_note': transit_note,
            'extracted_transit_date': extracted_transit_date,
            'raw_tags': parsed_exif
        }

    # =========================================================================
    # 3. Noise Inconsistency Analysis
    # =========================================================================
    @staticmethod
    def noise_analysis(pil_image, output_path):
        """
        Extracts high-frequency sensor noise residuals and evaluates regional variance.
        Spliced objects from other sources or smoothed areas present noise variance anomalies.
        """
        img_np = np.array(pil_image.convert('RGB'))
        gray = cv2.cvtColor(img_np, cv2.COLOR_RGB2GRAY)
        h, w = gray.shape

        # Extract high-frequency noise residual using median subtraction
        median = cv2.medianBlur(gray, 3)
        noise_residual = cv2.absdiff(gray, median).astype(np.float32)

        # Compute local noise variance over 32x32 blocks
        block_size = 32
        stride = 16
        heat_h = (h - block_size) // stride + 1
        heat_w = (w - block_size) // stride + 1

        if heat_h <= 0 or heat_w <= 0:
            # Fallback for very small images
            block_size = 8
            stride = 4
            heat_h = max(1, (h - block_size) // stride + 1)
            heat_w = max(1, (w - block_size) // stride + 1)

        # Compute local noise variance over 32x32 blocks
        # Evaluate sensor noise specifically in homogenous / non-edge blocks
        # (Scene texture variance must not be mistaken for sensor noise discrepancy)
        grad_x = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
        grad_y = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
        grad_mag = np.sqrt(grad_x**2 + grad_y**2)

        variance_grid = np.zeros((heat_h, heat_w), dtype=np.float32)
        flat_variances = []

        for i in range(heat_h):
            for j in range(heat_w):
                y = i * stride
                x = j * stride
                blk = noise_residual[y:y+block_size, x:x+block_size]
                v = float(np.var(blk))
                variance_grid[i, j] = v

                # Only collect noise in smooth / flat regions (edge gradient < 25)
                bg = float(np.mean(grad_mag[y:y+block_size, x:x+block_size]))
                if bg < 25.0:
                    flat_variances.append(v)

        flat_arr = np.array(flat_variances) if len(flat_variances) >= 10 else variance_grid.flatten()
        p90 = float(np.percentile(flat_arr, 90))
        p10 = float(np.percentile(flat_arr, 10))
        mean_var = float(np.mean(flat_arr))
        std_var = float(np.std(flat_arr))

        # Sensor noise discrepancy ratio across homogenous quadrants
        noise_ratio = float(p90 / (p10 + 1.2))
        inconsistency_score = float(min(100.0, max(5.0, (noise_ratio - 3.2) * 25.0)))
        is_suspicious = bool(inconsistency_score >= 50.0)

        # Create smooth noise variance heatmap
        norm_grid = cv2.normalize(variance_grid, None, 0, 255, cv2.NORM_MINMAX).astype(np.uint8)
        resized_heat = cv2.resize(norm_grid, (w, h), interpolation=cv2.INTER_CUBIC)
        color_map = cv2.applyColorMap(resized_heat, cv2.COLORMAP_INFERNO)

        # Detect anomalous noise variance zones and outline them with forensic HUD markings
        detected_regions = []
        if is_suspicious:
            thresh_val = max(190, int(np.percentile(norm_grid, 96)))
            _, high_noise_mask = cv2.threshold(resized_heat, thresh_val, 255, cv2.THRESH_BINARY)

            kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (25, 25))
            closed_mask = cv2.morphologyEx(high_noise_mask, cv2.MORPH_CLOSE, kernel)
            closed_mask = cv2.dilate(closed_mask, np.ones((9, 9), np.uint8), iterations=1)

            contours, _ = cv2.findContours(closed_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            sorted_contours = sorted([cnt for cnt in contours if cv2.contourArea(cnt) > 400],
                                     key=cv2.contourArea, reverse=True)[:5]

            color_bgr = (0, 215, 255) # Bright Neon Gold / Yellow in BGR

            for idx, cnt in enumerate(sorted_contours):
                area = float(cv2.contourArea(cnt))
                rx, ry, rw, rh = cv2.boundingRect(cnt)

                pad = 6
                px1 = max(0, rx - pad)
                py1 = max(0, ry - pad)
                px2 = min(w - 1, rx + rw + pad)
                py2 = min(h - 1, ry + rh + pad)
                pw = px2 - px1
                ph = py2 - py1

                # 1. Subtle translucent tint over the anomaly
                overlay = color_map.copy()
                cv2.rectangle(overlay, (px1, py1), (px2, py2), color_bgr, -1)
                cv2.addWeighted(overlay, 0.20, color_map, 0.80, 0, color_map)

                # 2. Main Neon Bounding Box
                cv2.rectangle(color_map, (px1, py1), (px2, py2), color_bgr, 2)

                # 3. Corner HUD Reticles
                L = max(8, min(20, min(pw, ph) // 3))
                # Top-Left
                cv2.line(color_map, (px1, py1), (px1 + L, py1), color_bgr, 3)
                cv2.line(color_map, (px1, py1), (px1, py1 + L), color_bgr, 3)
                # Top-Right
                cv2.line(color_map, (px2, py1), (px2 - L, py1), color_bgr, 3)
                cv2.line(color_map, (px2, py1), (px2, py1 + L), color_bgr, 3)
                # Bottom-Left
                cv2.line(color_map, (px1, py2), (px1 + L, py2), color_bgr, 3)
                cv2.line(color_map, (px1, py2), (px1, py2 - L), color_bgr, 3)
                # Bottom-Right
                cv2.line(color_map, (px2, py2), (px2 - L, py2), color_bgr, 3)
                cv2.line(color_map, (px2, py2), (px2, py2 - L), color_bgr, 3)

                # 4. HUD Label Badge
                label = f"NOISE INCONSISTENCY #{idx+1}"
                (lw, lh), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, 0.36, 1)
                lbl_y = max(lh + 6, py1 - 4)
                cv2.rectangle(color_map, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), (10, 16, 32), -1)
                cv2.rectangle(color_map, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), color_bgr, 1)
                cv2.putText(color_map, label, (px1 + 4, lbl_y - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.36, (255, 255, 255), 1, cv2.LINE_AA)

                detected_regions.append({
                    'id': idx + 1,
                    'x': int(px1),
                    'y': int(py1),
                    'width': int(pw),
                    'height': int(ph),
                    'area': int(area)
                })

        # Save heatmap
        cv2.imwrite(output_path, color_map)

        return {
            'inconsistency_score': float(round(inconsistency_score, 2)),
            'is_suspicious': bool(is_suspicious),
            'mean_noise_variance': float(round(mean_var, 3)),
            'std_noise_variance': float(round(std_var, 3)),
            'image_path': output_path,
            'marked_regions_count': int(len(detected_regions)),
            'has_markings': bool(len(detected_regions) > 0),
            'detected_regions': detected_regions,
            'explanation': (
                f"Pronounced noise variance discrepancies detected across {len(detected_regions)} marked region(s); possible splicing from mismatched sensors or selective filtering."
                if is_suspicious and len(detected_regions) > 0 else
                ("Pronounced noise variance discrepancies detected; possible splicing from mismatched sensors or selective filtering."
                 if is_suspicious else
                 "Homogeneous noise distribution across image quadrants; consistent with uniform sensor capture.")
            )
        }

    # =========================================================================
    # 4. Copy-Move Forgery Detection
    # =========================================================================
    @staticmethod
    def copy_move_detection(pil_image, output_path, min_spatial_dist=45, min_matches=6):
        """
        Detects duplicated / cloned regions within the same image using ORB keypoint clustering,
        Lowe's ratio testing, mutual nearest-neighbor verification, and RANSAC affine estimation.
        Suppresses false positives from 1D periodic textures, text lines, and natural background repetitions.
        """
        img_np = np.array(pil_image.convert('RGB'))
        gray = cv2.cvtColor(img_np, cv2.COLOR_RGB2GRAY)
        h, w = gray.shape

        # Initialize ORB detector
        orb = cv2.ORB_create(nfeatures=1500, fastThreshold=12)
        keypoints, descriptors = orb.detectAndCompute(gray, None)

        annotated_img = cv2.cvtColor(img_np, cv2.COLOR_RGB2BGR)

        if descriptors is None or len(descriptors) < 20:
            # Not enough keypoints
            cv2.imwrite(output_path, annotated_img)
            return {
                'copymove_detected': False,
                'match_count': 0,
                'image_path': output_path,
                'explanation': "Insufficient textured keypoints to perform conclusive copy-move analysis."
            }

        # Brute Force Matcher with Hamming distance for ORB
        bf = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
        # KNN match k=3 (m[0]=self, m[1]=closest neighbor, m[2]=second closest neighbor)
        matches = bf.knnMatch(descriptors, descriptors, k=3)

        # 1. Build reciprocal / mutual nearest-neighbor map
        best_match = {}
        for m in matches:
            if len(m) >= 2:
                best_match[m[1].queryIdx] = m[1].trainIdx

        candidate_pairs = []
        disp_vectors = []

        for m in matches:
            if len(m) >= 3:
                m1, m2 = m[1], m[2]
                qIdx, tIdx = m1.queryIdx, m1.trainIdx

                # Deduplication & Mutual nearest-neighbor check
                if qIdx >= tIdx or best_match.get(tIdx) != qIdx:
                    continue

                # Lowe's ratio test (reject non-distinctive repetitive textures / noise)
                if m1.distance >= 0.72 * m2.distance:
                    continue

                # Strict Hamming distance for high-confidence descriptor duplicate
                if m1.distance > 32:
                    continue

                pt1 = np.array(keypoints[qIdx].pt)
                pt2 = np.array(keypoints[tIdx].pt)
                dist = np.linalg.norm(pt1 - pt2)
                if dist < min_spatial_dist:
                    continue

                candidate_pairs.append((pt1, pt2))
                disp_vectors.append(pt2 - pt1)

        clustered_pairs = []

        # 2. Vector coherence clustering & 2D spatial validation
        if len(disp_vectors) >= min_matches:
            disp_arr = np.array(disp_vectors)
            clusters = []
            visited = set()

            # Cluster vectors within tightly coherent displacement radius (<= 5px)
            for i in range(len(disp_arr)):
                if i in visited:
                    continue
                dists = np.linalg.norm(disp_arr - disp_arr[i], axis=1)
                members = np.where(dists <= 5.0)[0].tolist()
                if len(members) >= min_matches:
                    clusters.append(members)
                    visited.update(members)

            valid_clusters = []
            for members in clusters:
                pts1 = np.array([candidate_pairs[idx][0] for idx in members])
                pts2 = np.array([candidate_pairs[idx][1] for idx in members])

                w1, h1 = np.ptp(pts1[:, 0]), np.ptp(pts1[:, 1])
                w2, h2 = np.ptp(pts2[:, 0]), np.ptp(pts2[:, 1])

                # Reject 1D linear text stripes / table grids (require genuine 2D object extent)
                min_dim = 6 if min_matches <= 3 else 28
                if h1 < min_dim or w1 < min_dim or h2 < min_dim or w2 < min_dim:
                    continue

                # Aspect ratio filter: cloned patches are 2D areas, not long single lines of text
                aspect1 = max(w1 / (h1 + 1e-4), h1 / (w1 + 1e-4))
                aspect2 = max(w2 / (h2 + 1e-4), h2 / (w2 + 1e-4))
                if aspect1 > 3.8 or aspect2 > 3.8:
                    continue

                # RANSAC Affine consistency verification
                if len(members) >= 4:
                    _, inliers = cv2.estimateAffinePartial2D(pts1, pts2, method=cv2.RANSAC, ransacReprojThreshold=3.5)
                    inlier_count = int(np.sum(inliers)) if inliers is not None else 0
                    if inlier_count >= min_matches:
                        inlier_pairs = [candidate_pairs[members[k]] for k in range(len(members)) if inliers[k]]
                        valid_clusters.append((inlier_count, inlier_pairs))
                elif len(members) >= min_matches:
                    valid_clusters.append((len(members), [candidate_pairs[idx] for idx in members]))

            if valid_clusters:
                best_count, best_pairs = max(valid_clusters, key=lambda x: x[0])
                clustered_pairs = best_pairs

        detected = bool(len(clustered_pairs) >= min_matches)
        detected_regions = []

        # Draw detected copy-move pairs
        if detected:
            for pt1, pt2 in clustered_pairs:
                p1 = (int(pt1[0]), int(pt1[1]))
                p2 = (int(pt2[0]), int(pt2[1]))
                # Source in red circle, destination in cyan circle, connected with yellow line
                cv2.circle(annotated_img, p1, 5, (0, 0, 255), -1)
                cv2.circle(annotated_img, p2, 5, (255, 255, 0), -1)
                cv2.line(annotated_img, p1, p2, (0, 255, 255), 1, cv2.LINE_AA)

            # Draw bounding regions for Source and Target
            pts1 = np.array([p[0] for p in clustered_pairs], dtype=np.int32)
            pts2 = np.array([p[1] for p in clustered_pairs], dtype=np.int32)
            x1, y1, w1, h1 = cv2.boundingRect(pts1)
            x2, y2, w2, h2 = cv2.boundingRect(pts2)

            pad = 8
            # Source Box (Neon Red/Rose in BGR: (50, 50, 255))
            color_src = (50, 50, 255)
            s_px1 = max(0, x1 - pad)
            s_py1 = max(0, y1 - pad)
            s_px2 = min(w - 1, x1 + w1 + pad)
            s_py2 = min(h - 1, y1 + h1 + pad)
            s_pw = s_px2 - s_px1
            s_ph = s_py2 - s_py1

            # Target Box (Neon Cyan/Gold in BGR: (255, 220, 0))
            color_tgt = (255, 220, 0)
            t_px1 = max(0, x2 - pad)
            t_py1 = max(0, y2 - pad)
            t_px2 = min(w - 1, x2 + w2 + pad)
            t_py2 = min(h - 1, y2 + h2 + pad)
            t_pw = t_px2 - t_px1
            t_ph = t_py2 - t_py1

            # Translucent tint over detected source and target
            overlay = annotated_img.copy()
            cv2.rectangle(overlay, (s_px1, s_py1), (s_px2, s_py2), color_src, -1)
            cv2.rectangle(overlay, (t_px1, t_py1), (t_px2, t_py2), color_tgt, -1)
            cv2.addWeighted(overlay, 0.18, annotated_img, 0.82, 0, annotated_img)

            # Draw Source Box & Corner Reticles
            cv2.rectangle(annotated_img, (s_px1, s_py1), (s_px2, s_py2), color_src, 2)
            L1 = max(8, min(20, min(s_pw, s_ph) // 3))
            cv2.line(annotated_img, (s_px1, s_py1), (s_px1 + L1, s_py1), color_src, 3)
            cv2.line(annotated_img, (s_px1, s_py1), (s_px1, s_py1 + L1), color_src, 3)
            cv2.line(annotated_img, (s_px2, s_py1), (s_px2 - L1, s_py1), color_src, 3)
            cv2.line(annotated_img, (s_px2, s_py1), (s_px2, s_py1 + L1), color_src, 3)
            cv2.line(annotated_img, (s_px1, s_py2), (s_px1 + L1, s_py2), color_src, 3)
            cv2.line(annotated_img, (s_px1, s_py2), (s_px1, s_py2 - L1), color_src, 3)
            cv2.line(annotated_img, (s_px2, s_py2), (s_px2 - L1, s_py2), color_src, 3)
            cv2.line(annotated_img, (s_px2, s_py2), (s_px2, s_py2 - L1), color_src, 3)

            lbl1 = "CLONED SOURCE #1"
            (lw1, lh1), _ = cv2.getTextSize(lbl1, cv2.FONT_HERSHEY_SIMPLEX, 0.38, 1)
            lbl_y1 = max(lh1 + 6, s_py1 - 4)
            cv2.rectangle(annotated_img, (s_px1, lbl_y1 - lh1 - 4), (min(w - 1, s_px1 + lw1 + 10), lbl_y1 + 4), (10, 16, 32), -1)
            cv2.rectangle(annotated_img, (s_px1, lbl_y1 - lh1 - 4), (min(w - 1, s_px1 + lw1 + 10), lbl_y1 + 4), color_src, 1)
            cv2.putText(annotated_img, lbl1, (s_px1 + 4, lbl_y1 - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.38, (255, 255, 255), 1, cv2.LINE_AA)

            # Draw Target Box & Corner Reticles
            cv2.rectangle(annotated_img, (t_px1, t_py1), (t_px2, t_py2), color_tgt, 2)
            L2 = max(8, min(20, min(t_pw, t_ph) // 3))
            cv2.line(annotated_img, (t_px1, t_py1), (t_px1 + L2, t_py1), color_tgt, 3)
            cv2.line(annotated_img, (t_px1, t_py1), (t_px1, t_py1 + L2), color_tgt, 3)
            cv2.line(annotated_img, (t_px2, t_py1), (t_px2 - L2, t_py1), color_tgt, 3)
            cv2.line(annotated_img, (t_px2, t_py1), (t_px2, t_py1 + L2), color_tgt, 3)
            cv2.line(annotated_img, (t_px1, t_py2), (t_px1 + L2, t_py2), color_tgt, 3)
            cv2.line(annotated_img, (t_px1, t_py2), (t_px1, t_py2 - L2), color_tgt, 3)
            cv2.line(annotated_img, (t_px2, t_py2), (t_px2 - L2, t_py2), color_tgt, 3)
            cv2.line(annotated_img, (t_px2, t_py2), (t_px2, t_py2 - L2), color_tgt, 3)

            lbl2 = "CLONED TARGET #1"
            (lw2, lh2), _ = cv2.getTextSize(lbl2, cv2.FONT_HERSHEY_SIMPLEX, 0.38, 1)
            lbl_y2 = max(lh2 + 6, t_py1 - 4)
            cv2.rectangle(annotated_img, (t_px1, lbl_y2 - lh2 - 4), (min(w - 1, t_px1 + lw2 + 10), lbl_y2 + 4), (10, 16, 32), -1)
            cv2.rectangle(annotated_img, (t_px1, lbl_y2 - lh2 - 4), (min(w - 1, t_px1 + lw2 + 10), lbl_y2 + 4), color_tgt, 1)
            cv2.putText(annotated_img, lbl2, (t_px1 + 4, lbl_y2 - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.38, (255, 255, 255), 1, cv2.LINE_AA)

            detected_regions = [
                {'id': 1, 'label': 'Cloned Source', 'x': int(s_px1), 'y': int(s_py1), 'width': int(s_pw), 'height': int(s_ph)},
                {'id': 2, 'label': 'Cloned Target', 'x': int(t_px1), 'y': int(t_py1), 'width': int(t_pw), 'height': int(t_ph)}
            ]

        cv2.imwrite(output_path, annotated_img)

        return {
            'copymove_detected': bool(detected),
            'match_count': int(len(clustered_pairs)),
            'image_path': output_path,
            'marked_regions_count': int(len(detected_regions)),
            'has_markings': bool(len(detected_regions) > 0),
            'detected_regions': detected_regions,
            'explanation': (
                f"Detected {len(clustered_pairs)} duplicated keypoint pairs with coherent spatial translation; strong evidence of copy-move cloning with source and target regions outlined."
                if detected else
                "No repetitive feature cloning or duplicated pixel regions detected."
            )
        }

    @staticmethod
    def draw_hud_boxes_on_image(image_path, regions, label_prefix="EDITED REGION", color_bgr=(0, 215, 255)):
        """Draws neon HUD bounding frames on an existing image file and saves it back."""
        if not image_path or not os.path.exists(image_path) or not regions:
            return
        img = cv2.imread(image_path)
        if img is None:
            return
        h, w = img.shape[:2]
        for idx, r in enumerate(regions):
            px1 = max(0, int(r.get('x', 0)))
            py1 = max(0, int(r.get('y', 0)))
            pw = int(r.get('width', 0))
            ph = int(r.get('height', 0))
            px2 = min(w - 1, px1 + pw)
            py2 = min(h - 1, py1 + ph)
            if pw <= 4 or ph <= 4:
                continue

            # 1. Subtle translucent tint
            overlay = img.copy()
            cv2.rectangle(overlay, (px1, py1), (px2, py2), color_bgr, -1)
            cv2.addWeighted(overlay, 0.20, img, 0.80, 0, img)

            # 2. Main Neon Bounding Box
            cv2.rectangle(img, (px1, py1), (px2, py2), color_bgr, 2)

            # 3. Corner HUD Reticles
            L = max(8, min(20, min(pw, ph) // 3))
            cv2.line(img, (px1, py1), (px1 + L, py1), color_bgr, 3)
            cv2.line(img, (px1, py1), (px1, py1 + L), color_bgr, 3)
            cv2.line(img, (px2, py1), (px2 - L, py1), color_bgr, 3)
            cv2.line(img, (px2, py1), (px2, py1 + L), color_bgr, 3)
            cv2.line(img, (px1, py2), (px1 + L, py2), color_bgr, 3)
            cv2.line(img, (px1, py2), (px1, py2 - L), color_bgr, 3)
            cv2.line(img, (px2, py2), (px2 - L, py2), color_bgr, 3)
            cv2.line(img, (px2, py2), (px2, py2 - L), color_bgr, 3)

            # 4. HUD Label Badge
            label = f"{label_prefix} #{idx+1}"
            (lw, lh), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, 0.36, 1)
            lbl_y = max(lh + 6, py1 - 4)
            cv2.rectangle(img, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), (10, 16, 32), -1)
            cv2.rectangle(img, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), color_bgr, 1)
            cv2.putText(img, label, (px1 + 4, lbl_y - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.36, (255, 255, 255), 1, cv2.LINE_AA)

        cv2.imwrite(image_path, img)
