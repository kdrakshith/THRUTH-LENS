import os
import io
import re
import struct
from datetime import datetime
import cv2
import numpy as np
from PIL import Image, ExifTags, ImageOps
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

        # 2. Metadata / EXIF Analysis (must inspect original pil_image before transposing/resizing)
        metadata_results = ForensicService.analyze_metadata(pil_image, filename=filename)

        # Normalize EXIF orientation after metadata extraction so heatmaps match browser display
        oriented_img = ImageOps.exif_transpose(pil_image)

        # Check at native resolution before LANCZOS scaling whether the input is a flat UI graphic/screenshot
        native_arr = np.array(oriented_img.convert('RGB'))
        native_same_px = (
            float(np.mean(np.all(native_arr[:, 1:] == native_arr[:, :-1], axis=-1)))
            if native_arr.shape[1] > 1 else 0.0
        )
        is_flat_graphic = bool(native_same_px >= 0.32)

        # Cap working dimensions for pixel/heatmap forensic algorithms to keep RAM low on HD/4K images
        w, h = oriented_img.size
        scale = min(1.0, float(max_dim) / max(w, h))
        if scale < 1.0:
            work_img = oriented_img.resize((max(16, int(round(w * scale))), max(16, int(round(h * scale)))), Image.Resampling.LANCZOS)
        else:
            work_img = oriented_img

        # 1. Error Level Analysis (ELA)
        ela_results = ForensicService.error_level_analysis(
            work_img, ela_path, orig_format=getattr(pil_image, 'format', None)
        )

        # 3. Noise Inconsistency Analysis
        noise_results = ForensicService.noise_analysis(work_img, noise_path)

        # 4. Copy-Move Forgery Detection
        copymove_results = ForensicService.copy_move_detection(
            work_img, copymove_path, is_flat_graphic=is_flat_graphic
        )

        # 5. AI-Based Manipulation & Artifact Detection
        ai_detector = AIManipulationDetector.get_instance()
        ai_results = ai_detector.analyze(work_img, ai_path, is_graphic=is_flat_graphic)

        # Composite Forensic Suspicion Assessment
        # (Distinguishes suspicious indicators from confirmed findings without auto-classifying)
        suspicious_flags = []
        if ela_results['is_suspicious']:
            suspicious_flags.append("Localized JPEG compression inconsistency (ELA)")
        if metadata_results.get('ai_metadata_detected'):
            suspicious_flags.append(f"Generative AI provenance detected in XMP/IPTC metadata ({metadata_results['software_name']})")
        elif metadata_results['editing_software_detected']:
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
        if ela_results['is_suspicious']:
            overall_forensic_risk = float(max(overall_forensic_risk, round(float(ela_results['anomaly_score']) * 0.80, 2)))
        if noise_results['is_suspicious']:
            overall_forensic_risk = float(max(overall_forensic_risk, round(float(noise_results['inconsistency_score']) * 0.80, 2)))
        if copymove_results['copymove_detected']:
            overall_forensic_risk = float(max(overall_forensic_risk, 80.0))
        if ai_results['is_suspicious']:
            overall_forensic_risk = float(max(overall_forensic_risk, round(float(ai_results['manipulation_score']) * 0.80, 2)))
        if metadata_results.get('ai_metadata_detected'):
            overall_forensic_risk = float(max(overall_forensic_risk, 85.0))
        elif metadata_results['editing_software_detected']:
            overall_forensic_risk = float(max(overall_forensic_risk, 45.0))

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
    def _ela_gradient_binned_stats(block_means, block_grads, base_floor=1.0, ratio_offset=5.0, nbins=6):
        """Compares each block's ELA error against blocks with matching local edge gradient."""
        ratios = np.ones_like(block_means)
        residuals = np.zeros_like(block_means)
        if len(block_means) == 0:
            return ratios, residuals
        edges = np.quantile(block_grads, np.linspace(0.0, 1.0, nbins + 1))
        for i in range(nbins):
            mask = (block_grads >= edges[i]) & (block_grads < edges[i + 1] if i < nbins - 1 else block_grads <= edges[i + 1])
            if np.sum(mask) > 0:
                ref = float(np.percentile(block_means[mask], 45))
                residuals[mask] = block_means[mask] - ref
                ratios[mask] = (block_means[mask] + base_floor) / (ref + ratio_offset)
        return ratios, residuals

    @staticmethod
    def error_level_analysis(pil_image, output_path, quality=90, scale=15, orig_format=None):
        """
        Performs Error Level Analysis:
        Recompresses the image at fixed quality (Q=90, plus Q=95 check for high-quality JPEGs)
        and compares block-level error against peers of similar local gradient.
        """
        rgb_img = pil_image.convert('RGB')
        orig_np = np.array(rgb_img, dtype=np.float32)
        gray = cv2.cvtColor(orig_np.astype(np.uint8), cv2.COLOR_RGB2GRAY)
        gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
        gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
        grad_mag = np.sqrt(gx**2 + gy**2)
        h, w = gray.shape
        block_size = 16

        def compute_diff_for_quality(q_val):
            buf = io.BytesIO()
            rgb_img.save(buf, 'JPEG', quality=q_val)
            buf.seek(0)
            recomp = Image.open(buf)
            diff = np.abs(orig_np - np.array(recomp, dtype=np.float32))
            diff_sc = np.clip(diff * scale, 0, 255).astype(np.uint8)
            diff_g = cv2.cvtColor(diff_sc, cv2.COLOR_RGB2GRAY).astype(np.float32)
            bm, bv, bg, coords = [], [], [], []
            for y in range(0, h - block_size, block_size):
                for x in range(0, w - block_size, block_size):
                    blk = diff_g[y:y+block_size, x:x+block_size]
                    bm.append(float(np.mean(blk)))
                    bv.append(float(np.var(blk)))
                    bg.append(float(np.mean(grad_mag[y:y+block_size, x:x+block_size])))
                    coords.append((x, y))
            return diff_sc, np.array(bm), np.array(bv), np.array(bg), coords

        diff_scaled, block_means, block_vars, block_grads, block_coords = compute_diff_for_quality(quality)

        max_var = float(np.max(block_vars)) if len(block_vars) > 0 else 0.0
        median_var = float(np.median(block_vars)) if len(block_vars) > 0 else 0.0

        ratios, residuals = ForensicService._ela_gradient_binned_stats(block_means, block_grads, base_floor=1.0, ratio_offset=5.0)
        ratio_thresh, res_thresh = 2.15, 22.0
        min_contig_area = max(600.0, 0.008 * h * w)

        def score_from_stats(rts, rds, coords, rt_thr, rd_thr, ratio_base, res_base):
            if len(rts) == 0:
                return 5.0, np.zeros((h, w), dtype=np.uint8)
            r99 = float(np.percentile(rts, 99))
            d99 = float(np.percentile(rds, 99))
            mask_img = np.zeros((h, w), dtype=np.uint8)
            for idx, (bx, by) in enumerate(coords):
                if rts[idx] >= rt_thr and rds[idx] >= rd_thr:
                    mask_img[by:by+block_size, bx:bx+block_size] = 255
            k = cv2.getStructuringElement(cv2.MORPH_RECT, (25, 25))
            closed = cv2.morphologyEx(mask_img, cv2.MORPH_CLOSE, k)
            cnts, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            max_area = max([cv2.contourArea(c) for c in cnts], default=0.0)
            if d99 < res_base:
                raw = max(5.0, (r99 - ratio_base) * 15.0)
            else:
                raw = 42.0 + (r99 - ratio_base) * 35.0 + (d99 - res_base) * 0.8
            if max_area < min_contig_area:
                raw *= 0.45
            return float(min(100.0, max(5.0, raw))), closed

        anomaly_score, anomaly_mask = score_from_stats(ratios, residuals, block_coords, ratio_thresh, res_thresh, 2.15, 28.0)

        # Dual-quality check: high-quality JPEGs (saved Q>92) show splices more clearly at Q=95
        if len(block_means) > 0 and float(np.median(block_means)) < 5.0 and anomaly_score < 50.0:
            diff_95, bm95, bv95, bg95, coords95 = compute_diff_for_quality(95)
            rts95, rds95 = ForensicService._ela_gradient_binned_stats(bm95, bg95, base_floor=0.5, ratio_offset=1.5)
            r99_95 = float(np.percentile(rts95, 99))
            d99_95 = float(np.percentile(rds95, 99))
            if r99_95 >= 3.3 and d99_95 >= 8.0:
                score95, mask95 = score_from_stats(rts95, rds95, coords95, 2.8, 6.0, 2.7, 6.0)
                if score95 > anomaly_score:
                    anomaly_score = score95
                    anomaly_mask = mask95
                    diff_scaled = np.clip(diff_95.astype(np.float32) * 2.0, 0, 255).astype(np.uint8)

        is_suspicious = bool(anomaly_score >= 50.0)

        # Create base visualization in BGR
        annotated_bgr = cv2.cvtColor(diff_scaled, cv2.COLOR_RGB2BGR)
        detected_regions = []

        # If genuinely suspicious, outline localized contiguous ELA anomaly clusters
        if is_suspicious and len(block_coords) > 0:
            merge_kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (33, 33))
            closed_mask = cv2.morphologyEx(anomaly_mask, cv2.MORPH_CLOSE, merge_kernel)
            closed_mask = cv2.dilate(closed_mask, np.ones((7, 7), np.uint8), iterations=1)

            contours, _ = cv2.findContours(closed_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            sorted_contours = sorted([cnt for cnt in contours if cv2.contourArea(cnt) > 600],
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
                cv2.line(annotated_bgr, (px1, py1), (px1 + L, py1), color_bgr, 3)
                cv2.line(annotated_bgr, (px1, py1), (px1, py1 + L), color_bgr, 3)
                cv2.line(annotated_bgr, (px2, py1), (px2 - L, py1), color_bgr, 3)
                cv2.line(annotated_bgr, (px2, py1), (px2, py1 + L), color_bgr, 3)
                cv2.line(annotated_bgr, (px1, py2), (px1 + L, py2), color_bgr, 3)
                cv2.line(annotated_bgr, (px1, py2), (px1, py2 - L), color_bgr, 3)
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

        fmt_upper = (orig_format or getattr(pil_image, 'format', '') or '').upper()
        is_lossless_png = (fmt_upper == 'PNG')
        clean_ela_msg = (
            "No localized JPEG compression mismatch detected (lossless PNG has no prior JPEG quantization history)."
            if is_lossless_png else
            "Uniform JPEG error distribution across image surfaces; consistent with single compression history."
        )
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
                 if is_suspicious else clean_ela_msg)
            )
        }

    # =========================================================================
    # 2. Metadata & EXIF Analysis
    # =========================================================================
    _EXIF_POINTER_TAGS = {34665, 34853, 40965}
    _EXIF_BINARY_SKIP_TAGS = {37121, 37500, 41728, 41729, 41730, 50341, 59932}
    _PNG_SKIP_INFO_KEYS = {
        'icc_profile', 'srgb', 'gamma', 'dpi', 'jfif', 'jfif_version',
        'jfif_unit', 'jfif_density', 'progressive', 'progression',
        'transparency', 'aspect', 'chromaticity', 'exif', 'photoshop',
        'adobe', 'xmp', 'xml:com.adobe.xmp', 'comment'
    }
    _SOFTWARE_PATTERNS = [
        (r'\bchatgpt\b', 'ChatGPT (OpenAI)'),
        (r'\bopenai\b', 'OpenAI'),
        (r'compositeWithTrainedAlgorithmicMedia', 'AI Edited / Composite Media (IPTC)'),
        (r'trainedAlgorithmicMedia', 'AI Generated Media (IPTC)'),
        (r'\bcreated with ai\b|\bgenerated with ai\b|\bmade with google ai\b', 'Generative AI Provenance'),
        (r'\bgemini\b|\bimagen\b', 'Google Gemini / Imagen AI'),
        (r'\bsora\b|\bgpt-image', 'OpenAI Sora / GPT-Image'),
        (r'\bflux\b', 'Flux AI'),
        (r'\badobe\s+firefly\b|\bfirefly\b', 'Adobe Firefly'),
        (r'\badobe\s+photoshop\b|\bphotoshop\b', 'Adobe Photoshop'),
        (r'\badobe\s+lightroom\b|\blightroom\b', 'Adobe Lightroom'),
        (r'\bafter\s+effects\b', 'After Effects'),
        (r'\badobe\b', 'Adobe'),
        (r'\bgimp\b', 'GIMP'),
        (r'\bcanva\b', 'Canva'),
        (r'\bpicsart\b', 'PicsArt'),
        (r'\bpaint\.net\b', 'Paint.NET'),
        (r'\bmicrosoft\s+paint\b|\bmspaint\b', 'Microsoft Paint'),
        (r'\bprocreate\b', 'Procreate'),
        (r'\bsnapseed\b', 'Snapseed'),
        (r'\baffinity\b', 'Affinity'),
        (r'\bcoreldraw\b', 'CorelDRAW'),
        (r'\bpixlr\b', 'Pixlr'),
        (r'\bphotopea\b', 'Photopea'),
        (r'\bfigma\b', 'Figma'),
        (r'\billustrator\b', 'Adobe Illustrator'),
        (r'\bkrita\b', 'Krita'),
        (r'\bdarktable\b', 'Darktable'),
        (r'\bpixelmator\b', 'Pixelmator'),
        (r'\bluminar\b', 'Luminar'),
        (r'\btopaz\b', 'Topaz'),
        (r'\bfaceapp\b', 'FaceApp'),
        (r'\bremini\b', 'Remini'),
        (r'\bimagemagick\b', 'ImageMagick'),
        (r'\bstable\s*diffusion\b|\bautomatic1111\b', 'Stable Diffusion'),
        (r'\bcomfyui\b', 'ComfyUI'),
        (r'\bmidjourney\b', 'Midjourney'),
        (r'\bdall-?e\b', 'DALL-E'),
    ]
    _AI_SOFTWARE_LABELS = {
        'ChatGPT (OpenAI)', 'OpenAI', 'AI Edited / Composite Media (IPTC)',
        'AI Generated Media (IPTC)', 'Generative AI Provenance',
        'Google Gemini / Imagen AI', 'OpenAI Sora / GPT-Image', 'Flux AI',
        'Adobe Firefly', 'Stable Diffusion', 'ComfyUI', 'Midjourney', 'DALL-E',
    }

    @staticmethod
    def _clean_meta_string(text, max_len=400):
        if text is None:
            return None
        cleaned = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]+', '', str(text)).strip()
        if not cleaned:
            return None
        if len(cleaned) > max_len:
            return cleaned[:max_len] + '...'
        return cleaned

    @staticmethod
    def _decode_user_comment(raw_bytes):
        if not isinstance(raw_bytes, (bytes, bytearray)):
            return ForensicService._clean_meta_string(raw_bytes)
        data = bytes(raw_bytes)
        encoding = 'utf-8'
        if data.startswith(b'ASCII\x00\x00\x00'):
            data = data[8:]
        elif data.startswith(b'UNICODE\x00'):
            data = data[8:]
            encoding = 'utf-16-be' if data.startswith(b'\x00') else 'utf-16-le'
        elif data.startswith(b'JIS\x00\x00\x00\x00\x00'):
            data = data[8:]
            encoding = 'shift_jis'
        elif len(data) >= 8 and data[:8] == b'\x00' * 8:
            data = data[8:]
        try:
            decoded = data.decode(encoding, errors='replace')
        except Exception:
            decoded = data.decode('utf-8', errors='replace')
        return ForensicService._clean_meta_string(decoded)

    @staticmethod
    def _format_exif_value(tag_id, value):
        if tag_id == 37510:  # UserComment
            return ForensicService._decode_user_comment(value)
        if isinstance(value, (bytes, bytearray)):
            try:
                return ForensicService._clean_meta_string(bytes(value).decode('utf-8', errors='replace'))
            except Exception:
                return None
        if isinstance(value, (tuple, list)):
            parts = []
            for part in value:
                try:
                    parts.append(str(round(float(part), 4)) if hasattr(part, 'numerator') else str(part))
                except Exception:
                    parts.append(str(part))
            return ForensicService._clean_meta_string(', '.join(parts))
        if hasattr(value, 'numerator') and hasattr(value, 'denominator'):
            try:
                val = float(value)
                return ForensicService._clean_meta_string(f"{val:.6g}")
            except Exception:
                pass
        return ForensicService._clean_meta_string(value)

    @staticmethod
    def _dms_to_decimal(dms, ref):
        try:
            d, m, s = [float(x) for x in dms]
            dec = d + (m / 60.0) + (s / 3600.0)
            if str(ref).strip().upper() in ('S', 'W'):
                dec = -dec
            return dec
        except Exception:
            return None

    @staticmethod
    def _parse_xmp_packet(xmp_raw):
        if not xmp_raw:
            return {}
        if isinstance(xmp_raw, (bytes, bytearray)):
            xmp_text = bytes(xmp_raw).decode('utf-8', errors='replace')
        else:
            xmp_text = str(xmp_raw)
        fields = {}
        tag_map = [
            ('XMP.CreatorTool', r'<(?:[a-zA-Z0-9_-]+:)?CreatorTool[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?CreatorTool>'),
            ('XMP.CreatorTool', r'xmp:CreatorTool=["\']([^"\']+)["\']'),
            ('XMP.Make', r'<(?:[a-zA-Z0-9_-]+:)?Make[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?Make>'),
            ('XMP.Make', r'tiff:Make=["\']([^"\']+)["\']'),
            ('XMP.Model', r'<(?:[a-zA-Z0-9_-]+:)?Model[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?Model>'),
            ('XMP.Model', r'tiff:Model=["\']([^"\']+)["\']'),
            ('XMP.LensModel', r'<(?:[a-zA-Z0-9_-]+:)?Lens[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?Lens>'),
            ('XMP.DateTimeOriginal', r'<(?:[a-zA-Z0-9_-]+:)?DateTimeOriginal[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?DateTimeOriginal>'),
            ('XMP.DateTimeOriginal', r'exif:DateTimeOriginal=["\']([^"\']+)["\']'),
            ('XMP.CreateDate', r'<(?:[a-zA-Z0-9_-]+:)?CreateDate[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?CreateDate>'),
            ('XMP.CreateDate', r'xmp:CreateDate=["\']([^"\']+)["\']'),
            ('XMP.ModifyDate', r'<(?:[a-zA-Z0-9_-]+:)?ModifyDate[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?ModifyDate>'),
            ('XMP.ModifyDate', r'xmp:ModifyDate=["\']([^"\']+)["\']'),
            ('XMP.SoftwareAgent', r'stEvt:softwareAgent=["\']([^"\']+)["\']'),
            ('XMP.SoftwareAgent', r'<stEvt:softwareAgent[^>]*>(.*?)</stEvt:softwareAgent>'),
            ('XMP.AISystemUsed', r'Iptc4xmpExt:AISystemUsed=["\']([^"\']+)["\']'),
            ('XMP.AISystemUsed', r'<(?:[a-zA-Z0-9_-]+:)?AISystemUsed[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?AISystemUsed>'),
            ('XMP.DigitalSourceType', r'Iptc4xmpExt:DigitalSourceType=["\']([^"\']+)["\']'),
            ('XMP.DigitalSourceType', r'<(?:[a-zA-Z0-9_-]+:)?DigitalSourceType[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?DigitalSourceType>'),
            ('XMP.HistoryAction', r'stEvt:action=["\']([^"\']+)["\']'),
            ('XMP.HistoryParameters', r'stEvt:parameters=["\']([^"\']+)["\']'),
            ('XMP.Publisher', r'<dc:publisher[^>]*>(.*?)</dc:publisher>'),
            ('XMP.Credit', r'photoshop:Credit=["\']([^"\']+)["\']'),
            ('XMP.Credit', r'<photoshop:Credit[^>]*>(.*?)</photoshop:Credit>'),
            ('XMP.Software', r'tiff:Software=["\']([^"\']+)["\']'),
            ('XMP.Software', r'<(?:[a-zA-Z0-9_-]+:)?Software[^>]*>(.*?)</(?:[a-zA-Z0-9_-]+:)?Software>'),
        ]
        for key, pattern in tag_map:
            if key in fields:
                continue
            m = re.search(pattern, xmp_text, re.IGNORECASE | re.DOTALL)
            if m:
                cleaned = ForensicService._clean_meta_string(re.sub(r'<[^>]+>', ' ', m.group(1)))
                if cleaned:
                    fields[key] = cleaned
        return fields

    @staticmethod
    def _decode_cbor_item(buf, pos, depth=0):
        """Lightweight pure-Python CBOR decoder for C2PA JUMBF assertion payloads."""
        if pos >= len(buf) or depth > 10:
            raise ValueError("CBOR out of bounds")
        b = buf[pos]
        major = b >> 5
        ai = b & 0x1F
        pos += 1
        if ai < 24:
            val = ai
        elif ai == 24:
            val = buf[pos]
            pos += 1
        elif ai == 25:
            val = struct.unpack('>H', buf[pos:pos + 2])[0]
            pos += 2
        elif ai == 26:
            val = struct.unpack('>I', buf[pos:pos + 4])[0]
            pos += 4
        elif ai == 27:
            val = struct.unpack('>Q', buf[pos:pos + 8])[0]
            pos += 8
        else:
            raise ValueError("Unsupported CBOR additional info")

        if major == 0:
            return val, pos
        if major == 1:
            return -1 - val, pos
        if major == 2:
            end = min(len(buf), pos + val)
            return buf[pos:end], end
        if major == 3:
            end = min(len(buf), pos + val)
            return buf[pos:end].decode('utf-8', errors='strict'), end
        if major == 4:
            arr = []
            for _ in range(min(val, 100)):
                item, pos = ForensicService._decode_cbor_item(buf, pos, depth + 1)
                arr.append(item)
            return arr, pos
        if major == 5:
            mp = {}
            for _ in range(min(val, 100)):
                k, pos = ForensicService._decode_cbor_item(buf, pos, depth + 1)
                v, pos = ForensicService._decode_cbor_item(buf, pos, depth + 1)
                mp[str(k)] = v
            return mp, pos
        if major == 6:
            return ForensicService._decode_cbor_item(buf, pos, depth + 1)
        if major == 7:
            return (False if ai == 20 else True if ai == 21 else None), pos
        raise ValueError("Unsupported CBOR major type")

    @staticmethod
    def _extract_c2pa_metadata(pil_image):
        """
        Extracts C2PA / JUMBF Content Credentials from PNG 'caBX' chunks,
        JPEG 'APP11' markers, or WebP 'C2PA' RIFF chunks without external libraries.
        """
        jumb_chunks = []
        if hasattr(pil_image, 'applist'):
            for marker, payload in getattr(pil_image, 'applist', []):
                if marker == 'APP11' and isinstance(payload, (bytes, bytearray)) and (b'c2pa' in payload or b'jumb' in payload):
                    jumb_chunks.append(bytes(payload))

        file_path = getattr(pil_image, 'filename', None)
        if file_path and os.path.isfile(file_path):
            try:
                with open(file_path, 'rb') as f:
                    header = f.read(12)
                    f.seek(0)
                    if header.startswith(b'\x89PNG\r\n\x1a\n'):
                        f.seek(8)
                        while True:
                            hdr = f.read(8)
                            if len(hdr) < 8:
                                break
                            length, ctype = struct.unpack('>I4s', hdr)
                            if length > 10_000_000:
                                break
                            if ctype == b'caBX':
                                jumb_chunks.append(f.read(length))
                            else:
                                f.seek(length, os.SEEK_CUR)
                            f.seek(4, os.SEEK_CUR)
                            if ctype == b'IEND':
                                break
                    elif header.startswith(b'RIFF') and header[8:12] == b'WEBP':
                        f.seek(12)
                        while True:
                            hdr = f.read(8)
                            if len(hdr) < 8:
                                break
                            ctype, length = struct.unpack('<4sI', hdr)
                            if length > 10_000_000:
                                break
                            if ctype.upper() == b'C2PA':
                                jumb_chunks.append(f.read(length))
                            else:
                                f.seek(length + (length & 1), os.SEEK_CUR)
            except Exception:
                pass

        if not jumb_chunks:
            return {}

        c2pa_meta = {'C2PA.Manifest': 'Present (JUMBF Content Credentials)'}
        blob = b'\n'.join(jumb_chunks)
        actions_found = []
        pos = 0
        while True:
            idx = blob.find(b'cbor', pos)
            if idx == -1:
                break
            pos = idx + 4
            try:
                obj, _ = ForensicService._decode_cbor_item(blob, pos)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue

            if 'actions' in obj and isinstance(obj['actions'], list):
                for act in obj['actions']:
                    if not isinstance(act, dict):
                        continue
                    act_name = act.get('action')
                    if isinstance(act_name, str) and act_name not in actions_found:
                        actions_found.append(act_name)
                    if isinstance(act.get('when'), str) and 'C2PA.Timestamp' not in c2pa_meta:
                        cleaned_ts = ForensicService._clean_meta_string(act['when'])
                        if cleaned_ts:
                            c2pa_meta['C2PA.Timestamp'] = cleaned_ts
                    if isinstance(act.get('digitalSourceType'), str) and 'C2PA.DigitalSourceType' not in c2pa_meta:
                        cleaned_dst = ForensicService._clean_meta_string(act['digitalSourceType'])
                        if cleaned_dst:
                            c2pa_meta['C2PA.DigitalSourceType'] = cleaned_dst
                    agent = act.get('softwareAgent')
                    if isinstance(agent, dict):
                        name = ForensicService._clean_meta_string(agent.get('name'))
                        ver = ForensicService._clean_meta_string(agent.get('version'))
                        if name:
                            c2pa_meta['C2PA.SoftwareAgent'] = f"{name} ({ver})" if ver else name
                    elif isinstance(agent, str):
                        cleaned_ag = ForensicService._clean_meta_string(agent)
                        if cleaned_ag:
                            c2pa_meta['C2PA.SoftwareAgent'] = cleaned_ag

            cg_info = obj.get('claim_generator_info')
            if isinstance(cg_info, dict) and isinstance(cg_info.get('name'), str):
                cleaned_cg = ForensicService._clean_meta_string(cg_info['name'])
                if cleaned_cg:
                    c2pa_meta['C2PA.ClaimGenerator'] = cleaned_cg
            elif isinstance(cg_info, list):
                names = [ForensicService._clean_meta_string(x.get('name')) for x in cg_info if isinstance(x, dict) and x.get('name')]
                if names:
                    c2pa_meta['C2PA.ClaimGenerator'] = ', '.join(n for n in names if n)
            elif isinstance(obj.get('claim_generator'), str):
                cleaned_cg = ForensicService._clean_meta_string(obj['claim_generator'])
                if cleaned_cg:
                    c2pa_meta['C2PA.ClaimGenerator'] = cleaned_cg

        if actions_found:
            c2pa_meta['C2PA.Actions'] = ', '.join(actions_found[:6])
        return c2pa_meta

    @staticmethod
    def _parse_exif_datetime(ts_str):
        if not ts_str:
            return None
        s = str(ts_str).strip()
        for fmt in ('%Y:%m:%d %H:%M:%S', '%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S'):
            try:
                return datetime.strptime(s[:19], fmt)
            except ValueError:
                continue
        return None

    @staticmethod
    def analyze_metadata(pil_image, filename=None):
        """
        Extracts EXIF, GPS, XMP, and PNG/JPEG container metadata tags, camera parameters,
        timestamps, and inspects for signatures of editing software or AI tools.
        Also analyzes provenance signatures for messaging / social media transit (WhatsApp, Telegram, etc.)
        where platforms intentionally strip EXIF to preserve user privacy.
        """
        parsed_exif = {}
        extra_meta = {}
        has_exif = False
        gps_coords = None

        try:
            exif_data = pil_image.getexif()
            if exif_data:
                for tag_id, value in exif_data.items():
                    if tag_id in ForensicService._EXIF_POINTER_TAGS or tag_id in ForensicService._EXIF_BINARY_SKIP_TAGS:
                        continue
                    tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                    cleaned = ForensicService._format_exif_value(tag_id, value)
                    if cleaned is not None:
                        parsed_exif[tag_name] = cleaned

                for ifd_id, prefix in ((34665, 'Exif.'), (34853, 'GPS.')):
                    try:
                        nested = exif_data.get_ifd(ifd_id)
                        if nested:
                            if prefix == 'GPS.':
                                lat = ForensicService._dms_to_decimal(nested.get(2), nested.get(1))
                                lon = ForensicService._dms_to_decimal(nested.get(4), nested.get(3))
                                if lat is not None and lon is not None:
                                    lat_dir = 'N' if lat >= 0 else 'S'
                                    lon_dir = 'E' if lon >= 0 else 'W'
                                    gps_coords = f"{abs(lat):.5f}° {lat_dir}, {abs(lon):.5f}° {lon_dir}"
                                    parsed_exif['GPS.Coordinates'] = gps_coords

                            for tag_id, value in nested.items():
                                if tag_id in ForensicService._EXIF_POINTER_TAGS or tag_id in ForensicService._EXIF_BINARY_SKIP_TAGS:
                                    continue
                                if prefix == 'GPS.' and tag_id == 0:  # GPSVersionID binary bytes
                                    continue
                                tag_name = ExifTags.GPSTAGS.get(tag_id, ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")) if prefix == 'GPS.' else ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                                if prefix == 'Exif.' and tag_name in (
                                    'DateTimeOriginal', 'DateTimeDigitized', 'ExposureTime',
                                    'FNumber', 'ISOSpeedRatings', 'PhotographicSensitivity',
                                    'LensModel', 'LensMake', 'Software', 'UserComment'
                                ):
                                    key = tag_name
                                else:
                                    key = f'{prefix}{tag_name}'
                                cleaned = ForensicService._format_exif_value(tag_id, value)
                                if cleaned is not None:
                                    parsed_exif[key] = cleaned
                    except Exception:
                        continue

                if parsed_exif:
                    has_exif = True
        except Exception as e:
            parsed_exif['error'] = str(e)

        # Inspect container metadata: XMP, PNG text chunks, JPEG comments, Photoshop IRB
        info = getattr(pil_image, 'info', {}) or {}
        if info.get('photoshop'):
            extra_meta['Adobe.PhotoshopIRB'] = 'Present'
        if info.get('comment'):
            cmt = ForensicService._format_exif_value(0, info.get('comment'))
            if cmt:
                extra_meta['JPEG.Comment'] = cmt

        xmp_raw = info.get('xmp') or info.get('XML:com.adobe.xmp')
        if not xmp_raw and hasattr(pil_image, 'applist'):
            for marker, payload in getattr(pil_image, 'applist', []):
                if marker == 'APP1' and isinstance(payload, (bytes, bytearray)) and payload.startswith(b'http://ns.adobe.com/xap/1.0/\x00'):
                    xmp_raw = payload.split(b'\x00', 1)[1]
                    break
        if xmp_raw:
            extra_meta.update(ForensicService._parse_xmp_packet(xmp_raw))

        c2pa_fields = ForensicService._extract_c2pa_metadata(pil_image)
        if c2pa_fields:
            extra_meta.update(c2pa_fields)

        png_text = getattr(pil_image, 'text', None)
        if isinstance(png_text, dict):
            for k, v in png_text.items():
                if str(k).lower() in ForensicService._PNG_SKIP_INFO_KEYS:
                    continue
                cleaned = ForensicService._clean_meta_string(v)
                if cleaned:
                    extra_meta[f'PNG.{k}'] = cleaned
        for k, v in info.items():
            if str(k).lower() in ForensicService._PNG_SKIP_INFO_KEYS:
                continue
            if isinstance(v, (str, int, float)):
                cleaned = ForensicService._clean_meta_string(v)
                if cleaned and f'PNG.{k}' not in extra_meta:
                    extra_meta[f'Meta.{k}'] = cleaned

        all_raw_tags = {**parsed_exif, **extra_meta}

        # Inspect for Editing Software & AI Generation Signatures
        software_found = None
        editing_detected = False
        ai_metadata_detected = False
        raw_software_value = (
            parsed_exif.get('Software')
            or extra_meta.get('C2PA.SoftwareAgent')
            or extra_meta.get('XMP.AISystemUsed')
            or extra_meta.get('PNG.Software')
            or extra_meta.get('Meta.Software')
            or extra_meta.get('XMP.Software')
            or extra_meta.get('XMP.CreatorTool')
            or extra_meta.get('XMP.SoftwareAgent')
        )
        if extra_meta.get('C2PA.SoftwareAgent') and extra_meta.get('C2PA.ClaimGenerator'):
            raw_software_value = f"{extra_meta['C2PA.SoftwareAgent']} ({extra_meta['C2PA.ClaimGenerator']})"
        elif extra_meta.get('XMP.AISystemUsed') and extra_meta.get('XMP.Publisher'):
            raw_software_value = f"{extra_meta['XMP.AISystemUsed']} ({extra_meta['XMP.Publisher']})"
        elif not raw_software_value and (extra_meta.get('C2PA.ClaimGenerator') or extra_meta.get('XMP.Publisher')):
            raw_software_value = extra_meta.get('C2PA.ClaimGenerator') or extra_meta.get('XMP.Publisher')

        software_corpus = ' '.join(filter(None, [
            parsed_exif.get('Software'),
            parsed_exif.get('ProcessingSoftware'),
            parsed_exif.get('ImageDescription'),
            parsed_exif.get('UserComment'),
            parsed_exif.get('Artist'),
            extra_meta.get('C2PA.SoftwareAgent'),
            extra_meta.get('C2PA.ClaimGenerator'),
            extra_meta.get('C2PA.DigitalSourceType'),
            extra_meta.get('C2PA.Actions'),
            extra_meta.get('XMP.AISystemUsed'),
            extra_meta.get('XMP.DigitalSourceType'),
            extra_meta.get('XMP.HistoryParameters'),
            extra_meta.get('XMP.Publisher'),
            extra_meta.get('XMP.Credit'),
            extra_meta.get('XMP.Software'),
            extra_meta.get('XMP.CreatorTool'),
            extra_meta.get('XMP.SoftwareAgent'),
            extra_meta.get('JPEG.Comment'),
            extra_meta.get('PNG.Software'),
            extra_meta.get('PNG.Source'),
            extra_meta.get('PNG.Comment'),
            extra_meta.get('PNG.parameters'),
            extra_meta.get('PNG.prompt'),
            extra_meta.get('PNG.workflow'),
        ]))

        for pattern, label in ForensicService._SOFTWARE_PATTERNS:
            if re.search(pattern, software_corpus, re.IGNORECASE):
                editing_detected = True
                software_found = label
                if label in ForensicService._AI_SOFTWARE_LABELS:
                    ai_metadata_detected = True
                break

        if extra_meta.get('XMP.AISystemUsed') or extra_meta.get('C2PA.SoftwareAgent'):
            editing_detected = True
            ai_metadata_detected = ai_metadata_detected or bool(extra_meta.get('XMP.AISystemUsed'))
        dst = (extra_meta.get('C2PA.DigitalSourceType') or extra_meta.get('XMP.DigitalSourceType') or '').lower()
        if 'trainedalgorithmicmedia' in dst or 'compositewithtrainedalgorithmicmedia' in dst:
            editing_detected = True
            ai_metadata_detected = True
            software_found = software_found or 'AI Generated Media (IPTC)'

        if not editing_detected and info.get('photoshop'):
            editing_detected = True
            software_found = "Adobe Photoshop"

        # Check timestamp differences (tolerate <= 5s HDR / camera save lag)
        date_original = (
            parsed_exif.get('DateTimeOriginal')
            or parsed_exif.get('DateTimeDigitized')
            or extra_meta.get('XMP.DateTimeOriginal')
            or extra_meta.get('XMP.CreateDate')
        )
        date_modified = parsed_exif.get('DateTime') or extra_meta.get('XMP.ModifyDate')
        timestamp_mismatch = False
        if date_original and date_modified and date_original != date_modified:
            dt_orig = ForensicService._parse_exif_datetime(date_original)
            dt_mod = ForensicService._parse_exif_datetime(date_modified)
            if dt_orig and dt_mod:
                timestamp_mismatch = abs((dt_mod - dt_orig).total_seconds()) > 5.0
            else:
                timestamp_mismatch = True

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

        if not has_exif and transit_detected:
            transit_note += " EXIF camera tags are absent from this file."

        default_camera_str = 'Not Specified (Stripped in Transit)' if transit_detected else 'Not Specified'
        raw_make = parsed_exif.get('Make') or extra_meta.get('XMP.Make')
        raw_model = parsed_exif.get('Model') or extra_meta.get('XMP.Model')
        camera_make = raw_make or default_camera_str
        camera_model = raw_model or default_camera_str

        if raw_make and raw_model:
            if raw_model.lower().startswith(raw_make.lower()):
                camera_display = raw_model
            else:
                camera_display = f"{raw_make} {raw_model}"
        else:
            camera_display = raw_make or raw_model or default_camera_str

        lens_model = parsed_exif.get('LensModel') or extra_meta.get('XMP.LensModel') or 'Not Specified'
        date_display = date_original or date_modified or (extracted_transit_date if extracted_transit_date else 'Not Available')
        software_display = raw_software_value or software_found or (
            'Platform Re-encoder (EXIF Sanitized)' if transit_detected else 'None detected'
        )

        return {
            'has_exif': bool(has_exif),
            'has_metadata': bool(has_exif or all_raw_tags),
            'camera_make': camera_make,
            'camera_model': camera_model,
            'camera_display': camera_display,
            'lens_model': lens_model,
            'gps_coordinates': gps_coords,
            'date_time': date_display,
            'date_time_original': date_original or (extracted_transit_date if extracted_transit_date else 'Not Available'),
            'timestamp_mismatch': bool(timestamp_mismatch),
            'software_name': software_display,
            'editing_software_detected': bool(editing_detected),
            'ai_metadata_detected': bool(ai_metadata_detected),
            'detected_software_category': software_found,
            'transit_detected': bool(transit_detected),
            'transit_platform': transit_platform,
            'transit_note': transit_note,
            'extracted_transit_date': extracted_transit_date,
            'raw_tags': all_raw_tags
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
        # Use smoothed structural gradients so high-frequency spliced noise isn't mistaken for scene edges
        smooth_gray = cv2.GaussianBlur(gray, (5, 5), 1.5)
        grad_x = cv2.Sobel(smooth_gray, cv2.CV_32F, 1, 0, ksize=3)
        grad_y = cv2.Sobel(smooth_gray, cv2.CV_32F, 0, 1, ksize=3)
        grad_mag = np.sqrt(grad_x**2 + grad_y**2)

        variance_grid = np.zeros((heat_h, heat_w), dtype=np.float32)
        edge_weight_grid = np.ones((heat_h, heat_w), dtype=np.float32)
        flat_variances = []
        flat_coords = []

        for i in range(heat_h):
            for j in range(heat_w):
                y = i * stride
                x = j * stride
                blk = noise_residual[y:y+block_size, x:x+block_size]
                v = float(np.var(blk))
                variance_grid[i, j] = v

                # Collect noise in structurally smooth regions (ignoring true edges / UI borders)
                g_blk = grad_mag[y:y+block_size, x:x+block_size]
                g_mean = float(np.mean(g_blk))
                g_p90 = float(np.percentile(g_blk, 90))
                edge_weight_grid[i, j] = float(np.clip(1.0 - (g_mean - 12.0) / 20.0, 0.10, 1.0))
                if g_mean < 12.0 and g_p90 < 24.0:
                    flat_variances.append(v)
                    flat_coords.append((x, y))

        anomaly_kind = "high"
        if len(flat_variances) >= 10:
            flat_arr = np.array(flat_variances)
            p02 = float(np.percentile(flat_arr, 2))
            p50 = float(np.percentile(flat_arr, 50))
            p95 = float(np.percentile(flat_arr, 95))
            p98 = float(np.percentile(flat_arr, 98))
            mean_var = float(np.mean(flat_arr))
            std_var = float(np.std(flat_arr))

            # 1) High-noise spliced patch detection
            noise_ratio = float(p98 / (p50 + 0.45))
            noise_diff = float(p98 - p50)
            thresh_blk = max(p50 * 4.5 + 2.5, p95 * 0.95, 4.0)

            high_noise_mask = np.zeros((h, w), dtype=np.uint8)
            for (fx, fy), fv in zip(flat_coords, flat_variances):
                if fv >= thresh_blk:
                    high_noise_mask[fy:fy+block_size, fx:fx+block_size] = 255

            k_close = cv2.getStructuringElement(cv2.MORPH_RECT, (29, 29))
            closed_noise = cv2.morphologyEx(high_noise_mask, cv2.MORPH_CLOSE, k_close)
            cnts_n, _ = cv2.findContours(closed_noise, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            max_area = max([cv2.contourArea(c) for c in cnts_n], default=0.0)

            if noise_diff < 8.2:
                high_score = max(5.0, (noise_ratio - 4.0) * 3.5)
            else:
                high_score = 45.0 + (noise_ratio - 12.5) * 4.5 + (noise_diff - 8.2) * 3.0
            if max_area < max(800.0, 0.01 * h * w):
                high_score *= 0.4

            # 2) Selective blur / airbrushed smooth patch detection inside noisy camera photos
            low_score = 5.0
            closed_blur = np.zeros((h, w), dtype=np.uint8)
            low_ratio = float(p50 / (p02 + 0.08))
            if p50 >= 0.22 and p02 <= 0.04 and low_ratio >= 3.2:
                blur_thresh = min(p50 * 0.25, max(p02 * 2.2, 0.06))
                low_mask = np.zeros((h, w), dtype=np.uint8)
                for (fx, fy), fv in zip(flat_coords, flat_variances):
                    if fv <= blur_thresh:
                        low_mask[fy:fy+block_size, fx:fx+block_size] = 255
                closed_blur = cv2.morphologyEx(low_mask, cv2.MORPH_CLOSE, k_close)
                cnts_b, _ = cv2.findContours(closed_blur, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
                max_blur_area = max([cv2.contourArea(c) for c in cnts_b], default=0.0)
                if max_blur_area >= max(800.0, 0.01 * h * w):
                    low_score = min(100.0, max(50.0, 45.0 + (low_ratio - 3.2) * 14.0))

            if low_score > high_score and low_score >= 50.0:
                inconsistency_score = float(min(100.0, low_score))
                closed_noise = closed_blur
                anomaly_kind = "blur"
            else:
                inconsistency_score = float(min(100.0, max(5.0, high_score)))
        else:
            mean_var = float(np.mean(variance_grid))
            std_var = float(np.std(variance_grid))
            inconsistency_score = 5.0
            closed_noise = np.zeros((h, w), dtype=np.uint8)

        is_suspicious = bool(inconsistency_score >= 50.0)

        # Create edge-attenuated noise variance heatmap so text edges don't glow falsely
        vis_grid = variance_grid * edge_weight_grid
        norm_grid = cv2.normalize(vis_grid, None, 0, 255, cv2.NORM_MINMAX).astype(np.uint8)
        resized_heat = cv2.resize(norm_grid, (w, h), interpolation=cv2.INTER_CUBIC)
        if is_suspicious and anomaly_kind == "blur":
            # Highlight the selectively smoothed patch brightly on the heatmap
            blur_glow = cv2.GaussianBlur(closed_noise.astype(np.float32), (31, 31), 0)
            resized_heat = np.maximum(resized_heat, np.clip(blur_glow, 0, 255).astype(np.uint8))
        color_map = cv2.applyColorMap(resized_heat, cv2.COLORMAP_INFERNO)

        # Detect anomalous noise variance zones and outline them with forensic HUD markings
        detected_regions = []
        if is_suspicious:
            closed_mask = cv2.dilate(closed_noise, np.ones((9, 9), np.uint8), iterations=1)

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
    def copy_move_detection(pil_image, output_path, min_spatial_dist=45, min_matches=5, is_flat_graphic=False):
        """
        Detects duplicated / cloned regions within the same image using ORB keypoint clustering,
        Lowe's ratio testing, mutual nearest-neighbor verification, and RANSAC affine estimation.
        Suppresses false positives from 1D periodic textures, text lines, and natural background repetitions.
        """
        img_np = np.array(pil_image.convert('RGB'))
        gray = cv2.cvtColor(img_np, cv2.COLOR_RGB2GRAY)
        h, w = gray.shape

        # Initialize ORB detector
        orb = cv2.ORB_create(nfeatures=2500, fastThreshold=10)
        keypoints, descriptors = orb.detectAndCompute(gray, None)

        annotated_img = cv2.cvtColor(img_np, cv2.COLOR_RGB2BGR)

        if descriptors is None or len(descriptors) < 20:
            # Not enough keypoints
            cv2.imwrite(output_path, annotated_img)
            return {
                'copymove_detected': False,
                'match_count': 0,
                'image_path': output_path,
                'marked_regions_count': 0,
                'has_markings': False,
                'detected_regions': [],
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

                # Hamming distance gate for confident descriptor match (allows light rotation/JPEG drift)
                if m1.distance > 36:
                    continue

                pt1 = np.array(keypoints[qIdx].pt)
                pt2 = np.array(keypoints[tIdx].pt)
                dist = np.linalg.norm(pt1 - pt2)
                if dist < min_spatial_dist:
                    continue

                candidate_pairs.append((pt1, pt2))
                disp_vectors.append(pt2 - pt1)

        clustered_pairs = []

        def validate_cluster(members, min_req, check_scale=False):
            pts1 = np.array([candidate_pairs[idx][0] for idx in members])
            pts2 = np.array([candidate_pairs[idx][1] for idx in members])
            w1, h1 = np.ptp(pts1[:, 0]), np.ptp(pts1[:, 1])
            w2, h2 = np.ptp(pts2[:, 0]), np.ptp(pts2[:, 1])

            # Reject 1D linear text stripes / table grids (require genuine 2D object extent)
            min_dim = 6 if min_matches <= 3 else 24
            if h1 < min_dim or w1 < min_dim or h2 < min_dim or w2 < min_dim:
                return None

            aspect1 = max(w1 / (h1 + 1e-4), h1 / (w1 + 1e-4))
            aspect2 = max(w2 / (h2 + 1e-4), h2 / (w2 + 1e-4))
            if aspect1 > 3.8 or aspect2 > 3.8:
                return None

            if len(members) >= 4:
                M, inliers = cv2.estimateAffinePartial2D(pts1, pts2, method=cv2.RANSAC, ransacReprojThreshold=4.0)
                if M is None or inliers is None:
                    return None
                if check_scale:
                    scale_est = float(np.hypot(M[0, 0], M[1, 0]))
                    if scale_est < 0.65 or scale_est > 1.55:
                        return None
                inlier_count = int(np.sum(inliers))
                if inlier_count >= min_req:
                    inlier_pairs = [candidate_pairs[members[k]] for k in range(len(members)) if inliers[k]]
                    return (inlier_count, inlier_pairs)
            elif len(members) >= min_req:
                return (len(members), [candidate_pairs[idx] for idx in members])
            return None

        # 2A. Translation vector coherence clustering
        if len(disp_vectors) >= min_matches:
            disp_arr = np.array(disp_vectors)
            clusters = []
            visited = set()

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
                res_c = validate_cluster(members, min_matches, check_scale=False)
                if res_c:
                    valid_clusters.append(res_c)

            # 2B. Fallback spatial-proximity clustering for rotated/scaled copy-move clones
            if not valid_clusters and len(candidate_pairs) >= max(min_matches, 6):
                src_pts = np.array([p[0] for p in candidate_pairs])
                s_visited = set()
                spatial_req = max(min_matches, 6)
                for i in range(len(src_pts)):
                    if i in s_visited:
                        continue
                    sdists = np.linalg.norm(src_pts - src_pts[i], axis=1)
                    smembers = np.where(sdists <= 85.0)[0].tolist()
                    if len(smembers) >= spatial_req:
                        s_visited.update(smembers)
                        res_s = validate_cluster(smembers, spatial_req, check_scale=True)
                        if res_s:
                            valid_clusters.append(res_s)

            if valid_clusters:
                _, best_pairs = max(valid_clusters, key=lambda x: x[0])
                clustered_pairs = best_pairs

                # Expand confirmed seed cluster across all ORB candidates using global similarity RANSAC
                # so slightly scaled clones (e.g. 1.2x head+torso) are boxed in full rather than just a tight face core.
                if len(candidate_pairs) > len(clustered_pairs):
                    try:
                        c_pts1 = np.float32([p[0] for p in candidate_pairs])
                        c_pts2 = np.float32([p[1] for p in candidate_pairs])
                        M_orb, inl_orb = cv2.estimateAffinePartial2D(
                            c_pts1, c_pts2, method=cv2.RANSAC, ransacReprojThreshold=10.0
                        )
                        if M_orb is not None and inl_orb is not None:
                            sc_orb = float(np.hypot(M_orb[0, 0], M_orb[1, 0]))
                            if 0.45 <= sc_orb <= 2.25:
                                exp_orb = [candidate_pairs[k] for k in range(len(candidate_pairs)) if inl_orb[k][0]]
                                if len(exp_orb) > len(clustered_pairs):
                                    # Verify expanded cluster keeps genuine alignment with the seed region
                                    seed_c1 = np.mean(np.array([p[0] for p in best_pairs]), axis=0)
                                    exp_c1 = np.mean(np.array([p[0] for p in exp_orb]), axis=0)
                                    exp_c2 = np.mean(np.array([p[1] for p in exp_orb]), axis=0)
                                    seed_c2 = np.mean(np.array([p[1] for p in best_pairs]), axis=0)
                                    if (np.linalg.norm(exp_c1 - seed_c1) < 120.0 and np.linalg.norm(exp_c2 - seed_c2) < 120.0) or (
                                        np.linalg.norm(exp_c1 - seed_c2) < 120.0 and np.linalg.norm(exp_c2 - seed_c1) < 120.0
                                    ):
                                        clustered_pairs = exp_orb
                    except Exception:
                        pass

        # 3. Scale-invariant SIFT + similarity RANSAC (fallback or coverage enrichment for scaled clones)
        # Skip on flat UI graphics/screenshots where repeated UI icons cause false clusters
        if not is_flat_graphic and hasattr(cv2, 'SIFT_create'):
            try:
                sift = cv2.SIFT_create(nfeatures=3000)
                s_kps, s_des = sift.detectAndCompute(gray, None)
                if s_des is not None and len(s_des) >= 20:
                    s_bf = cv2.BFMatcher(cv2.NORM_L2)
                    s_raw = s_bf.knnMatch(s_des, s_des, k=4)
                    s_cand = []
                    for grp in s_raw:
                        q = grp[0].queryIdx
                        q_pt = np.array(s_kps[q].pt)
                        far = [
                            m for m in grp
                            if m.trainIdx != q and float(np.linalg.norm(q_pt - np.array(s_kps[m.trainIdx].pt))) >= min_spatial_dist
                        ]
                        if far and far[0].distance < 150.0 and (len(far) < 2 or far[0].distance < 0.78 * far[1].distance):
                            t_pt = np.array(s_kps[far[0].trainIdx].pt)
                            if q < far[0].trainIdx:
                                s_cand.append((q_pt, t_pt))

                    sift_min_req = max(min_matches, 12)
                    if len(s_cand) >= sift_min_req:
                        pts1 = np.float32([c[0] for c in s_cand])
                        pts2 = np.float32([c[1] for c in s_cand])
                        M_s, inl_s = cv2.estimateAffinePartial2D(
                            pts1, pts2, method=cv2.RANSAC, ransacReprojThreshold=12.0
                        )
                        if M_s is not None and inl_s is not None:
                            scale_s = float(np.hypot(M_s[0, 0], M_s[1, 0]))
                            if 0.45 <= scale_s <= 2.25:
                                inlier_s = [s_cand[k] for k in range(len(s_cand)) if inl_s[k][0]]
                                if len(inlier_s) >= sift_min_req:
                                    p1a = np.array([p[0] for p in inlier_s])
                                    p2a = np.array([p[1] for p in inlier_s])
                                    w1, h1 = np.ptp(p1a[:, 0]), np.ptp(p1a[:, 1])
                                    w2, h2 = np.ptp(p2a[:, 0]), np.ptp(p2a[:, 1])
                                    asp1 = max(w1 / (h1 + 1e-4), h1 / (w1 + 1e-4))
                                    asp2 = max(w2 / (h2 + 1e-4), h2 / (w2 + 1e-4))
                                    if w1 >= 24 and h1 >= 24 and w2 >= 24 and h2 >= 24 and asp1 <= 3.8 and asp2 <= 3.8:
                                        if not clustered_pairs:
                                            clustered_pairs = inlier_s
                                        else:
                                            # Merge SIFT points aligned with the same source/target regions
                                            cur_c1 = np.mean(np.array([p[0] for p in clustered_pairs]), axis=0)
                                            cur_c2 = np.mean(np.array([p[1] for p in clustered_pairs]), axis=0)
                                            s_c1 = np.mean(p1a, axis=0)
                                            s_c2 = np.mean(p2a, axis=0)
                                            if np.linalg.norm(s_c1 - cur_c1) < 120.0 and np.linalg.norm(s_c2 - cur_c2) < 120.0:
                                                clustered_pairs = list(clustered_pairs) + inlier_s
                                            elif np.linalg.norm(s_c1 - cur_c2) < 120.0 and np.linalg.norm(s_c2 - cur_c1) < 120.0:
                                                clustered_pairs = list(clustered_pairs) + [(p[1], p[0]) for p in inlier_s]
            except Exception:
                pass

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
