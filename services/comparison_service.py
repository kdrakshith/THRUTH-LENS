import os
import cv2
import numpy as np
from PIL import Image, ImageOps
from skimage.metrics import structural_similarity as compare_ssim

class ComparisonService:
    """
    Side-by-side Visual & Mathematical Comparison between Query Image and Registered Original.
    Calculates Structural Similarity (SSIM), Mean Squared Error (MSE), and generates Diff Heatmap.
    """

    @staticmethod
    def compare_images(orig_pil, query_pil, output_diff_path=None, max_dim=1024):
        """
        Compares original and query PIL images.
        Normalizes EXIF orientation, aligns dimensions if necessary, caps heavy SSIM/heatmap
        work to max_dim to keep memory low, and computes SSIM and diff heatmap.
        """
        orig_pil = ImageOps.exif_transpose(orig_pil)
        query_pil = ImageOps.exif_transpose(query_pil)
        orig_w, orig_h = orig_pil.size
        query_w, query_h = query_pil.size
        dimension_match = (orig_w, orig_h) == (query_w, query_h)

        # Downscale working copies to max_dim for memory-safe SSIM & diff heatmap
        scale = min(1.0, float(max_dim) / max(orig_w, orig_h))
        work_w = max(16, int(round(orig_w * scale)))
        work_h = max(16, int(round(orig_h * scale)))

        orig_work = orig_pil.resize((work_w, work_h), Image.Resampling.LANCZOS) if scale < 1.0 else orig_pil
        if (work_w, work_h) != (query_w, query_h):
            query_aligned = query_pil.resize((work_w, work_h), Image.Resampling.LANCZOS)
        else:
            query_aligned = query_pil

        orig_np = np.array(orig_work.convert('RGB'))
        query_np = np.array(query_aligned.convert('RGB'))

        # Grayscale conversion for SSIM
        orig_gray = cv2.cvtColor(orig_np, cv2.COLOR_RGB2GRAY)
        query_gray = cv2.cvtColor(query_np, cv2.COLOR_RGB2GRAY)

        # Structural Similarity Index (SSIM)
        ssim_val, ssim_diff = compare_ssim(orig_gray, query_gray, full=True)
        ssim_score = float(ssim_val)

        # Absolute Pixel Difference
        abs_diff = cv2.absdiff(orig_np, query_np)
        diff_gray = cv2.cvtColor(abs_diff, cv2.COLOR_RGB2GRAY)

        # Count altered pixels (differentiating localized tampering from uniform resampling/compression)
        if not dimension_match:
            struct_diff = (1.0 - ssim_diff)
            altered_mask = (struct_diff > 0.42) & (diff_gray > 28)
        else:
            altered_mask = diff_gray > 18

        altered_pixel_count = int(np.sum(altered_mask))
        total_pixels = work_w * work_h
        altered_percentage = round((altered_pixel_count / total_pixels) * 100.0, 2)

        # Generate Difference Heatmap
        diff_rel_path = None
        detected_regions = []
        if output_diff_path:
            diff_dir = os.path.dirname(output_diff_path)
            if diff_dir:
                os.makedirs(diff_dir, exist_ok=True)
            # Create a highlight map: original image in grayscale with red highlights on modified areas
            gray_orig_bgr = cv2.cvtColor(orig_gray, cv2.COLOR_GRAY2BGR)
            
            # Apply color to altered pixels (Bright Red)
            highlight_bgr = gray_orig_bgr.copy()
            highlight_bgr[altered_mask] = [0, 0, 255] # Red in BGR

            # Smooth blending
            blended_diff = cv2.addWeighted(gray_orig_bgr, 0.4, highlight_bgr, 0.6, 0)
            
            # Group modified patches and draw high-tech forensic HUD markings
            kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (15, 15))
            closed_mask = cv2.morphologyEx(altered_mask.astype(np.uint8), cv2.MORPH_CLOSE, kernel)
            contours, _ = cv2.findContours(closed_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)

            significant_contours = sorted([cnt for cnt in contours if cv2.contourArea(cnt) > 120],
                                          key=cv2.contourArea, reverse=True)[:8]

            color_bgr = (0, 215, 255) # Bright Neon Gold / Yellow in BGR

            for idx, cnt in enumerate(significant_contours):
                area = float(cv2.contourArea(cnt))
                x, y, w, h = cv2.boundingRect(cnt)

                pad = 4
                px1 = max(0, x - pad)
                py1 = max(0, y - pad)
                px2 = min(work_w - 1, x + w + pad)
                py2 = min(work_h - 1, y + h + pad)
                pw = px2 - px1
                ph = py2 - py1

                # Main Bounding Box
                cv2.rectangle(blended_diff, (px1, py1), (px2, py2), color_bgr, 2)

                # Corner HUD Reticles
                L = max(6, min(18, min(pw, ph) // 3))
                cv2.line(blended_diff, (px1, py1), (px1 + L, py1), color_bgr, 3)
                cv2.line(blended_diff, (px1, py1), (px1, py1 + L), color_bgr, 3)
                cv2.line(blended_diff, (px2, py1), (px2 - L, py1), color_bgr, 3)
                cv2.line(blended_diff, (px2, py1), (px2, py1 + L), color_bgr, 3)
                cv2.line(blended_diff, (px1, py2), (px1 + L, py2), color_bgr, 3)
                cv2.line(blended_diff, (px1, py2), (px1, py2 - L), color_bgr, 3)
                cv2.line(blended_diff, (px2, py2), (px2 - L, py2), color_bgr, 3)
                cv2.line(blended_diff, (px2, py2), (px2, py2 - L), color_bgr, 3)

                # HUD Label Pill
                label = f"ALTERED REGION #{idx+1}"
                (lw, lh), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, 0.38, 1)
                lbl_y = max(lh + 5, py1 - 4)
                cv2.rectangle(blended_diff, (px1, lbl_y - lh - 4), (min(work_w - 1, px1 + lw + 10), lbl_y + 4), (10, 16, 32), -1)
                cv2.rectangle(blended_diff, (px1, lbl_y - lh - 4), (min(work_w - 1, px1 + lw + 10), lbl_y + 4), color_bgr, 1)
                cv2.putText(blended_diff, label, (px1 + 4, lbl_y - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.38, (255, 255, 255), 1, cv2.LINE_AA)

                detected_regions.append({
                    'id': idx + 1,
                    'x': int(px1),
                    'y': int(py1),
                    'width': int(pw),
                    'height': int(ph),
                    'area': int(area)
                })

            cv2.imwrite(output_diff_path, blended_diff)
            diff_rel_path = output_diff_path

        # Determine comparison verdict
        has_localized_tampering = len(detected_regions) > 0 and any(r.get('area', 0) >= 60 for r in detected_regions)

        if has_localized_tampering:
            verdict_label = f"Confirmed Tampering Detected ({len(detected_regions)} Altered Regions)"
            is_tampered = True
        elif ssim_score >= 0.995 and altered_percentage < 0.05:
            verdict_label = "Identical or Imperceptible Difference"
            is_tampered = False
        elif not dimension_match and ssim_score >= 0.78 and altered_percentage < 3.5 and not has_localized_tampering:
            verdict_label = "Resolution Downscaled / Messaging Platform Re-encoding"
            is_tampered = False
        elif ssim_score >= 0.92 and altered_percentage < 1.5 and len(detected_regions) == 0:
            verdict_label = "Minor Compression / Format Re-encoding"
            is_tampered = False
        else:
            verdict_label = "Significant Structural Discrepancy (Tampered)"
            is_tampered = True

        return {
            'ssim': float(round(ssim_score, 4)),
            'ssim_percentage': float(round(max(0.0, ssim_score * 100.0), 2)),
            'altered_pixel_count': int(altered_pixel_count),
            'altered_percentage': float(altered_percentage),
            'dimension_match': bool(dimension_match),
            'original_dimensions': f"{orig_w}x{orig_h}",
            'query_dimensions': f"{query_w}x{query_h}",
            'verdict_label': verdict_label,
            'is_tampered': bool(is_tampered),
            'diff_image_path': diff_rel_path,
            'marked_regions_count': int(len(detected_regions)) if output_diff_path and 'detected_regions' in locals() else 0,
            'detected_regions': detected_regions if output_diff_path and 'detected_regions' in locals() else []
        }
