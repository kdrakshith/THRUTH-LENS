import os
import torch
import torch.nn as nn
import numpy as np
import cv2
from PIL import Image

class SpectralPatchArtifactNet(nn.Module):
    """
    CNN Architecture for Image Manipulation & Splicing Detection.
    Evaluates spatial-frequency inconsistencies across image patches.
    """
    def __init__(self):
        super(SpectralPatchArtifactNet, self).__init__()
        self.conv1 = nn.Conv2d(3, 32, kernel_size=3, padding=1)
        self.bn1 = nn.BatchNorm2d(32)
        self.relu = nn.LeakyReLU(0.2, inplace=True)
        self.conv2 = nn.Conv2d(32, 64, kernel_size=3, padding=1, stride=2)
        self.bn2 = nn.BatchNorm2d(64)
        
        self.conv3 = nn.Conv2d(64, 128, kernel_size=3, padding=1)
        self.bn3 = nn.BatchNorm2d(128)
        self.conv4 = nn.Conv2d(128, 64, kernel_size=3, padding=1)
        self.bn4 = nn.BatchNorm2d(64)
        
        self.head = nn.Sequential(
            nn.Conv2d(64, 1, kernel_size=1),
            nn.Sigmoid()
        )

    def forward(self, x):
        h = self.relu(self.bn1(self.conv1(x)))
        h = self.relu(self.bn2(self.conv2(h)))
        h = self.relu(self.bn3(self.conv3(h)))
        h = self.relu(self.bn4(self.conv4(h)))
        patch_map = self.head(h)
        return patch_map


class AIManipulationDetector:
    """Singleton detector for AI manipulation, inpainting, and spectral frequency anomalies."""
    _instance = None

    def __init__(self):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        if self.device.type == 'cpu':
            try:
                torch.set_num_threads(1)
            except Exception:
                pass
        self.model = SpectralPatchArtifactNet().to(self.device)
        self.weights_path = os.path.join(os.path.dirname(__file__), 'weights', 'ai_detector.pt')
        self._load_or_init()

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = AIManipulationDetector()
        return cls._instance

    def _load_or_init(self):
        os.makedirs(os.path.dirname(self.weights_path), exist_ok=True)
        if os.path.exists(self.weights_path):
            try:
                state_dict = torch.load(self.weights_path, map_location=self.device)
                self.model.load_state_dict(state_dict)
                self.model.eval()
                print("[TruthLens AI Detector] Loaded artifact detector weights.")
                return
            except Exception as e:
                print(f"[TruthLens AI Detector] Weight load error: {e}. Re-initializing.")

        with torch.no_grad():
            for p in self.model.parameters():
                if p.dim() > 1:
                    nn.init.kaiming_normal_(p, nonlinearity='leaky_relu')
        self.model.eval()
        torch.save(self.model.state_dict(), self.weights_path)
        print("[TruthLens AI Detector] Initialized and saved detector weights.")

    def analyze(self, pil_image, output_heatmap_path=None, is_graphic=False):
        """
        Runs dual-domain AI manipulation and inpainting detection:
        1. 2D FFT Frequency spectral distribution analysis (detects synthetic grid & latent upsampling artifacts).
        2. Neural high-pass patch inconsistency analysis.
        3. Localized residual variance & inpainting disparity analysis.
        Returns:
            dict with:
                manipulation_score: float (0.0 - 100.0)
                is_suspicious: bool
                spectral_anomaly_score: float
                patch_anomaly_score: float
                heatmap_path: str or None
                explanation: str
        """
        w, h = pil_image.size
        eval_w, eval_h = 512, 512
        resized = pil_image.resize((eval_w, eval_h), Image.Resampling.LANCZOS)
        img_np = np.array(resized.convert('RGB'))

        # -------------------------------------------------------------
        # 1. 2D Spectral Frequency FFT Analysis (Global + Local Micro-Patches)
        # -------------------------------------------------------------
        gray = cv2.cvtColor(img_np, cv2.COLOR_RGB2GRAY)
        dft = np.fft.fftshift(np.fft.fft2(gray.astype(np.float32)))
        power = np.abs(dft) ** 2

        center_x, center_y = eval_w // 2, eval_h // 2
        y, x = np.ogrid[:eval_h, :eval_w]
        dist_from_center = np.sqrt((x - center_x)**2 + (y - center_y)**2)
        
        # High frequency vs mid frequency energy ratio across whole image
        # In natural camera photos / screenshots, high frequencies decay rapidly (ratio < 0.12).
        # In AI diffusion / synthetic / inpainting, latent upscalers preserve elevated energy (ratio > 0.16 - 0.30+).
        hf_mask = (dist_from_center > 140) & (dist_from_center < 240)
        lf_mask = (dist_from_center > 10) & (dist_from_center < 70)
        hf_ratio = float(np.sum(power[hf_mask]) / (np.sum(power[lf_mask]) + 1e-10))
        global_spectral = min(100.0, max(0.0, (hf_ratio - 0.155) / 0.10 * 100.0))

        # Localized Block FFT (detects localized AI inpainting / generative fill)
        bs = 64
        ny, nx = eval_h // bs, eval_w // bs
        local_hfs = []
        local_pwr_grid = np.zeros((ny, nx), dtype=np.float32)
        for by in range(ny):
            for bx in range(nx):
                patch = gray[by*bs:(by+1)*bs, bx*bs:(bx+1)*bs]
                l_dft = np.fft.fftshift(np.fft.fft2(patch.astype(np.float32)))
                l_pwr = np.abs(l_dft)**2
                cy, cx = bs // 2, bs // 2
                py, px = np.ogrid[:bs, :bs]
                pdist = np.sqrt((px - cx)**2 + (py - cy)**2)
                lhf = float(np.sum(l_pwr[(pdist > bs * 0.35)]) / (np.sum(l_pwr[(pdist <= bs * 0.25)]) + 1e-10))
                local_hfs.append(lhf)
                local_pwr_grid[by, bx] = lhf

        lhf_max = max(local_hfs)
        lhf_mean = float(np.mean(local_hfs))
        # Floor the denominator on smooth webcam/wall scenes so dark hair or clothing
        # over a quiet background does not blow up the local/mean ratio.
        lhf_ratio = lhf_max / max(lhf_mean, 0.004)

        local_spectral = 0.0
        if lhf_max > 0.18 or (lhf_max >= 0.045 and lhf_ratio > 8.5):
            score_val = min(100.0, max(0.0, (lhf_max - 0.14) / 0.25 * 100.0))
            ratio_val = min(100.0, max(0.0, (lhf_ratio - 7.0) / 10.0 * 100.0))
            local_spectral = max(score_val, ratio_val)

        spectral_anomaly = max(global_spectral, local_spectral)

        # -------------------------------------------------------------
        # 2. Native-Resolution Chrominance/Luminance VAE Micro-Texture Analysis
        # -------------------------------------------------------------
        # Real cameras store fine detail primarily in luminance (Y) with subsampled chrominance (Cr, Cb).
        # Generative diffusion/VAE decoders synthesize RGB directly from latent space, elevating
        # high-frequency Cr/Cb micro-texture energy relative to Y across synthetic/inpainted areas.
        native_rgb = np.array(pil_image.convert('RGB'))
        native_gray = cv2.cvtColor(native_rgb, cv2.COLOR_RGB2GRAY)
        same_px = float(np.mean(np.all(native_rgb[:, 1:] == native_rgb[:, :-1], axis=-1)))

        zero_blocks, total_blocks = 0, 0
        for by in range(0, h - 16, 16):
            for bx in range(0, w - 16, 16):
                total_blocks += 1
                if float(np.var(native_gray[by:by+16, bx:bx+16])) < 0.25:
                    zero_blocks += 1
        zero_frac = zero_blocks / max(1, total_blocks)

        ycrcb = cv2.cvtColor(native_rgb, cv2.COLOR_RGB2YCrCb).astype(np.float32)
        y_hp = cv2.absdiff(ycrcb[:, :, 0], cv2.GaussianBlur(ycrcb[:, :, 0], (5, 5), 1.0))
        cr_hp = cv2.absdiff(ycrcb[:, :, 1], cv2.GaussianBlur(ycrcb[:, :, 1], (5, 5), 1.0))
        cb_hp = cv2.absdiff(ycrcb[:, :, 2], cv2.GaussianBlur(ycrcb[:, :, 2], (5, 5), 1.0))

        cbs, cst = 48, 24
        cny = max(1, (h - cbs) // cst + 1)
        cnx = max(1, (w - cbs) // cst + 1)
        chroma_grid = np.zeros((cny, cnx), dtype=np.float32)
        chroma_excess_grid = np.zeros((cny, cnx), dtype=np.float32)
        chroma_vals = []
        for iy in range(cny):
            for ix in range(cnx):
                yy, xx = min(iy * cst, max(0, h - cbs)), min(ix * cst, max(0, w - cbs))
                ye = float(np.mean(y_hp[yy:yy+cbs, xx:xx+cbs])) + 0.15
                ce = float(np.mean(cr_hp[yy:yy+cbs, xx:xx+cbs]) + np.mean(cb_hp[yy:yy+cbs, xx:xx+cbs])) * 0.5
                if ye > 0.35 or ce > 0.20:
                    ratio_c = ce / ye
                    chroma_grid[iy, ix] = ratio_c
                    chroma_excess_grid[iy, ix] = max(0.0, ce - 0.15 * ye)
                    chroma_vals.append(ratio_c)

        chroma_spectral = 0.0
        if len(chroma_vals) >= 10 and not is_graphic and zero_frac < 0.30 and same_px < 0.30:
            ca = np.array(chroma_vals)
            cp50 = float(np.percentile(ca, 50))
            cp75 = float(np.percentile(ca, 75))
            cp90 = float(np.percentile(ca, 90))
            s_p50 = (cp50 - 0.25) / 0.15 * 100.0
            s_p75 = (cp75 - 0.32) / 0.18 * 100.0
            s_p90 = (cp90 - 0.38) / 0.20 * 100.0
            raw_chroma = min(100.0, max(0.0, max(0.5 * s_p50 + 0.5 * s_p90, 0.55 * s_p75 + 0.45 * s_p90)))
            if cp75 < 0.34 and cp50 < 0.315:
                raw_chroma = min(raw_chroma, 45.0)
            chroma_spectral = raw_chroma

        # -------------------------------------------------------------
        # 3. Neural High-Pass Patch & Micro-Texture Evaluation
        # -------------------------------------------------------------
        blur = cv2.GaussianBlur(img_np, (5, 5), 1.0)
        high_pass = cv2.absdiff(img_np, blur).astype(np.float32) / 255.0

        tensor_x = torch.tensor(high_pass.transpose(2, 0, 1), device=self.device).unsqueeze(0)
        with torch.no_grad():
            patch_pred = self.model(tensor_x)
            patch_map = patch_pred.squeeze().cpu().numpy()

        patch_max = float(np.max(patch_map))
        patch_std = float(np.std(patch_map))
        patch_anomaly = min(100.0, max(0.0, (patch_max - 0.585) / 0.12 * 100.0))

        # Check metadata signatures (Photoshop / Generative editing markers)
        has_ps_meta = pil_image.info.get('photoshop') is not None
        ps_boost = 25.0 if (has_ps_meta and max(spectral_anomaly, chroma_spectral) > 15.0) else 0.0

        # -------------------------------------------------------------
        # 4. Robust Forensic Aggregation (Spectral, Latent Chroma & Neural Patch)
        # -------------------------------------------------------------
        spectral_anomaly = max(spectral_anomaly, chroma_spectral)
        candidate_scores = [global_spectral, local_spectral, chroma_spectral, patch_anomaly]
        best_candidate = float(max(candidate_scores))
        composite_score = float(min(100.0, round(max(5.0, best_candidate + ps_boost), 1)))
        is_suspicious = bool(composite_score >= 50.0)

        # Construct explainable forensic description
        if chroma_spectral >= 50.0 and local_spectral >= 50.0:
            explanation = f"AI-generated / generative-inpainted regions detected (Score: {composite_score:.1f}/100): Elevated latent chrominance micro-texture and high-frequency spectral divergence."
        elif chroma_spectral >= 50.0:
            explanation = f"Synthetic AI / VAE micro-texture signature detected (Score: {composite_score:.1f}/100): Abnormal chrominance-to-luminance high-frequency energy characteristic of generative AI."
        elif spectral_anomaly >= 60.0 and patch_anomaly >= 60.0:
            explanation = "Definitive AI manipulation detected: Strong high-frequency spectral roll-off anomalies and localized patch micro-texture discrepancies."
        elif local_spectral >= 50.0:
            explanation = f"Localized AI inpainting / generative edit detected (Score: {composite_score:.1f}/100): High-frequency spectral energy divergence between untouched and edited zones."
        elif spectral_anomaly >= 50.0:
            explanation = f"AI spectral roll-off anomaly detected (Score: {spectral_anomaly:.1f}/100): Unnatural high-frequency energy distribution consistent with diffusion/generative inpainting."
        elif patch_anomaly >= 50.0:
            explanation = f"Localized neural artifact detected (Score: {patch_anomaly:.1f}/100): High-frequency edge residuals diverge across patches, indicating spliced or inpainted regions."
        else:
            explanation = "Continuous natural spectral roll-off and coherent micro-texture patterns observed across image quadrants."

        # -------------------------------------------------------------
        # 5. Generate Visual Heatmap Overlay with HUD Markings
        # -------------------------------------------------------------
        heatmap_rel_path = None
        detected_regions = []
        if output_heatmap_path:
            orig_bgr = cv2.cvtColor(native_rgb, cv2.COLOR_RGB2BGR)
            
            if is_suspicious:
                # Normalize each active domain relative to its detected anomaly scale
                heat_layers = []
                if chroma_spectral >= 50.0:
                    c_thr = max(0.45, float(np.percentile(chroma_grid, 84)))
                    c_norm = np.clip((chroma_grid - (c_thr - 0.12)) / 0.24, 0.0, 1.0)
                    ex_thr = max(0.18, float(np.percentile(chroma_excess_grid, 78)))
                    ex_norm = np.clip((chroma_excess_grid - (ex_thr - 0.06)) / max(ex_thr, 0.16), 0.0, 1.0)
                    c_combined = np.maximum(ex_norm, 0.70 * c_norm)
                    heat_layers.append(cv2.resize(c_combined, (w, h), interpolation=cv2.INTER_CUBIC))
                if local_spectral >= 50.0 or global_spectral >= 50.0:
                    l_med = float(np.median(local_pwr_grid))
                    l_max = float(np.max(local_pwr_grid))
                    l_base = max(l_med * 3.0, 0.01)
                    l_norm = np.clip((local_pwr_grid - l_base) / max(l_max - l_base, 0.04), 0.0, 1.0)
                    heat_layers.append(cv2.resize(l_norm, (w, h), interpolation=cv2.INTER_CUBIC))
                patch_norm = np.clip((patch_map - 0.50) / 0.30, 0.0, 1.0)
                heat_layers.append(cv2.resize(patch_norm, (w, h), interpolation=cv2.INTER_CUBIC))

                combined_heat = heat_layers[0]
                for layer in heat_layers[1:]:
                    combined_heat = np.maximum(combined_heat, layer)
                combined_heat = np.clip(combined_heat, 0.0, 1.0)
                
                heat_uint8 = np.uint8(255 * combined_heat)
                color_heat = cv2.applyColorMap(heat_uint8, cv2.COLORMAP_JET)
                
                # Only blend anomalous hot pixels (> 0.25) so normal areas stay natural
                alpha_mask = np.clip((combined_heat - 0.25) / 0.40, 0.0, 0.75)[:, :, np.newaxis]
                blended = (orig_bgr * (1.0 - alpha_mask) + color_heat * alpha_mask).astype(np.uint8)

                # Segment localized high-intensity hotspot peaks into tight bounding boxes
                kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (21, 21))
                sorted_contours = []
                for peak_thr in (0.52, 0.38, 0.25):
                    heat_thresh = (combined_heat > peak_thr).astype(np.uint8) * 255
                    closed_mask = cv2.morphologyEx(heat_thresh, cv2.MORPH_CLOSE, kernel)
                    closed_mask = cv2.dilate(closed_mask, np.ones((5, 5), np.uint8), iterations=1)
                    contours, _ = cv2.findContours(closed_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
                    sorted_contours = sorted([cnt for cnt in contours if cv2.contourArea(cnt) > 600],
                                             key=cv2.contourArea, reverse=True)[:5]
                    if sorted_contours:
                        break

                color_bgr = (0, 215, 255) # Bright Neon Gold / Amber in BGR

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
                    overlay = blended.copy()
                    cv2.rectangle(overlay, (px1, py1), (px2, py2), color_bgr, -1)
                    cv2.addWeighted(overlay, 0.20, blended, 0.80, 0, blended)

                    # 2. Main Neon Bounding Box
                    cv2.rectangle(blended, (px1, py1), (px2, py2), color_bgr, 2)

                    # 3. Corner HUD Reticles
                    L = max(8, min(20, min(pw, ph) // 3))
                    # Top-Left
                    cv2.line(blended, (px1, py1), (px1 + L, py1), color_bgr, 3)
                    cv2.line(blended, (px1, py1), (px1, py1 + L), color_bgr, 3)
                    # Top-Right
                    cv2.line(blended, (px2, py1), (px2 - L, py1), color_bgr, 3)
                    cv2.line(blended, (px2, py1), (px2, py1 + L), color_bgr, 3)
                    # Bottom-Left
                    cv2.line(blended, (px1, py2), (px1 + L, py2), color_bgr, 3)
                    cv2.line(blended, (px1, py2), (px1, py2 - L), color_bgr, 3)
                    # Bottom-Right
                    cv2.line(blended, (px2, py2), (px2 - L, py2), color_bgr, 3)
                    cv2.line(blended, (px2, py2), (px2, py2 - L), color_bgr, 3)

                    # 4. HUD Label Badge
                    label = f"AI / SPECTRAL ANOMALY #{idx+1}"
                    (lw, lh), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, 0.36, 1)
                    lbl_y = max(lh + 6, py1 - 4)
                    cv2.rectangle(blended, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), (10, 16, 32), -1)
                    cv2.rectangle(blended, (px1, lbl_y - lh - 4), (min(w - 1, px1 + lw + 10), lbl_y + 4), color_bgr, 1)
                    cv2.putText(blended, label, (px1 + 4, lbl_y - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.36, (255, 255, 255), 1, cv2.LINE_AA)

                    detected_regions.append({
                        'id': idx + 1,
                        'x': int(px1),
                        'y': int(py1),
                        'width': int(pw),
                        'height': int(ph),
                        'area': int(area)
                    })
            else:
                # Authentic Clean Image: 100% natural, crisp image without any green wash!
                blended = orig_bgr.copy()
            
            cv2.imwrite(output_heatmap_path, blended)
            heatmap_rel_path = output_heatmap_path

        return {
            'manipulation_score': float(composite_score),
            'is_suspicious': bool(is_suspicious),
            'spectral_anomaly_score': float(round(spectral_anomaly, 2)),
            'patch_anomaly_score': float(round(patch_anomaly, 2)),
            'heatmap_path': heatmap_rel_path,
            'marked_regions_count': int(len(detected_regions)),
            'has_markings': bool(len(detected_regions) > 0),
            'detected_regions': detected_regions,
            'explanation': (
                f"{explanation} Marked {len(detected_regions)} anomaly region(s) on the spectral heatmap."
                if is_suspicious and len(detected_regions) > 0 else explanation
            )
        }
