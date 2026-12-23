import io
import unittest
import os
import numpy as np
import cv2
from PIL import Image, PngImagePlugin
from services.forensic_service import ForensicService
from config import Config

class TestForensics(unittest.TestCase):
    def setUp(self):
        self.cache_dir = Config.FORENSIC_CACHE_FOLDER
        os.makedirs(self.cache_dir, exist_ok=True)
        
        # Create a textured image
        img = np.zeros((300, 300, 3), dtype=np.uint8)
        cv2.circle(img, (150, 150), 60, (200, 100, 50), -1)
        cv2.putText(img, "ORIGINAL", (80, 150), cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 255), 2)
        # Add texture noise
        noise = np.random.randint(-15, 15, (300, 300, 3), dtype=np.int16)
        img = np.clip(img.astype(np.int16) + noise, 0, 255).astype(np.uint8)
        self.clean_pil = Image.fromarray(img)

        # Create a copy-move tampered image (clone a 60x60 block to another position)
        tampered_img = img.copy()
        patch = tampered_img[100:160, 100:160].copy()
        tampered_img[200:260, 200:260] = patch
        self.tampered_pil = Image.fromarray(tampered_img)

    def test_ela(self):
        output_path = os.path.join(self.cache_dir, "test_ela.jpg")
        res = ForensicService.error_level_analysis(self.clean_pil, output_path)
        self.assertIn('anomaly_score', res)
        self.assertTrue(os.path.exists(output_path))
        print(f"[Test ELA] Clean image score: {res['anomaly_score']}")

    def test_noise_analysis(self):
        output_path = os.path.join(self.cache_dir, "test_noise.jpg")
        res = ForensicService.noise_analysis(self.clean_pil, output_path)
        self.assertIn('inconsistency_score', res)
        self.assertTrue(os.path.exists(output_path))
        print(f"[Test Noise] Clean image noise inconsistency: {res['inconsistency_score']}")

    def test_copymove_detection(self):
        output_path = os.path.join(self.cache_dir, "test_copymove.jpg")
        res = ForensicService.copy_move_detection(self.tampered_pil, output_path, min_spatial_dist=30, min_matches=3)
        self.assertIn('copymove_detected', res)
        self.assertTrue(os.path.exists(output_path))
        print(f"[Test CopyMove] Detected: {res['copymove_detected']}, Match count: {res['match_count']}")

    def test_metadata_exif_sanitization_and_nested_ifd(self):
        # Build JPEG with null-padded EXIF strings, binary padding tag 59932, nested Exif & GPS IFDs
        exif = Image.Exif()
        exif[271] = "samsung\x00\x00\x00\x00"
        exif[272] = "Galaxy A15 5G\x00\x00\x00"
        exif[270] = "\x00\x00\x00\x00"
        exif[305] = "MediaTek Camera Application\x00\x00"
        exif[306] = "2025:07:17 12:43:39"  # 2s after DateTimeOriginal (HDR save lag)
        exif[59932] = b"\x1c\xea\x00\x00\x00\x10"
        exif[34665] = {
            36867: "2025:07:17 12:43:37",
            37510: b"ASCII\x00\x00\x00Captured outside",
            42036: "24mm f/1.8\x00\x00",
        }
        exif[34853] = {
            0: b"\x02\x02\x00\x00",
            1: "N",
            2: (12.0, 21.0, 57.0),
            3: "E",
            4: (76.0, 41.0, 16.8),
        }

        buf = io.BytesIO()
        self.clean_pil.save(buf, format="JPEG", exif=exif)
        buf.seek(0)
        img = Image.open(buf)

        meta = ForensicService.analyze_metadata(img, filename="20250717_124337.jpg")
        self.assertTrue(meta['has_exif'])
        self.assertEqual(meta['camera_make'], "samsung")
        self.assertEqual(meta['camera_model'], "Galaxy A15 5G")
        self.assertEqual(meta['camera_display'], "samsung Galaxy A15 5G")
        self.assertEqual(meta['software_name'], "MediaTek Camera Application")
        self.assertFalse(meta['editing_software_detected'])
        self.assertFalse(meta['timestamp_mismatch'])
        self.assertEqual(meta['lens_model'], "24mm f/1.8")
        self.assertIn("Captured outside", meta['raw_tags'].get('UserComment', ''))
        self.assertIn('GPS.Coordinates', meta['raw_tags'])
        self.assertNotIn('59932', meta['raw_tags'])
        self.assertNotIn('ImageDescription', meta['raw_tags'])
        self.assertNotIn('ExifOffset', meta['raw_tags'])

    def test_metadata_png_and_xmp_software_and_transit_dedup(self):
        png_info = PngImagePlugin.PngInfo()
        png_info.add_text("Software", "Adobe Photoshop 25.0 (Windows)")
        png_info.add_text(
            "XML:com.adobe.xmp",
            '<x:xmpmeta><rdf:RDF><rdf:Description xmp:CreatorTool="Canva" exif:DateTimeOriginal="2025:01:01 10:00:00" xmp:ModifyDate="2025:01:05 15:00:00"/></rdf:RDF></x:xmpmeta>'
        )
        buf = io.BytesIO()
        self.clean_pil.save(buf, format="PNG", pnginfo=png_info)
        buf.seek(0)
        img = Image.open(buf)

        meta = ForensicService.analyze_metadata(img, filename="export.png")
        self.assertTrue(meta['has_metadata'])
        self.assertTrue(meta['editing_software_detected'])
        self.assertEqual(meta['detected_software_category'], "Adobe Photoshop")
        self.assertEqual(meta['software_name'], "Adobe Photoshop 25.0 (Windows)")
        self.assertTrue(meta['timestamp_mismatch'])

        # Stripped WhatsApp filename should not duplicate camera string
        wa_meta = ForensicService.analyze_metadata(self.clean_pil, filename="WhatsApp_Image_2026-11-14_at_9.05.38_PM.jpeg")
        self.assertTrue(wa_meta['transit_detected'])
        self.assertEqual(wa_meta['camera_display'], "Not Specified (Stripped in Transit)")

    def test_ela_and_noise_detect_unregistered_spliced_patch(self):
        # Smooth sky/gradient photo saved at Q=75, then spliced with a higher-noise patch
        h, w = 360, 480
        grad_x = np.linspace(40, 180, w, dtype=np.uint8)
        base = np.tile(grad_x, (h, 1))
        rgb = np.stack([base, np.clip(base + 10, 0, 255), np.clip(base + 20, 0, 255)], axis=-1).astype(np.uint8)
        buf = io.BytesIO()
        Image.fromarray(rgb).save(buf, format='JPEG', quality=75)
        buf.seek(0)
        spliced_arr = np.array(Image.open(buf))
        # Splice a 140x140 noisy region in the center
        noise_patch = np.clip(spliced_arr[110:250, 170:310].astype(np.int16) + np.random.randint(-20, 20, (140, 140, 3)), 0, 255).astype(np.uint8)
        spliced_arr[110:250, 170:310] = noise_patch
        spliced_im = Image.fromarray(spliced_arr)

        ela_out = os.path.join(self.cache_dir, "test_splice_ela.jpg")
        noise_out = os.path.join(self.cache_dir, "test_splice_noise.jpg")
        ela_res = ForensicService.error_level_analysis(spliced_im, ela_out)
        noise_res = ForensicService.noise_analysis(spliced_im, noise_out)

        self.assertTrue(ela_res['is_suspicious'], f"ELA should flag spliced patch, got {ela_res['anomaly_score']}")
        self.assertGreater(ela_res['marked_regions_count'], 0)
        self.assertTrue(noise_res['is_suspicious'], f"Noise analysis should flag spliced patch, got {noise_res['inconsistency_score']}")
        self.assertGreater(noise_res['marked_regions_count'], 0)

    def test_ai_detector_marks_regions_when_suspicious(self):
        from models.ai_detector import AIManipulationDetector
        det = AIManipulationDetector.get_instance()

        # Simulate latent VAE chrominance micro-texture anomaly on smooth photo
        h, w = 256, 256
        base = np.tile(np.linspace(60, 180, w, dtype=np.uint8), (h, 1))
        ycrcb = np.zeros((h, w, 3), dtype=np.uint8)
        ycrcb[:, :, 0] = base
        ycrcb[:, :, 1] = np.clip(128 + np.random.randint(-12, 12, (h, w)), 0, 255).astype(np.uint8)
        ycrcb[:, :, 2] = np.clip(128 + np.random.randint(-12, 12, (h, w)), 0, 255).astype(np.uint8)
        rgb = cv2.cvtColor(ycrcb, cv2.COLOR_YCrCb2RGB)
        ai_im = Image.fromarray(rgb)

        ai_out = os.path.join(self.cache_dir, "test_ai_vae.jpg")
        res = det.analyze(ai_im, ai_out)
        self.assertTrue(res['is_suspicious'], f"AI detector should flag elevated chroma micro-texture, got {res}")
        self.assertGreater(res['marked_regions_count'], 0)
        self.assertTrue(os.path.exists(ai_out))

    def test_noise_detects_selective_blur_patch(self):
        # Smooth camera-like frame with subtle uniform sensor noise + selective Gaussian blur patch
        rng = np.random.default_rng(42)
        h, w = 360, 480
        grad = np.tile(np.linspace(70, 170, w, dtype=np.float32), (h, 1))
        noise = rng.normal(0.0, 1.3, (h, w))
        base = np.clip(grad + noise, 0, 255).astype(np.uint8)
        rgb = np.stack([base, base, base], axis=-1)
        rgb[100:240, 160:300] = cv2.GaussianBlur(rgb[100:240, 160:300], (15, 15), 4.0)
        blur_im = Image.fromarray(rgb)

        out = os.path.join(self.cache_dir, "test_blur_noise.jpg")
        res = ForensicService.noise_analysis(blur_im, out)
        self.assertTrue(res['is_suspicious'], f"Noise analysis should flag selectively blurred patch, got {res}")
        self.assertGreater(res['marked_regions_count'], 0)

    def test_copymove_rotated_clone_detection(self):
        # Richly textured 480x480 scene with a 100x100 region copied & rotated by 15 degrees
        rng = np.random.default_rng(7)
        canvas = np.full((480, 480, 3), 210, dtype=np.uint8)
        for idx in range(18):
            cx, cy = 70 + (idx * 23) % 120, 70 + (idx * 37) % 120
            col = (int(rng.integers(20, 180)), int(rng.integers(20, 180)), int(rng.integers(20, 180)))
            cv2.circle(canvas, (cx, cy), int(rng.integers(6, 16)), col, -1)
        cv2.putText(canvas, "CLONE", (65, 130), cv2.FONT_HERSHEY_SIMPLEX, 0.9, (10, 10, 10), 2)

        patch = canvas[50:190, 50:190].copy()
        M = cv2.getRotationMatrix2D((70, 70), 15.0, 1.0)
        rot_patch = cv2.warpAffine(patch, M, (140, 140), borderMode=cv2.BORDER_REFLECT)
        canvas[260:400, 260:400] = rot_patch

        out = os.path.join(self.cache_dir, "test_cm_rot.jpg")
        res = ForensicService.copy_move_detection(Image.fromarray(canvas), out, min_spatial_dist=45, min_matches=5)
        self.assertTrue(res['copymove_detected'], f"Copy-move should detect 15-deg rotated clone, got {res}")

    def test_comparison_handles_exif_orientation(self):
        from services.comparison_service import ComparisonService
        # Landscape raw array with Orientation=6 (rotated 90 CW for display)
        arr = np.zeros((200, 300, 3), dtype=np.uint8)
        cv2.rectangle(arr, (20, 30), (140, 120), (0, 200, 255), -1)
        raw_im = Image.fromarray(arr)
        exif = Image.Exif()
        exif[274] = 6  # Rotate 270 CW / 90 CCW in raw -> 90 CW for display
        buf = io.BytesIO()
        raw_im.save(buf, format='JPEG', exif=exif, quality=98)
        buf.seek(0)
        oriented_orig = Image.open(buf)

        # Exported upright copy (editor baked rotation into pixels and stripped/reset Orientation)
        upright_copy = Image.fromarray(np.array(oriented_orig.rotate(-90, expand=True)))
        comp = ComparisonService.compare_images(oriented_orig, upright_copy)
        self.assertGreaterEqual(comp['ssim'], 0.98)

    def test_metadata_xmp_ai_provenance_chatgpt_openai(self):
        xmp_packet = (
            b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            b'<rdf:Description rdf:about="" '
            b'xmlns:Iptc4xmpExt="http://iptc.org/std/Iptc4xmpExt/2008-02-29/" '
            b'xmlns:stEvt="http://ns.adobe.com/xap/1.0/sType/ResourceEvent#" '
            b'xmlns:dc="http://purl.org/dc/elements/1.1/" '
            b'Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia" '
            b'Iptc4xmpExt:AISystemUsed="ChatGPT">'
            b'<stEvt:action>created</stEvt:action>'
            b'<dc:publisher><rdf:Bag><rdf:li>OpenAI Media Service</rdf:li></rdf:Bag></dc:publisher>'
            b'</rdf:Description></rdf:RDF></x:xmpmeta>'
        )
        im = self.clean_pil.copy()
        im.info['xmp'] = xmp_packet
        res = ForensicService.run_full_forensics(im, self.cache_dir, "AN-TEST-XMP-AI", filename="ai_sample.jpg")
        meta = res['metadata']
        self.assertTrue(meta['has_metadata'])
        self.assertTrue(meta['editing_software_detected'])
        self.assertTrue(meta['ai_metadata_detected'])
        self.assertEqual(meta['detected_software_category'], 'ChatGPT (OpenAI)')
        self.assertIn('ChatGPT', meta['software_name'])
        self.assertGreaterEqual(res['overall_forensic_risk'], 85.0)
        self.assertTrue(any('Generative AI provenance' in f for f in res['suspicious_flags']))

    def test_metadata_c2pa_png_cabx_provenance(self):
        import struct, zlib
        # Build minimal PNG carrying a C2PA caBX JUMBF CBOR assertion chunk
        buf = io.BytesIO()
        self.clean_pil.save(buf, format='PNG')
        png_bytes = buf.getvalue()

        # Construct CBOR payloads for actions and claim_generator_info inside caBX chunk
        def cbor_str(s):
            b = s.encode('utf-8')
            if len(b) < 24:
                return bytes([0x60 | len(b)]) + b
            return bytes([0x78, len(b)]) + b

        actions_cbor = (
            b'\xa1' + cbor_str('actions') +
            b'\x81\xa3' +
            cbor_str('action') + cbor_str('c2pa.created') +
            cbor_str('softwareAgent') + (b'\xa2' + cbor_str('name') + cbor_str('ChatGPT') + cbor_str('version') + cbor_str('gpt-image')) +
            cbor_str('digitalSourceType') + cbor_str('http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia')
        )
        claim_cbor = (
            b'\xa1' + cbor_str('claim_generator_info') +
            b'\xa1' + cbor_str('name') + cbor_str('OpenAI Media Service API')
        )
        cabx_payload = b'jumb' + b'cbor' + actions_cbor + b'jumb' + b'cbor' + claim_cbor
        cabx_chunk = struct.pack('>I4s', len(cabx_payload), b'caBX') + cabx_payload + struct.pack('>I', zlib.crc32(b'caBX' + cabx_payload) & 0xffffffff)

        # Insert caBX right after IHDR chunk (8 byte sig + 25 byte IHDR)
        patched_png = png_bytes[:33] + cabx_chunk + png_bytes[33:]
        test_png_path = os.path.join(self.cache_dir, 'test_c2pa_sample.png')
        with open(test_png_path, 'wb') as f:
            f.write(patched_png)

        im = Image.open(test_png_path)
        meta = ForensicService.analyze_metadata(im, filename='test_c2pa_sample.png')
        self.assertTrue(meta['has_metadata'])
        self.assertTrue(meta['editing_software_detected'])
        self.assertTrue(meta['ai_metadata_detected'])
        self.assertEqual(meta['detected_software_category'], 'ChatGPT (OpenAI)')
        self.assertIn('OpenAI Media Service API', meta['software_name'])
        self.assertIn('C2PA.DigitalSourceType', meta['raw_tags'])

    def test_copymove_sift_scaled_clone_detection(self):
        # Richly textured 520x520 scene with a 150x150 object cloned at 0.62x scale
        rng = np.random.default_rng(19)
        canvas = np.full((520, 520, 3), 215, dtype=np.uint8)
        for idx in range(28):
            cx, cy = int(rng.integers(55, 195)), int(rng.integers(55, 195))
            col = (int(rng.integers(15, 175)), int(rng.integers(15, 175)), int(rng.integers(15, 175)))
            cv2.circle(canvas, (cx, cy), int(rng.integers(6, 15)), col, -1)
        cv2.putText(canvas, "CLONE-S", (52, 135), cv2.FONT_HERSHEY_SIMPLEX, 0.85, (15, 15, 15), 2)

        patch = canvas[40:210, 40:210].copy()
        scaled_patch = cv2.resize(patch, (106, 106), interpolation=cv2.INTER_AREA)  # ~0.62x scale
        canvas[330:436, 330:436] = scaled_patch

        out = os.path.join(self.cache_dir, "test_cm_scaled_sift.jpg")
        res = ForensicService.copy_move_detection(Image.fromarray(canvas), out, min_spatial_dist=45, min_matches=5)
        self.assertTrue(res['copymove_detected'], f"Copy-move should detect 0.62x scaled clone via SIFT, got {res}")
        self.assertGreaterEqual(res['match_count'], 12)

    def test_ela_ignores_high_contrast_printed_cover_on_uniform_jpeg(self):
        # Camera-textured scene with both natural regions and a dense printed graphic compressed uniformly as one JPEG
        rng = np.random.default_rng(77)
        h, w = 576, 1024
        gx = np.linspace(195, 235, w, dtype=np.float32)
        bg = np.stack([np.tile(gx, (h, 1)), np.tile(gx - 10, (h, 1)), np.tile(gx - 22, (h, 1))], axis=-1)
        scene = np.clip(bg + rng.normal(0, 6.0, (h, w, 3)), 0, 255).astype(np.uint8)
        # Add natural textured object on left + glossy printed book graphic on center-right before uniform JPEG save
        for k in range(18):
            cv2.circle(scene, (180 + (k * 29) % 210, 220 + (k * 37) % 260), 18, (180, 145, 110), 2)
        scene[360:530, 470:645] = (30, 115, 200)
        cv2.rectangle(scene, (485, 375), (630, 420), (205, 65, 45), -1)
        cv2.putText(scene, "INSTITUTE BOOK", (490, 405), cv2.FONT_HERSHEY_SIMPLEX, 0.52, (255, 255, 255), 2)
        cv2.putText(scene, "RECORD", (510, 495), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (15, 15, 25), 2)

        buf = io.BytesIO()
        Image.fromarray(scene).save(buf, format='JPEG', quality=88)
        buf.seek(0)
        res = ForensicService.error_level_analysis(Image.open(buf), os.path.join(self.cache_dir, 'test_ela_book.jpg'), orig_format='JPEG')
        self.assertFalse(res['is_suspicious'])
        self.assertEqual(res['marked_regions_count'], 0)

if __name__ == '__main__':
    unittest.main()
