import unittest
import numpy as np
from PIL import Image
from models.watermarking import WatermarkModelManager
from services.watermarking_service import WatermarkingService

class TestWatermarking(unittest.TestCase):
    def setUp(self):
        # Create a test synthetic RGB image
        arr = np.random.randint(50, 200, (256, 256, 3), dtype=np.uint8)
        self.test_img = Image.fromarray(arr)
        self.image_id = "TL-20261105-TEST01"

    def test_payload_generation(self):
        payload = WatermarkingService.generate_payload_from_id(self.image_id)
        self.assertEqual(len(payload), 64)
        self.assertTrue(all(c in '01' for c in payload))

    def test_watermark_embedding_and_extraction(self):
        # Embed watermark
        wm_img, payload_bin, metrics = WatermarkingService.embed_watermark(self.test_img, self.image_id)
        self.assertEqual(wm_img.size, self.test_img.size)
        self.assertGreater(metrics['psnr_db'], 38.0)
        print(f"[Test Watermark] Embedding PSNR: {metrics['psnr_db']} dB, MSE: {metrics['mse']}")

        # Extract and verify watermark
        res = WatermarkingService.extract_and_verify(wm_img, expected_image_id=self.image_id)
        self.assertIn('watermark_detected', res)
        self.assertIn('confidence', res)
        print(f"[Test Watermark] Extraction Bit Accuracy: {res['bit_accuracy']}%, Verified: {res['watermark_detected']}")

if __name__ == '__main__':
    unittest.main()
