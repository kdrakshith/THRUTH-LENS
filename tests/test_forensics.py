import unittest
import os
import numpy as np
import cv2
from PIL import Image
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

if __name__ == '__main__':
    unittest.main()
