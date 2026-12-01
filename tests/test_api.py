import unittest
import io
import json
import numpy as np
from PIL import Image
from app import app
from database import get_db, RegisteredImage, AnalysisRecord

class TestTruthLensAPI(unittest.TestCase):
    def setUp(self):
        self.app = app.test_client()
        self.app.testing = True

        # Create a sample image buffer
        arr = np.random.randint(60, 220, (200, 200, 3), dtype=np.uint8)
        pil_img = Image.fromarray(arr)
        buf = io.BytesIO()
        pil_img.save(buf, format='PNG')
        buf.seek(0)
        self.sample_bytes = buf.getvalue()

    def test_dashboard_stats(self):
        response = self.app.get('/api/dashboard/stats')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertTrue(data['success'])
        self.assertIn('total_registered', data['stats'])
        print("[Test API] Dashboard Stats retrieved successfully.")

    def test_end_to_end_registration_and_verification(self):
        # 1. Register image
        data = {
            'image': (io.BytesIO(self.sample_bytes), 'test_sample.png')
        }
        reg_resp = self.app.post('/api/register', data=data, content_type='multipart/form-data')
        self.assertEqual(reg_resp.status_code, 200)
        reg_json = json.loads(reg_resp.data)
        self.assertTrue(reg_json['success'])
        image_id = reg_json['image_id']
        print(f"[Test API] Registered image ID: {image_id}")

        # 2. Verify identical image (Scenario A - Exact Match)
        verify_data = {
            'image': (io.BytesIO(self.sample_bytes), 'test_sample_query.png')
        }
        ver_resp = self.app.post('/api/verify', data=verify_data, content_type='multipart/form-data')
        self.assertEqual(ver_resp.status_code, 200)
        ver_json = json.loads(ver_resp.data)
        self.assertTrue(ver_json['success'])
        self.assertTrue(ver_json['is_registered'])
        self.assertEqual(ver_json['verdict'], 'AUTHENTIC_ORIGINAL')
        print(f"[Test API] Scenario A Exact Match Verdict: {ver_json['verdict']}")

        # 3. Verify unregistered image (Scenario B - Unregistered Image)
        unreg_arr = np.random.randint(10, 80, (220, 220, 3), dtype=np.uint8)
        unreg_buf = io.BytesIO()
        Image.fromarray(unreg_arr).save(unreg_buf, format='PNG')
        unreg_buf.seek(0)

        unreg_data = {
            'image': (unreg_buf, 'unregistered_sample.png')
        }
        unreg_resp = self.app.post('/api/verify', data=unreg_data, content_type='multipart/form-data')
        self.assertEqual(unreg_resp.status_code, 200)
        unreg_json = json.loads(unreg_resp.data)
        self.assertTrue(unreg_json['success'])
        self.assertFalse(unreg_json['is_registered'])
        self.assertIn('UNREGISTERED', unreg_json['verdict'])
        print(f"[Test API] Scenario B Unregistered Verdict: {unreg_json['verdict']}")

        # 4. Check PDF download endpoint
        analysis_id = ver_json['analysis_id']
        pdf_resp = self.app.get(f'/api/download/report/{analysis_id}')
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.headers['Content-Type'], 'application/pdf')
        print(f"[Test API] PDF Report downloaded successfully for {analysis_id}")

    def test_edited_image_sha256_mismatch_detection(self):
        # 1. Register base original image
        reg_resp = self.app.post('/api/register', data={
            'image': (io.BytesIO(self.sample_bytes), 'source_master.png')
        }, content_type='multipart/form-data')
        self.assertEqual(reg_resp.status_code, 200)
        reg_data = json.loads(reg_resp.data)
        self.assertTrue(reg_data['success'])
        reg_id = reg_data['image_id']
        master_sha256 = reg_data['sha256_hash']
        self.assertEqual(len(master_sha256), 64)

        # 2. Modify / edit the image (tamper with a patch of pixels)
        pil_img = Image.open(io.BytesIO(self.sample_bytes)).copy()
        arr = np.array(pil_img)
        arr[30:80, 30:80] = 255 - arr[30:80, 30:80] # Invert patch
        edited_buf = io.BytesIO()
        Image.fromarray(arr).save(edited_buf, format='PNG')
        edited_bytes = edited_buf.getvalue()

        # 3. Upload edited photo to TruthLens for analysis
        ver_resp = self.app.post('/api/verify', data={
            'image': (io.BytesIO(edited_bytes), f'edited_{reg_id}.png')
        }, content_type='multipart/form-data')
        self.assertEqual(ver_resp.status_code, 200)
        ver_data = json.loads(ver_resp.data)

        # 4. Assert TruthLens matched the registered master, detected SHA-256 mismatch, and flagged alteration
        self.assertTrue(ver_data['success'])
        self.assertTrue(ver_data['is_registered'], "TruthLens should identify the original registered record from the database")
        self.assertEqual(ver_data['registered_image_id'], reg_id)
        self.assertFalse(ver_data['sha256_match'], "SHA-256 hash must NOT match because the image was edited")
        self.assertNotEqual(ver_data['query_sha256'], master_sha256)
        self.assertEqual(ver_data['verdict'], 'TAMPERED_REGISTERED')
        self.assertIn('SHA-256 mismatch', ver_data['verdict_summary'])
        print(f"[Test API] Successfully detected edited image with SHA-256 hash mismatch. Verdict: {ver_data['verdict']}")

if __name__ == '__main__':
    unittest.main()
