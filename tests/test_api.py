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

        # 5. Assert comparison diff detected the altered region without overwriting independent forensic detectors
        findings = ver_data['findings']
        comp_regions = findings['comparison']['detected_regions']
        self.assertGreater(len(comp_regions), 0)
        self.assertNotEqual(findings['ela']['detected_regions'], comp_regions)
        self.assertNotEqual(findings['noise']['detected_regions'], comp_regions)
        self.assertNotEqual(findings['copymove']['detected_regions'], comp_regions)
        self.assertNotEqual(findings['ai']['detected_regions'], comp_regions)
        print(f"[Test API] Successfully detected edited image with SHA-256 hash mismatch. Verdict: {ver_data['verdict']}")

    def test_health_and_database_url_normalization(self):
        from config import Config

        # Health endpoint returns live DB status
        health_resp = self.app.get('/health')
        self.assertEqual(health_resp.status_code, 200)
        health_data = json.loads(health_resp.data)
        self.assertEqual(health_data['status'], 'ok')
        self.assertIn('database', health_data)

        # Render/Railway DATABASE_URL normalization
        pg_uri, pg_name = Config._normalize_database_url('postgres://user:pass@host:5432/mydb')
        self.assertEqual(pg_uri, 'postgresql+psycopg2://user:pass@host:5432/mydb')
        self.assertEqual(pg_name, 'PostgreSQL')

        pg2_uri, pg2_name = Config._normalize_database_url('postgresql://user:pass@host:5432/mydb')
        self.assertEqual(pg2_uri, 'postgresql+psycopg2://user:pass@host:5432/mydb')
        self.assertEqual(pg2_name, 'PostgreSQL')

        my_uri, my_name = Config._normalize_database_url('mysql://user:pass@host:3306/mydb')
        self.assertEqual(my_uri, 'mysql+pymysql://user:pass@host:3306/mydb')
        self.assertEqual(my_name, 'MySQL')

    def test_pdf_regeneration_when_report_file_missing(self):
        import os
        # Verify an image to create an analysis record and PDF
        ver_resp = self.app.post('/api/verify', data={
            'image': (io.BytesIO(self.sample_bytes), 'regen_test.png')
        }, content_type='multipart/form-data')
        self.assertEqual(ver_resp.status_code, 200)
        ver_data = json.loads(ver_resp.data)
        analysis_id = ver_data['analysis_id']

        # Simulate ephemeral disk clearing the generated PDF file
        db = get_db()
        try:
            rec = db.query(AnalysisRecord).filter(AnalysisRecord.analysis_id == analysis_id).first()
            self.assertIsNotNone(rec)
            if rec.report_path and os.path.exists(rec.report_path):
                os.remove(rec.report_path)
        finally:
            db.close()

        pdf_resp = self.app.get(f'/api/download/report/{analysis_id}')
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertEqual(pdf_resp.headers['Content-Type'], 'application/pdf')

    def test_scenario_b_independent_forensics_and_exif(self):
        # Unregistered JPEG with real EXIF metadata and localized copy-move/high-contrast edit
        arr = np.random.randint(70, 180, (240, 240, 3), dtype=np.uint8)
        pil_img = Image.fromarray(arr)
        exif = Image.Exif()
        exif[271] = "Canon\x00\x00"
        exif[272] = "Canon EOS R5\x00"
        exif[305] = "Adobe Lightroom 7.0\x00"
        exif[34665] = {36867: "2025:05:01 12:00:00"}

        buf = io.BytesIO()
        pil_img.save(buf, format='JPEG', exif=exif, quality=95)
        buf.seek(0)

        resp = self.app.post('/api/verify', data={
            'image': (buf, 'canon_edit.jpg')
        }, content_type='multipart/form-data')
        self.assertEqual(resp.status_code, 200)
        ver_data = json.loads(resp.data)
        self.assertTrue(ver_data['success'])

        findings = ver_data['findings']
        meta = findings['metadata']
        self.assertTrue(meta['has_exif'])
        self.assertEqual(meta['camera_make'], 'Canon')
        self.assertEqual(meta['camera_model'], 'Canon EOS R5')
        self.assertEqual(meta['camera_display'], 'Canon EOS R5')
        self.assertTrue(meta['editing_software_detected'])
        self.assertEqual(meta['detected_software_category'], 'Adobe Lightroom')

        # Clean detectors must retain 0 marked regions even if another indicator triggers
        for key in ('ela', 'noise', 'copymove', 'ai'):
            mod = findings[key]
            if not mod.get('is_suspicious') and not mod.get('copymove_detected'):
                self.assertEqual(mod.get('marked_regions_count', 0), 0)
                self.assertEqual(mod.get('detected_regions', []), [])

    def test_scenario_b_unregistered_spliced_image_flagged_suspicious(self):
        # Unregistered image with localized spliced noise/ELA mismatch (no editor EXIF)
        h, w = 360, 480
        grad_x = np.linspace(50, 190, w, dtype=np.uint8)
        base = np.tile(grad_x, (h, 1))
        rgb = np.stack([base, np.clip(base + 10, 0, 255), np.clip(base + 20, 0, 255)], axis=-1).astype(np.uint8)
        buf = io.BytesIO()
        Image.fromarray(rgb).save(buf, format='JPEG', quality=75)
        buf.seek(0)
        arr = np.array(Image.open(buf))
        arr[100:240, 160:300] = np.clip(arr[100:240, 160:300].astype(np.int16) + np.random.randint(-20, 20, (140, 140, 3)), 0, 255).astype(np.uint8)
        out_buf = io.BytesIO()
        Image.fromarray(arr).save(out_buf, format='PNG')
        out_buf.seek(0)

        resp = self.app.post('/api/verify', data={
            'image': (out_buf, 'unregistered_spliced.png')
        }, content_type='multipart/form-data')
        self.assertEqual(resp.status_code, 200)
        ver_data = json.loads(resp.data)
        self.assertTrue(ver_data['success'])
        self.assertFalse(ver_data['is_registered'])
        self.assertEqual(ver_data['verdict'], 'UNREGISTERED_SUSPICIOUS')
        self.assertIn('editing/manipulation indicators', ver_data['verdict_summary'])

    def test_ephemeral_disk_fallback_comparison_from_db(self):
        import os
        # 1. Register image cleanly
        reg_resp = self.app.post('/api/register', data={
            'image': (io.BytesIO(self.sample_bytes), 'ephemeral_master.png')
        }, content_type='multipart/form-data')
        self.assertEqual(reg_resp.status_code, 200)
        reg_data = json.loads(reg_resp.data)
        reg_id = reg_data['image_id']

        # 2. Simulate ephemeral container restart wiping uploads on disk
        for key in ('original_path', 'watermarked_path'):
            p = reg_data['record'].get(key)
            if p and os.path.exists(p):
                os.remove(p)

        # 3. Verify modified copy still produces pixel comparison diff via DB reference_b64
        arr = np.array(Image.open(io.BytesIO(self.sample_bytes)).copy())
        arr[40:120, 40:120] = 255 - arr[40:120, 40:120]
        ebuf = io.BytesIO()
        Image.fromarray(arr).save(ebuf, format='PNG')
        ebuf.seek(0)

        ver_resp = self.app.post('/api/verify', data={
            'image': (ebuf, f'edited_{reg_id}.png')
        }, content_type='multipart/form-data')
        self.assertEqual(ver_resp.status_code, 200)
        ver_data = json.loads(ver_resp.data)
        self.assertTrue(ver_data['is_registered'])
        self.assertEqual(ver_data['verdict'], 'TAMPERED_REGISTERED')
        comp = ver_data['findings'].get('comparison')
        self.assertIsNotNone(comp)
        self.assertGreater(len(comp.get('detected_regions', [])), 0)

        prev_resp = self.app.get(f'/api/registered-preview/{reg_id}')
        self.assertEqual(prev_resp.status_code, 200)
        self.assertEqual(prev_resp.mimetype, 'image/jpeg')
        prev_resp.close()

    def test_reregistration_backfills_and_beats_wiped_duplicate(self):
        import os
        from database import get_db, RegisteredImage, AnalysisRecord

        # Build a distinct multi-frequency textured scene (won't collide with other gradient tests)
        yy, xx = np.mgrid[0:256, 0:256]
        r_ch = ((np.sin(xx * 0.09) + np.cos(yy * 0.07)) * 55 + 128).clip(0, 255).astype(np.uint8)
        g_ch = ((np.cos(xx * 0.05 - yy * 0.08)) * 55 + 128).clip(0, 255).astype(np.uint8)
        b_ch = (((xx // 32 + yy // 32) % 2) * 120 + 60).clip(0, 255).astype(np.uint8)
        scene = np.stack([r_ch, g_ch, b_ch], axis=-1).astype(np.uint8)
        src_buf = io.BytesIO()
        Image.fromarray(scene).save(src_buf, format='PNG')
        src_bytes = src_buf.getvalue()

        created_reg_ids = []
        created_an_ids = []
        try:
            # 1. Simulate a pre-fix registration whose disk file was wiped and reference_b64 is NULL
            first_resp = self.app.post('/api/register', data={
                'image': (io.BytesIO(src_bytes), 'legacy_master.png')
            }, content_type='multipart/form-data')
            self.assertEqual(first_resp.status_code, 200)
            first_data = json.loads(first_resp.data)
            first_id = first_data['image_id']
            created_reg_ids.append(first_id)

            for key in ('original_path', 'watermarked_path'):
                p = first_data['record'].get(key)
                if p and os.path.exists(p):
                    os.remove(p)

            db = get_db()
            try:
                old_rec = db.query(RegisteredImage).filter(RegisteredImage.image_id == first_id).first()
                old_rec.reference_b64 = None
                db.commit()
            finally:
                db.close()

            # 2. Re-register the same master image and remove its disk files too (ephemeral storage)
            second_resp = self.app.post('/api/register', data={
                'image': (io.BytesIO(src_bytes), 'rereg_master.png')
            }, content_type='multipart/form-data')
            self.assertEqual(second_resp.status_code, 200)
            second_data = json.loads(second_resp.data)
            second_id = second_data['image_id']
            created_reg_ids.append(second_id)
            for key in ('original_path', 'watermarked_path'):
                p = second_data['record'].get(key)
                if p and os.path.exists(p):
                    os.remove(p)

            # 3. Verify an edited copy (matched by pHash) picks the active copy and builds comparison
            edited = scene.copy()
            edited[180:215, 180:215] = [240, 30, 30]
            ebuf = io.BytesIO()
            Image.fromarray(edited).save(ebuf, format='PNG')
            ebuf.seek(0)

            ver_resp = self.app.post('/api/verify', data={
                'image': (ebuf, 'edited_no_id_in_name.png')
            }, content_type='multipart/form-data')
            self.assertEqual(ver_resp.status_code, 200)
            ver_data = json.loads(ver_resp.data)
            if ver_data.get('analysis_id'):
                created_an_ids.append(ver_data['analysis_id'])
            self.assertTrue(ver_data['is_registered'])
            self.assertEqual(ver_data['registered_image_id'], second_id)
            self.assertIsNotNone(ver_data['findings'].get('comparison'))

            # Old ID preview should also be healed via backfill/sibling fallback
            legacy_prev = self.app.get(f'/api/registered-preview/{first_id}')
            self.assertEqual(legacy_prev.status_code, 200)
            legacy_prev.close()
        finally:
            db = get_db()
            try:
                if created_an_ids:
                    db.query(AnalysisRecord).filter(AnalysisRecord.analysis_id.in_(created_an_ids)).delete(synchronize_session=False)
                if created_reg_ids:
                    db.query(RegisteredImage).filter(RegisteredImage.image_id.in_(created_reg_ids)).delete(synchronize_session=False)
                db.commit()
            finally:
                db.close()

    def test_feature_match_rescues_shifted_scaled_edit(self):
        import cv2
        from database import get_db, RegisteredImage, AnalysisRecord

        # Textured rich-feature scene where shifting/replacing right half drops pHash+dHash below 70%
        rng = np.random.default_rng(123)
        scene = np.zeros((320, 320, 3), dtype=np.uint8)
        scene[:, :] = [230, 232, 235]
        # Rich corner-dense subject on the left (kept intact in edited version)
        patch = rng.integers(30, 220, (160, 130, 3), dtype=np.uint8)
        for k in range(0, 160, 16):
            cv2.rectangle(patch, (k % 90, k), ((k % 90) + 30, min(159, k + 14)), (20, 90, 210), -1)
            cv2.circle(patch, ((k * 7) % 120 + 5, (k * 3) % 150 + 5), 6, (240, 210, 40), -1)
        scene[70:230, 25:155] = patch
        # Right half differs completely between original and edited copy to pull dHash/pHash down
        scene[40:280, 175:305] = 25

        src_buf = io.BytesIO()
        Image.fromarray(scene).save(src_buf, format='PNG')
        src_bytes = src_buf.getvalue()

        created_reg_ids, created_an_ids = [], []
        try:
            reg_resp = self.app.post('/api/register', data={
                'image': (io.BytesIO(src_bytes), 'feat_master.png')
            }, content_type='multipart/form-data')
            self.assertEqual(reg_resp.status_code, 200)
            reg_id = json.loads(reg_resp.data)['image_id']
            created_reg_ids.append(reg_id)

            # Edited version shifts/clones subject and fills the rest with bright pattern (<70% pHash)
            edited = scene.copy()
            edited[40:280, 175:305] = [245, 245, 245]
            edited[70:230, 170:300] = patch
            ebuf = io.BytesIO()
            Image.fromarray(edited).save(ebuf, format='PNG')
            ebuf.seek(0)

            ver_resp = self.app.post('/api/verify', data={
                'image': (ebuf, 'feat_edited_copy.png')
            }, content_type='multipart/form-data')
            self.assertEqual(ver_resp.status_code, 200)
            ver_data = json.loads(ver_resp.data)
            if ver_data.get('analysis_id'):
                created_an_ids.append(ver_data['analysis_id'])
            self.assertTrue(ver_data['is_registered'])
            self.assertEqual(ver_data['registered_image_id'], reg_id)
            self.assertIsNotNone(ver_data['findings'].get('comparison'))
        finally:
            db = get_db()
            try:
                if created_an_ids:
                    db.query(AnalysisRecord).filter(AnalysisRecord.analysis_id.in_(created_an_ids)).delete(synchronize_session=False)
                if created_reg_ids:
                    db.query(RegisteredImage).filter(RegisteredImage.image_id.in_(created_reg_ids)).delete(synchronize_session=False)
                db.commit()
            finally:
                db.close()

if __name__ == '__main__':
    unittest.main()
