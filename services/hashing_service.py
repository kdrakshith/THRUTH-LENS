import os
import io
import base64
import hashlib
import cv2
import numpy as np
from PIL import Image
import imagehash
from database import RegisteredImage, get_db

class HashingService:
    """Cryptographic (SHA-256) and Perceptual (pHash, dHash) Image Hashing Service"""

    @staticmethod
    def calculate_sha256(file_path):
        """Calculates SHA-256 cryptographic hash of a file on disk."""
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(65536), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    @staticmethod
    def calculate_sha256_from_bytes(data_bytes):
        """Calculates SHA-256 cryptographic hash of a raw byte buffer."""
        return hashlib.sha256(data_bytes).hexdigest()

    @staticmethod
    def extract_attached_hash_from_image(pil_image):
        """Extracts any TruthLens-SHA256 or TruthLens-ImageID attached in image metadata."""
        attached = {'attached_sha256': None, 'attached_image_id': None}
        if not pil_image:
            return attached
        try:
            # Check PNG info
            if hasattr(pil_image, 'text') and isinstance(pil_image.text, dict):
                if 'TruthLens-SHA256' in pil_image.text:
                    attached['attached_sha256'] = pil_image.text['TruthLens-SHA256']
                if 'TruthLens-ImageID' in pil_image.text:
                    attached['attached_image_id'] = pil_image.text['TruthLens-ImageID']
            # Check EXIF
            exif_data = pil_image.getexif() if hasattr(pil_image, 'getexif') else None
            if exif_data:
                desc = exif_data.get(0x010e, '')
                if isinstance(desc, str) and 'TruthLens-SHA256:' in desc:
                    parts = desc.split(';')
                    for part in parts:
                        if part.startswith('TruthLens-SHA256:'):
                            attached['attached_sha256'] = part.split(':', 1)[1].strip()
                        elif part.startswith('ID:'):
                            attached['attached_image_id'] = part.split(':', 1)[1].strip()
        except Exception:
            pass
        return attached

    @staticmethod
    def calculate_perceptual_hashes(pil_image):
        """
        Calculates pHash (DCT-based) and dHash (difference).
        Returns string representations of hex hashes.
        """
        # Ensure image is in RGB or L
        img_eval = pil_image.convert('RGB')
        phash_val = str(imagehash.phash(img_eval))
        dhash_val = str(imagehash.dhash(img_eval))
        return {
            'phash': phash_val,
            'dhash': dhash_val
        }

    @staticmethod
    def _has_available_reference(item):
        """Returns True if the record has a DB preview or an existing original/watermarked file on disk."""
        if not item:
            return False
        if getattr(item, 'has_ref_b64', False) or getattr(item, 'reference_b64', None):
            return True
        return any(
            p and os.path.exists(p)
            for p in (getattr(item, 'original_path', None), getattr(item, 'watermarked_path', None))
        )

    @staticmethod
    def _pick_preferred_record(records):
        """Prefers the newest record that still has reference image pixels available."""
        if not records:
            return None
        for rec in records:
            if HashingService._has_available_reference(rec):
                return rec
        return records[0]

    @staticmethod
    def _fetch_full_record(db, record_or_id):
        """Loads the single winning RegisteredImage row after lightweight column scanning."""
        rec_id = getattr(record_or_id, 'id', record_or_id)
        if not rec_id:
            return None
        return db.query(RegisteredImage).filter(RegisteredImage.id == rec_id).first()

    @staticmethod
    def _orb_features_for_pil(pil_img, max_dim=640):
        """Extracts ORB keypoints and descriptors on an aspect-preserved grayscale copy."""
        w, h = pil_img.size
        sc = min(1.0, float(max_dim) / max(w, h))
        work = pil_img.resize((max(16, int(round(w * sc))), max(16, int(round(h * sc)))), Image.Resampling.LANCZOS) if sc < 1.0 else pil_img
        gray = cv2.cvtColor(np.array(work.convert('RGB')), cv2.COLOR_RGB2GRAY)
        orb = cv2.ORB_create(nfeatures=1000, fastThreshold=10)
        return orb.detectAndCompute(gray, None)

    @staticmethod
    def _orb_ransac_inliers(q_kp, q_des, cand_pil):
        """Counts geometrically consistent ORB+RANSAC keypoint matches between query and candidate."""
        if q_des is None or len(q_des) < 12:
            return 0
        c_kp, c_des = HashingService._orb_features_for_pil(cand_pil)
        if c_des is None or len(c_des) < 12:
            return 0
        bf = cv2.BFMatcher(cv2.NORM_HAMMING)
        raw = bf.knnMatch(q_des, c_des, k=2)
        good = [m[0] for m in raw if len(m) >= 2 and m[0].distance < 0.75 * m[1].distance and m[0].distance <= 40]
        if len(good) < 8:
            return 0
        pts_q = np.float32([q_kp[m.queryIdx].pt for m in good])
        pts_c = np.float32([c_kp[m.trainIdx].pt for m in good])
        M, inl = cv2.estimateAffinePartial2D(pts_q, pts_c, method=cv2.RANSAC, ransacReprojThreshold=6.0)
        if M is None or inl is None:
            return 0
        scale = float(np.hypot(M[0, 0], M[1, 0]))
        if scale < 0.45 or scale > 2.25:
            return 0
        return int(np.sum(inl))

    @staticmethod
    def compute_phash_similarity(hex_hash1, hex_hash2):
        """
        Calculates similarity percentage between two 64-bit perceptual hashes.
        Hamming distance ranges from 0 (identical) to 64 (completely different).
        """
        try:
            h1 = imagehash.hex_to_hash(hex_hash1)
            h2 = imagehash.hex_to_hash(hex_hash2)
            dist = h1 - h2
            similarity = max(0.0, (1.0 - (dist / 64.0)) * 100.0)
            return round(similarity, 2), dist
        except Exception:
            return 0.0, 64

    @staticmethod
    def find_matches_in_db(query_sha256, query_phash, query_dhash=None, query_filename=None, target_image_id=None, similarity_threshold=70.0, pil_image=None, upright_pil=None):
        """
        Searches database using multi-tier forensic correlation:
        1. Explicit Target Selection (if target_image_id is specified)
        2. Exact SHA-256 match (Cryptographic bit-for-bit duplicate)
        3. Attached Metadata (TruthLens-SHA256 / TruthLens-ImageID embedded in image)
        4. Filename Image ID extraction (e.g. TL-YYYYMMDD-XXXXXX in filename)
        5. Combined Perceptual (pHash) & Gradient Difference (dHash) Consensus
        6. Registered original filename exact match
        """
        import re
        db = get_db()
        try:
            # Tier 1: User explicitly specified target image ID
            if target_image_id and target_image_id != 'AUTO':
                target_rec = db.query(RegisteredImage).filter(
                    RegisteredImage.image_id == target_image_id
                ).first()
                if target_rec:
                    is_orig_sha = (target_rec.sha256_hash == query_sha256)
                    is_wm_sha = (getattr(target_rec, 'watermarked_sha256', None) == query_sha256)
                    sha_match = is_orig_sha or is_wm_sha
                    match_variety = 'ORIGINAL' if is_orig_sha else ('WATERMARKED' if is_wm_sha else 'NONE')
                    sim, dist = HashingService.compute_phash_similarity(query_phash, target_rec.phash)
                    return {
                        'match_type': 'TARGET_SPECIFIED',
                        'match_variety': match_variety,
                        'registered_image': target_rec,
                        'sha256_match': sha_match,
                        'phash_similarity': 100.0 if sha_match else sim,
                        'hamming_dist': 0 if sha_match else dist
                    }

            # Tier 2: Check exact cryptographic hash match (Original or Secured Watermarked)
            exact_orig_rows = db.query(
                RegisteredImage.id,
                RegisteredImage.original_path,
                RegisteredImage.watermarked_path,
                RegisteredImage.reference_b64.isnot(None).label('has_ref_b64'),
            ).filter(
                RegisteredImage.sha256_hash == query_sha256
            ).order_by(RegisteredImage.id.desc()).all()
            exact_orig_hit = HashingService._pick_preferred_record(exact_orig_rows)

            if exact_orig_hit:
                exact_orig = HashingService._fetch_full_record(db, exact_orig_hit)
                return {
                    'match_type': 'EXACT_HASH',
                    'match_variety': 'ORIGINAL',
                    'registered_image': exact_orig,
                    'sha256_match': True,
                    'phash_similarity': 100.0,
                    'hamming_dist': 0
                }

            exact_wm_rows = db.query(
                RegisteredImage.id,
                RegisteredImage.original_path,
                RegisteredImage.watermarked_path,
                RegisteredImage.reference_b64.isnot(None).label('has_ref_b64'),
            ).filter(
                RegisteredImage.watermarked_sha256 == query_sha256
            ).order_by(RegisteredImage.id.desc()).all()
            exact_wm_hit = HashingService._pick_preferred_record(exact_wm_rows)

            if exact_wm_hit:
                exact_wm = HashingService._fetch_full_record(db, exact_wm_hit)
                return {
                    'match_type': 'EXACT_HASH',
                    'match_variety': 'WATERMARKED',
                    'registered_image': exact_wm,
                    'sha256_match': True,
                    'phash_similarity': 100.0,
                    'hamming_dist': 0
                }

            # Tier 3: Check attached metadata in query image
            attached = HashingService.extract_attached_hash_from_image(pil_image) if pil_image else {'attached_sha256': None, 'attached_image_id': None}
            if attached.get('attached_image_id'):
                meta_match = db.query(RegisteredImage).filter(
                    RegisteredImage.image_id == attached['attached_image_id']
                ).first()
                if meta_match:
                    is_orig_sha = (meta_match.sha256_hash == query_sha256)
                    is_wm_sha = (getattr(meta_match, 'watermarked_sha256', None) == query_sha256)
                    sha_match = is_orig_sha or is_wm_sha
                    sim, dist = HashingService.compute_phash_similarity(query_phash, meta_match.phash)
                    return {
                        'match_type': 'ATTACHED_METADATA_MATCH',
                        'match_variety': 'ORIGINAL' if is_orig_sha else ('WATERMARKED' if is_wm_sha else 'MODIFIED'),
                        'registered_image': meta_match,
                        'sha256_match': sha_match,
                        'phash_similarity': 100.0 if sha_match else sim,
                        'hamming_dist': 0 if sha_match else dist
                    }

            # Tier 4: Check if query filename contains a registered Image ID (e.g. TL-20261105-F7B5FA)
            if query_filename:
                id_pattern = re.search(r'(TL-\d{8}-[A-F0-9]{6})', query_filename, re.IGNORECASE)
                if id_pattern:
                    matched_id = id_pattern.group(1).upper()
                    fn_match = db.query(RegisteredImage).filter(
                        RegisteredImage.image_id == matched_id
                    ).first()
                    if fn_match:
                        is_orig_sha = (fn_match.sha256_hash == query_sha256)
                        is_wm_sha = (getattr(fn_match, 'watermarked_sha256', None) == query_sha256)
                        sha_match = is_orig_sha or is_wm_sha
                        match_variety = 'ORIGINAL' if is_orig_sha else ('WATERMARKED' if is_wm_sha else 'NONE')
                        sim, dist = HashingService.compute_phash_similarity(query_phash, fn_match.phash)
                        return {
                            'match_type': 'FILENAME_ID_MATCH',
                            'match_variety': match_variety,
                            'registered_image': fn_match,
                            'sha256_match': sha_match,
                            'phash_similarity': 100.0 if sha_match else sim,
                            'hamming_dist': 0 if sha_match else dist
                        }

            # Tier 5: Combined Perceptual & Difference Hash consensus across lightweight columns
            # (Avoids loading large reference_b64/metadata_json blobs across all rows on Render 512MB RAM)
            registered_list = db.query(
                RegisteredImage.id,
                RegisteredImage.filename,
                RegisteredImage.original_path,
                RegisteredImage.watermarked_path,
                RegisteredImage.phash,
                RegisteredImage.dhash,
                RegisteredImage.reference_b64.isnot(None).label('has_ref_b64'),
            ).order_by(RegisteredImage.id.desc()).all()
            best_match = None
            best_sim = 0.0
            best_rank = (-1.0, False, -1)
            best_dist = 64
            nearest_sim = 0.0
            nearest_dist = 64

            near_candidates = []
            seen_hash_buckets = set()
            for item in registered_list:
                psim, pdist = HashingService.compute_phash_similarity(query_phash, item.phash)
                
                if query_dhash and item.dhash:
                    dsim, ddist = HashingService.compute_phash_similarity(query_dhash, item.dhash)
                    comb_sim = round((psim + dsim) / 2.0, 2)
                    is_match = comb_sim >= similarity_threshold and (psim >= 68.0 or dsim >= 68.0)
                else:
                    comb_sim = psim
                    is_match = psim >= 75.0

                # Keep the nearest score for display even when it is below the
                # acceptance thresholds. A displayed 0% should mean no hashes
                # were available, not merely that no candidate was accepted.
                if comb_sim > nearest_sim:
                    nearest_sim = comb_sim
                    nearest_dist = pdist

                # On identical perceptual similarity scores (e.g. re-registered assets after
                # ephemeral disk wipes), prefer records with available reference pixels and newer IDs.
                has_ref = HashingService._has_available_reference(item)
                cand_rank = (comb_sim, has_ref, item.id or 0)
                if is_match and cand_rank > best_rank:
                    best_rank = cand_rank
                    best_sim = comb_sim
                    best_dist = pdist
                    best_match = item
                elif not best_match and upright_pil is not None and has_ref and (comb_sim >= 55.0 or psim >= 64.0):
                    bucket = (item.phash, item.dhash)
                    if bucket not in seen_hash_buckets:
                        seen_hash_buckets.add(bucket)
                        near_candidates.append((comb_sim, pdist, item))

            if best_match:
                return {
                    'match_type': 'PHASH_SIMILAR',
                    'registered_image': HashingService._fetch_full_record(db, best_match),
                    'sha256_match': False,
                    'phash_similarity': best_sim,
                    'hamming_dist': best_dist
                }

            # Tier 5B: ORB + RANSAC feature rescue for shifted/cloned/re-composed edits
            # where global layout changed enough to drop pHash/dHash below 70% while scene features remain
            if upright_pil is not None and near_candidates:
                near_candidates.sort(key=lambda x: (x[0], x[2].id or 0), reverse=True)
                q_kp, q_des = HashingService._orb_features_for_pil(upright_pil)
                best_feat = None
                best_inliers = 0
                for comb_sim, pdist, item in near_candidates[:15]:
                    cand_pil = None
                    for p in (item.original_path, item.watermarked_path):
                        if p and os.path.exists(p):
                            try:
                                cand_pil = Image.open(p)
                                break
                            except Exception:
                                cand_pil = None
                    if cand_pil is None and getattr(item, 'has_ref_b64', False):
                        ref_b64 = db.query(RegisteredImage.reference_b64).filter(
                            RegisteredImage.id == item.id
                        ).scalar()
                        if ref_b64:
                            try:
                                cand_pil = Image.open(io.BytesIO(base64.b64decode(ref_b64)))
                            except Exception:
                                cand_pil = None
                    if cand_pil is not None:
                        try:
                            from PIL import ImageOps
                            inliers = HashingService._orb_ransac_inliers(q_kp, q_des, ImageOps.exif_transpose(cand_pil))
                        finally:
                            cand_pil.close()
                        if inliers >= 15 and inliers > best_inliers:
                            best_inliers = inliers
                            best_feat = (comb_sim, pdist, item)
                if best_feat:
                    comb_sim, pdist, item = best_feat
                    return {
                        'match_type': 'FEATURE_MATCH',
                        'registered_image': HashingService._fetch_full_record(db, item),
                        'sha256_match': False,
                        'phash_similarity': comb_sim,
                        'hamming_dist': pdist
                    }

            # Tier 6: Filename match against registered original filename
            if query_filename:
                clean_target = re.sub(r'^(AN-\d{8}-[A-F0-9]{6}_)', '', query_filename)
                if not any(ign in clean_target.lower() for ign in ['unreg', 'unknown', 'query', 'temp']):
                    for item in registered_list:
                        if item.filename and (item.filename.lower() == clean_target.lower()):
                            sim, dist = HashingService.compute_phash_similarity(query_phash, item.phash)
                            # Filename equality is only a hint; require the
                            # same pHash-only threshold used when dHash is absent.
                            if sim >= 82.0:
                                return {
                                    'match_type': 'FILENAME_MATCH',
                                    'registered_image': HashingService._fetch_full_record(db, item),
                                    'sha256_match': False,
                                    'phash_similarity': sim,
                                    'hamming_dist': dist
                                }

            return {
                'match_type': 'UNREGISTERED',
                'registered_image': None,
                'sha256_match': False,
                'phash_similarity': nearest_sim,
                'hamming_dist': nearest_dist
            }
        finally:
            db.close()
