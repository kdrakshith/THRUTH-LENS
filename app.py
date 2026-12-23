import os
import io
import gc
import uuid
import json
import base64
from datetime import datetime
from flask import (
    Flask, render_template, request, jsonify,
    send_file, send_from_directory, redirect, url_for, flash
)
from flask_cors import CORS
from werkzeug.utils import secure_filename
from PIL import Image, ImageOps, PngImagePlugin

from config import Config
from database import init_db, get_db, check_db_connection, RegisteredImage, AnalysisRecord, ACTIVE_DB_NAME
from services import (
    WatermarkingService, ForensicService, 
    ComparisonService, ReportService, HashingService
)

import numpy as np
from flask.json.provider import DefaultJSONProvider

class NumpySafeJSONProvider(DefaultJSONProvider):
    """Custom Flask JSON provider that serializes NumPy scalars, arrays and booleans."""
    def default(self, obj):
        if isinstance(obj, (np.bool_, np.bool)):
            return bool(obj)
        if isinstance(obj, np.integer):
            return int(obj)
        if isinstance(obj, np.floating):
            return float(obj)
        if isinstance(obj, np.ndarray):
            return obj.tolist()
        if hasattr(obj, 'item') and callable(getattr(obj, 'item')):
            return obj.item()
        return super().default(obj)

def json_default_serializer(obj):
    """Default fallback serializer for standard json.dumps."""
    if isinstance(obj, (np.bool_, np.bool)):
        return bool(obj)
    if isinstance(obj, np.integer):
        return int(obj)
    if isinstance(obj, np.floating):
        return float(obj)
    if isinstance(obj, np.ndarray):
        return obj.tolist()
    if hasattr(obj, 'item') and callable(getattr(obj, 'item')):
        return obj.item()
    return str(obj)

def _encode_reference_b64(pil_img, max_dim=1200):
    """Encodes a compact JPEG reference copy for DB persistence across ephemeral container restarts."""
    try:
        ref = pil_img.convert('RGB')
        w, h = ref.size
        scale = min(1.0, float(max_dim) / max(w, h))
        if scale < 1.0:
            ref = ref.resize(
                (max(16, int(round(w * scale))), max(16, int(round(h * scale)))),
                Image.Resampling.LANCZOS
            )
        buf = io.BytesIO()
        ref.save(buf, format='JPEG', quality=92, optimize=True)
        return base64.b64encode(buf.getvalue()).decode('ascii')
    except Exception:
        return None


def _resolve_reference_source(db, registered_record):
    """Finds an on-disk path or base64 reference image for a record or matching duplicate."""
    if not registered_record:
        return None, None

    for p in (registered_record.original_path, registered_record.watermarked_path):
        if p and os.path.exists(p):
            return p, None

    rows = db.query(
        RegisteredImage.original_path,
        RegisteredImage.watermarked_path,
        RegisteredImage.reference_b64,
    ).filter(RegisteredImage.id == registered_record.id).all()

    if registered_record.sha256_hash:
        rows.extend(
            db.query(
                RegisteredImage.original_path,
                RegisteredImage.watermarked_path,
                RegisteredImage.reference_b64,
            ).filter(
                RegisteredImage.sha256_hash == registered_record.sha256_hash,
                RegisteredImage.id != registered_record.id
            ).order_by(RegisteredImage.id.desc()).all()
        )
    if registered_record.phash and registered_record.dhash:
        rows.extend(
            db.query(
                RegisteredImage.original_path,
                RegisteredImage.watermarked_path,
                RegisteredImage.reference_b64,
            ).filter(
                RegisteredImage.phash == registered_record.phash,
                RegisteredImage.dhash == registered_record.dhash,
                RegisteredImage.id != registered_record.id
            ).order_by(RegisteredImage.id.desc()).all()
        )

    for orig_p, wm_p, ref_b64 in rows:
        for path in (orig_p, wm_p):
            if path and os.path.exists(path):
                return path, None
        if ref_b64:
            return None, ref_b64
    return None, None


def make_json_safe(data):
    """
    Recursively converts numpy data types (numpy.bool_, numpy.floating, numpy.integer, ndarray)
    and non-serializable objects into native Python types for json.dumps and jsonify.
    """
    if isinstance(data, dict):
        return {str(k): make_json_safe(v) for k, v in data.items()}
    elif isinstance(data, (list, tuple)):
        return [make_json_safe(v) for v in data]
    elif isinstance(data, (np.bool_, np.bool)):
        return bool(data)
    elif isinstance(data, np.integer):
        return int(data)
    elif isinstance(data, np.floating):
        return float(data)
    elif isinstance(data, np.ndarray):
        return data.tolist()
    elif hasattr(data, 'item') and callable(getattr(data, 'item')):
        try:
            return data.item()
        except Exception:
            return str(data)
    return data

app = Flask(__name__)
app.config.from_object(Config)
app.json = NumpySafeJSONProvider(app)
CORS(app)

# Initialize database schema
init_db()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in Config.ALLOWED_EXTENSIONS


@app.route('/static/uploads/<path:filename>')
def serve_uploaded_file(filename):
    """Serve uploaded images/reports from Config.UPLOAD_FOLDER (supports DATA_DIR mounts)."""
    return send_from_directory(Config.UPLOAD_FOLDER, filename)


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint verifying database connectivity and record counts."""
    db = get_db()
    try:
        check_db_connection()
        reg_count = db.query(RegisteredImage).count()
        an_count = db.query(AnalysisRecord).count()
        return jsonify({
            'status': 'ok',
            'database': ACTIVE_DB_NAME,
            'registered_images': reg_count,
            'analysis_records': an_count
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'database': ACTIVE_DB_NAME,
            'error': str(e)
        }), 500
    finally:
        db.close()

# =========================================================================
# Web Pages (HTML Routes)
# =========================================================================

@app.route('/')
def index():
    """Module 1: Dashboard"""
    return render_template('index.html', active_page='dashboard', db_name=ACTIVE_DB_NAME)

@app.route('/register')
def register_page():
    """Module 2: Image Registration"""
    return render_template('register.html', active_page='register', db_name=ACTIVE_DB_NAME)

@app.route('/verify')
def verify_page():
    """Module 3: Image Verification"""
    return render_template('verify.html', active_page='verify', db_name=ACTIVE_DB_NAME)

@app.route('/forensic')
def forensic_page():
    """Module 4: Digital Forensic Analysis Lab"""
    return render_template('forensic.html', active_page='forensic', db_name=ACTIVE_DB_NAME)

@app.route('/reports')
def reports_page():
    """Forensic Report Archive"""
    db = get_db()
    try:
        records = db.query(AnalysisRecord).order_by(AnalysisRecord.created_at.desc()).all()
        return render_template('reports.html', active_page='reports', records=[r.to_dict() for r in records], db_name=ACTIVE_DB_NAME)
    except Exception as e:
        flash(f"Database error loading reports: {e}", "error")
        return render_template('reports.html', active_page='reports', records=[], db_name=ACTIVE_DB_NAME)
    finally:
        db.close()

@app.route('/report/<analysis_id>')
def report_detail_page(analysis_id):
    """Module 5: Interactive Web Forensic Report"""
    db = get_db()
    try:
        record = db.query(AnalysisRecord).filter(AnalysisRecord.analysis_id == analysis_id).first()
        if not record:
            flash("Forensic Report not found", "error")
            return redirect(url_for('reports_page'))
        return render_template('report_view.html', active_page='reports', record=record.to_dict(), db_name=ACTIVE_DB_NAME)
    finally:
        db.close()

# =========================================================================
# API Endpoints
# =========================================================================

@app.route('/api/dashboard/stats', methods=['GET'])
def get_dashboard_stats():
    """Fetches high-level metrics and recent verification activities."""
    db = get_db()
    try:
        total_registered = db.query(RegisteredImage).count()
        total_analysed = db.query(AnalysisRecord).count()
        
        # Count verdicts without loading full findings_json blobs into memory
        verdict_rows = db.query(AnalysisRecord.verdict).all()
        manipulated_count = sum(
            1 for (v,) in verdict_rows
            if v and any(k in v for k in ['MODIFIED', 'TAMPERED', 'SUSPICIOUS'])
        )
        verified_clean_count = sum(
            1 for (v,) in verdict_rows
            if v and any(k in v for k in ['AUTHENTIC', 'CLEAN', 'COMPRESSED'])
        )
        
        recent = db.query(AnalysisRecord).order_by(AnalysisRecord.created_at.desc()).limit(7).all()

        return jsonify({
            'success': True,
            'stats': {
                'total_registered': total_registered,
                'total_analysed': total_analysed,
                'potentially_manipulated': manipulated_count,
                'successfully_verified': verified_clean_count,
                'active_database': ACTIVE_DB_NAME
            },
            'recent_activities': [r.to_dict() for r in recent]
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        db.close()


@app.route('/api/registered-images', methods=['GET'])
def list_registered_images():
    """Lists registered images for quick dropdown selection or comparison targeting."""
    db = get_db()
    try:
        rows = db.query(
            RegisteredImage.image_id,
            RegisteredImage.filename,
            RegisteredImage.registered_at
        ).order_by(RegisteredImage.registered_at.desc()).all()
        return jsonify({
            'success': True,
            'images': [{
                'image_id': image_id,
                'filename': filename,
                'registered_at': registered_at.strftime('%Y-%m-%d %H:%M') if registered_at else ''
            } for image_id, filename, registered_at in rows]
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        db.close()


@app.route('/api/register', methods=['POST'])
def register_image():
    """
    Module 2: Image Registration Endpoint
    - Upload original image
    - Generate unique Image ID
    - Embed invisible DL watermark
    - Store records in database
    """
    if 'image' not in request.files:
        return jsonify({'success': False, 'error': 'No image file provided in request.'}), 400

    file = request.files['image']
    if file.filename == '':
        return jsonify({'success': False, 'error': 'Empty filename uploaded.'}), 400

    if not allowed_file(file.filename):
        return jsonify({'success': False, 'error': f'Invalid file format. Allowed: {", ".join(Config.ALLOWED_EXTENSIONS)}'}), 400

    db = get_db()
    try:
        # Secure filename and unique ID
        clean_name = secure_filename(file.filename)
        date_str = datetime.now().strftime('%Y%m%d')
        unique_suffix = uuid.uuid4().hex[:6].upper()
        image_id = f"TL-{date_str}-{unique_suffix}"

        # Paths
        orig_filename = f"{image_id}_orig_{clean_name}"
        wm_filename = f"{image_id}_wm_{os.path.splitext(clean_name)[0]}.png" # PNG ensures lossless watermark retention
        
        orig_path = os.path.join(Config.ORIGINALS_FOLDER, orig_filename)
        wm_path = os.path.join(Config.WATERMARKED_FOLDER, wm_filename)

        # Save uploaded original
        file.save(orig_path)
        file_size = os.path.getsize(orig_path)

        # 1. Compute Cryptographic SHA-256 Hash and Perceptual Hashes
        orig_sha256 = HashingService.calculate_sha256(orig_path)

        # Open raw PIL image and extract metadata before EXIF transposition
        raw_pil = Image.open(orig_path)
        mime_type = file.mimetype or f"image/{raw_pil.format.lower() if raw_pil.format else 'jpeg'}"
        metadata = ForensicService.analyze_metadata(raw_pil, filename=clean_name)

        # Normalize to visual upright orientation so pHash and embedded watermarks
        # remain consistent across EXIF-stripped social/messenger copies and PNG downloads
        pil_upright = ImageOps.exif_transpose(raw_pil)
        width, height = pil_upright.size
        p_hashes = HashingService.calculate_perceptual_hashes(pil_upright)

        # 2. Embed Invisible Digital Watermark via PyTorch CNN
        watermarked_pil, payload_bin, wm_metrics = WatermarkingService.embed_watermark(pil_upright, image_id)

        # 3. Attach SHA-256 hash and Image ID directly to image metadata
        png_info = PngImagePlugin.PngInfo()
        png_info.add_text("TruthLens-SHA256", orig_sha256)
        png_info.add_text("TruthLens-ImageID", image_id)
        watermarked_pil.save(wm_path, 'PNG', optimize=True, pnginfo=png_info)
        wm_sha256 = HashingService.calculate_sha256(wm_path)

        # 4. Save record to database with SHA-256 and perceptual hashes
        ref_b64 = _encode_reference_b64(pil_upright)
        new_record = RegisteredImage(
            image_id=image_id,
            filename=clean_name,
            original_path=orig_path,
            watermarked_path=wm_path,
            sha256_hash=orig_sha256,
            watermarked_sha256=wm_sha256,
            phash=p_hashes['phash'],
            dhash=p_hashes['dhash'],
            watermark_payload=payload_bin,
            file_size=file_size,
            width=width,
            height=height,
            mime_type=mime_type,
            metadata_json=json.dumps(make_json_safe(metadata), default=json_default_serializer),
            reference_b64=ref_b64
        )
        db.add(new_record)
        if ref_b64:
            # Backfill earlier registrations of the same master image missing reference_b64
            prior_dupes = db.query(RegisteredImage).filter(
                (RegisteredImage.sha256_hash == orig_sha256) |
                ((RegisteredImage.phash == p_hashes['phash']) & (RegisteredImage.dhash == p_hashes['dhash']))
            ).all()
            for dup in prior_dupes:
                if not getattr(dup, 'reference_b64', None):
                    dup.reference_b64 = ref_b64
        db.commit()
        db.refresh(new_record)

        return jsonify({
            'success': True,
            'message': 'Image registered successfully with SHA-256 hash recorded and digital watermark embedded.',
            'image_id': image_id,
            'sha256_hash': orig_sha256,
            'watermarked_sha256': wm_sha256,
            'phash': p_hashes['phash'],
            'record': new_record.to_dict(),
            'watermark_metrics': wm_metrics,
            'original_url': f"/static/uploads/originals/{orig_filename}",
            'watermarked_url': f"/static/uploads/watermarked/{wm_filename}"
        })

    except Exception as e:
        db.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        db.close()
        gc.collect()


@app.route('/api/verify', methods=['POST'])
def verify_image():
    """
    Module 3 & 4: Image Verification & Forensic Analysis
    Supports Scenario A (Registered Original) & Scenario B (Unregistered Image).
    Generates interactive heatmaps and downloadable PDF report.
    """
    if 'image' not in request.files:
        return jsonify({'success': False, 'error': 'No image file uploaded.'}), 400

    file = request.files['image']
    if file.filename == '':
        return jsonify({'success': False, 'error': 'Empty file selected.'}), 400

    if not allowed_file(file.filename):
        return jsonify({'success': False, 'error': f'Unsupported file format. Allowed: {", ".join(Config.ALLOWED_EXTENSIONS)}'}), 400

    db = get_db()
    try:
        clean_name = secure_filename(file.filename)
        date_str = datetime.now().strftime('%Y%m%d')
        unique_suffix = uuid.uuid4().hex[:6].upper()
        analysis_id = f"AN-{date_str}-{unique_suffix}"

        # Save query image
        query_filename = f"{analysis_id}_{clean_name}"
        query_path = os.path.join(Config.QUERY_FOLDER, query_filename)
        file.save(query_path)

        raw_pil_image = Image.open(query_path)
        upright_pil = ImageOps.exif_transpose(raw_pil_image)

        # 1. Compute Cryptographic SHA-256 Hash and Perceptual Hashes on visual orientation
        query_sha256 = HashingService.calculate_sha256(query_path)
        query_hashes = HashingService.calculate_perceptual_hashes(upright_pil)
        query_phash = query_hashes['phash']
        query_dhash = query_hashes['dhash']

        # 2. Multi-tier database matching (pass raw_pil_image for container metadata inspection)
        target_image_id = request.form.get('target_image_id', '').strip()
        match_info = HashingService.find_matches_in_db(
            query_sha256=query_sha256,
            query_phash=query_phash,
            query_dhash=query_dhash,
            query_filename=clean_name,
            target_image_id=target_image_id,
            similarity_threshold=70.0,
            pil_image=raw_pil_image,
            upright_pil=upright_pil
        )
        registered_record = match_info.get('registered_image')
        match_type = match_info.get('match_type', 'UNREGISTERED')
        sha256_match = match_info.get('sha256_match', False)
        phash_similarity = match_info.get('phash_similarity', 0.0)

        # 3. Digital watermark extraction and automatic association on visual orientation
        expected_id = registered_record.image_id if registered_record else None
        wm_res = WatermarkingService.extract_and_verify(upright_pil, expected_id)

        # If a purely visual/filename match (pHash/filename) didn't contain that record's watermark,
        # scan all DB records in case a newer duplicate/watermarked copy matches with high confidence.
        if (
            registered_record
            and not wm_res['watermark_detected']
            and match_type in ['PHASH_SIMILAR', 'FILENAME_MATCH', 'FEATURE_MATCH']
        ):
            wm_scan = WatermarkingService.extract_and_verify(upright_pil, None)
            if wm_scan['watermark_detected'] and wm_scan.get('bit_accuracy', 0.0) >= 75.0 and wm_scan.get('matched_image_id'):
                wm_rec = db.query(RegisteredImage).filter(
                    RegisteredImage.image_id == wm_scan['matched_image_id']
                ).first()
                if wm_rec:
                    registered_record = wm_rec
                    wm_res = wm_scan
                    match_type = 'WATERMARK_RECOVERED'

        # Recover a registered record from a valid embedded watermark if not yet matched
        if not registered_record and wm_res['watermark_detected'] and wm_res.get('matched_image_id'):
            recovered_record = db.query(RegisteredImage).filter(
                RegisteredImage.image_id == wm_res['matched_image_id']
            ).first()
            if recovered_record:
                registered_record = recovered_record
                match_type = 'WATERMARK_RECOVERED'

        # 4. Re-verify cryptographic SHA-256 match when a registered asset is identified
        if registered_record:
            is_orig_sha = (registered_record.sha256_hash == query_sha256)
            is_wm_sha = (getattr(registered_record, 'watermarked_sha256', None) == query_sha256)
            sha256_match = is_orig_sha or is_wm_sha
            if sha256_match:
                phash_similarity = 100.0
            elif phash_similarity == 0.0:
                psim, _ = HashingService.compute_phash_similarity(query_phash, registered_record.phash)
                phash_similarity = psim

        # 5. Side-by-side Comparison with Registered Original (Scenario A)
        comparison_res = None
        diff_heatmap_rel = None
        if registered_record:
            orig_pil = None
            source_path, ref_b64 = _resolve_reference_source(db, registered_record)

            if source_path:
                orig_pil = Image.open(source_path)
            elif ref_b64:
                try:
                    orig_pil = Image.open(io.BytesIO(base64.b64decode(ref_b64)))
                except Exception:
                    orig_pil = None

            if orig_pil is not None:
                diff_path = os.path.join(Config.FORENSIC_CACHE_FOLDER, f"diff_{analysis_id}.jpg")
                try:
                    comparison_res = ComparisonService.compare_images(orig_pil, upright_pil, diff_path)
                finally:
                    orig_pil.close()
                diff_heatmap_rel = f"/static/uploads/forensic_cache/diff_{analysis_id}.jpg"

                # Avoid false positive matching when image has almost no similarity and not explicit target or exact hash
                if match_type not in ['TARGET_SPECIFIED', 'EXACT_HASH', 'ATTACHED_METADATA_MATCH'] and comparison_res['ssim'] < 0.35:
                    registered_record = None
                    match_type = 'UNREGISTERED'
                    sha256_match = False
                    comparison_res = None
                    diff_heatmap_rel = None

        # 6. Multi-Modal Forensic Analysis Suite (pass raw_pil_image so EXIF/PNG metadata is preserved before transpose)
        forensic_res = ForensicService.run_full_forensics(
            raw_pil_image, Config.FORENSIC_CACHE_FOLDER, analysis_id, filename=clean_name
        )

        # 7. Synthesize Forensic Verdict (Scenario A vs Scenario B)
        verdict = "INCONCLUSIVE"
        verdict_badge = "info"
        confidence_rating = "Moderate"
        verdict_summary = ""

        is_registered = registered_record is not None
        ssim_score = comparison_res['ssim'] if comparison_res else None

        if is_registered:
            # ================= SCENARIO A: REGISTERED IMAGE =================
            if sha256_match:
                verdict = "AUTHENTIC_ORIGINAL"
                verdict_badge = "success"
                confidence_rating = "High"
                verdict_summary = (
                    f"The uploaded image is 100% authentic and unaltered. "
                    f"Cryptographic SHA-256 hash matches registered master record {registered_record.image_id} stored in database."
                )
            elif comparison_res and comparison_res['ssim'] >= 0.9995 and comparison_res['altered_percentage'] < 0.05:
                verdict = "AUTHENTIC_RE_ENCODED"
                verdict_badge = "info"
                confidence_rating = "High"
                verdict_summary = (
                    f"The uploaded image content is visually identical to registered master {registered_record.image_id} (SSIM {ssim_score:.4f}). "
                    "Container format re-save caused a cryptographic SHA-256 hash change, but no localized pixel tampering was detected."
                )
            elif ssim_score is not None and ssim_score < 0.35:
                verdict = "INCONCLUSIVE_REGISTERED_COMPARISON"
                verdict_badge = "warning"
                confidence_rating = "Low"
                verdict_summary = (
                    f"The upload has very low structural similarity to selected registered image {registered_record.image_id} "
                    f"(SSIM {ssim_score:.3f}). SHA-256 hash differs from registered master."
                )
            elif wm_res['watermark_detected'] and (ssim_score is not None and ssim_score >= 0.78) and not comparison_res.get('is_tampered', False):
                verdict = "SLIGHTLY_COMPRESSED_ORIGINAL"
                verdict_badge = "info"
                confidence_rating = "High"
                is_social = forensic_res['metadata'].get('transit_detected', False)
                plat = forensic_res['metadata'].get('transit_platform', 'Messaging / Social Media') if is_social else 'Format Re-encoding'
                verdict_summary = (
                    f"Corresponds to registered original {registered_record.image_id}. "
                    f"Visual structure confirmed (SSIM {ssim_score:.3f}). Embedded watermark is intact. "
                    f"Cryptographic SHA-256 hash has drifted from vault master due to {plat} transit/recompression without localized manipulation."
                )
            elif comparison_res is None:
                if wm_res['watermark_detected'] and not forensic_res['suspicious_flags'] and forensic_res['overall_forensic_risk'] < 45.0:
                    verdict = "SLIGHTLY_COMPRESSED_ORIGINAL"
                    verdict_badge = "info"
                    confidence_rating = "Moderate"
                    verdict_summary = (
                        f"Matched to registered record {registered_record.image_id} with intact embedded watermark and clean forensic signals. "
                        "Original master image file is unavailable on local server disk for pixel-by-pixel SSIM comparison."
                    )
                elif forensic_res['copymove']['copymove_detected'] or forensic_res['ai']['is_suspicious'] or forensic_res['overall_forensic_risk'] >= 55.0:
                    verdict = "TAMPERED_REGISTERED"
                    verdict_badge = "danger"
                    confidence_rating = "Moderate"
                    verdict_summary = (
                        f"Matched to registered record {registered_record.image_id}, SHA-256 differs from vault record, "
                        f"and forensic analysis flagged anomalies: {', '.join(forensic_res['suspicious_flags']) or 'high forensic risk'}."
                    )
                else:
                    verdict = "INCONCLUSIVE_REGISTERED_COMPARISON"
                    verdict_badge = "warning"
                    confidence_rating = "Low"
                    verdict_summary = (
                        f"Matched to registered record {registered_record.image_id}, but SHA-256 differs and the original master file "
                        "is unavailable on local server disk for pixel-level comparison."
                    )
            else:
                # Registered image but significant changes or hash alteration detected
                verdict = "TAMPERED_REGISTERED"
                verdict_badge = "danger"
                confidence_rating = "High"
                altered_pct = comparison_res['altered_percentage'] if comparison_res else 0.0
                tamper_regions = comparison_res.get('detected_regions', []) if comparison_res else []
                verdict_summary = (
                    f"Image modification confirmed against registered master asset {registered_record.image_id}. "
                    f"Cryptographic SHA-256 mismatch detected: Uploaded image hash differs from registered vault record. "
                    f"Visual comparison reveals approximately {altered_pct}% altered pixel density ({len(tamper_regions)} modified region(s) identified). "
                    f"{' '.join(forensic_res['suspicious_flags']) if forensic_res['suspicious_flags'] else 'Structural modification confirmed.'}"
                )
                if not any("SHA-256" in f for f in forensic_res['suspicious_flags']):
                    forensic_res['suspicious_flags'].insert(0, f"Cryptographic SHA-256 mismatch against registered master {registered_record.image_id}")

                if tamper_regions:
                    # Keep confirmed pixel-diff regions on ComparisonService's diff heatmap only;
                    # each forensic technique retains its own independent findings and markings.
                    forensic_res['overall_forensic_risk'] = max(forensic_res['overall_forensic_risk'], 88.0)
                    if not any("Confirmed localized pixel manipulation" in f for f in forensic_res['suspicious_flags']):
                        forensic_res['suspicious_flags'].append(
                            f"Confirmed localized pixel manipulation ({len(tamper_regions)} region(s)) against registered master {registered_record.image_id}"
                        )
        else:
            # ================ SCENARIO B: UNREGISTERED IMAGE ================
            # Evaluate independent pixel-level forensic signals and metadata without
            # assuming an unregistered asset is fake purely for lacking a DB record.
            flag_count = len(forensic_res['suspicious_flags'])
            risk_score = forensic_res['overall_forensic_risk']
            has_pixel_tamper_signal = (
                forensic_res['ela']['is_suspicious']
                or forensic_res['noise']['is_suspicious']
                or forensic_res['copymove']['copymove_detected']
                or forensic_res['ai']['is_suspicious']
                or forensic_res['metadata'].get('ai_metadata_detected', False)
            )

            if has_pixel_tamper_signal or risk_score >= 55.0:
                verdict = "UNREGISTERED_SUSPICIOUS"
                verdict_badge = "warning"
                confidence_rating = "High" if (flag_count >= 2 or risk_score >= 75.0) else "Moderate"
                verdict_summary = (
                    f"No registered database record found. Independent forensic analysis detected editing/manipulation indicators: "
                    f"{', '.join(forensic_res['suspicious_flags'])}."
                )
            elif risk_score >= 40.0 or flag_count > 0:
                verdict = "UNREGISTERED_POTENTIAL_ANOMALY"
                verdict_badge = "warning"
                confidence_rating = "Moderate"
                verdict_summary = (
                    f"No registered database record found. Editing software metadata or processing indicators detected "
                    f"({', '.join(forensic_res['suspicious_flags']) or f'{flag_count} indicator(s)'}), "
                    "without localized pixel splicing."
                )
            else:
                verdict = "UNREGISTERED_CLEAN"
                verdict_badge = "success"
                confidence_rating = "Moderate"
                verdict_summary = (
                    "No registered database record found. Independent digital forensic analysis found uniform error levels, "
                    "consistent sensor noise, no copy-move cloning, and no editing metadata (consistent with an unedited image, "
                    "though original provenance cannot be cryptographically proven without registration)."
                )

        # 8. Compile Findings JSON
        findings_payload = {
            'analysis_id': analysis_id,
            'scenario': 'Scenario A: Registered Asset' if is_registered else 'Scenario B: Unregistered Image',
            'is_registered': is_registered,
            'registered_image_id': registered_record.image_id if registered_record else None,
            'query_sha256': query_sha256,
            'query_phash': query_phash,
            'sha256_match': sha256_match,
            'phash_similarity': phash_similarity,
            'cryptographic_hash': {
                'query_sha256': query_sha256,
                'registered_sha256': registered_record.sha256_hash if registered_record else None,
                'sha256_match': sha256_match,
                'match_status': 'MATCH' if sha256_match else ('MISMATCH' if is_registered else 'UNREGISTERED')
            },
            'perceptual_hash': {
                'query_phash': query_phash,
                'registered_phash': registered_record.phash if registered_record else None,
                'similarity_percentage': phash_similarity
            },
            'match_info': {
                'match_type': match_type,
            },
            'watermark': wm_res,
            'metadata': forensic_res['metadata'],
            'ela': {
                'anomaly_score': forensic_res['ela']['anomaly_score'],
                'is_suspicious': forensic_res['ela']['is_suspicious'],
                'marked_regions_count': forensic_res['ela'].get('marked_regions_count', 0),
                'has_markings': forensic_res['ela'].get('has_markings', False),
                'detected_regions': forensic_res['ela'].get('detected_regions', []),
                'explanation': forensic_res['ela']['explanation'],
                'image_url': f"/static/uploads/forensic_cache/ela_{analysis_id}.jpg",
                'image_path': forensic_res['ela']['image_path']
            },
            'noise': {
                'inconsistency_score': forensic_res['noise']['inconsistency_score'],
                'is_suspicious': forensic_res['noise']['is_suspicious'],
                'marked_regions_count': forensic_res['noise'].get('marked_regions_count', 0),
                'has_markings': forensic_res['noise'].get('has_markings', False),
                'detected_regions': forensic_res['noise'].get('detected_regions', []),
                'explanation': forensic_res['noise']['explanation'],
                'image_url': f"/static/uploads/forensic_cache/noise_{analysis_id}.jpg",
                'image_path': forensic_res['noise']['image_path']
            },
            'copymove': {
                'copymove_detected': forensic_res['copymove']['copymove_detected'],
                'match_count': forensic_res['copymove']['match_count'],
                'marked_regions_count': forensic_res['copymove'].get('marked_regions_count', 0),
                'has_markings': forensic_res['copymove'].get('has_markings', False),
                'detected_regions': forensic_res['copymove'].get('detected_regions', []),
                'explanation': forensic_res['copymove']['explanation'],
                'image_url': f"/static/uploads/forensic_cache/copymove_{analysis_id}.jpg",
                'image_path': forensic_res['copymove']['image_path']
            },
            'ai': {
                'manipulation_score': forensic_res['ai']['manipulation_score'],
                'is_suspicious': forensic_res['ai']['is_suspicious'],
                'marked_regions_count': forensic_res['ai'].get('marked_regions_count', 0),
                'has_markings': forensic_res['ai'].get('has_markings', False),
                'detected_regions': forensic_res['ai'].get('detected_regions', []),
                'explanation': forensic_res['ai']['explanation'],
                'heatmap_url': f"/static/uploads/forensic_cache/ai_{analysis_id}.jpg",
                'heatmap_path': forensic_res['ai']['heatmap_path']
            },
            'comparison': comparison_res,
            'suspicious_flags': forensic_res['suspicious_flags'],
            'overall_forensic_risk': forensic_res['overall_forensic_risk']
        }
        # Sanitize findings payload to guarantee 100% JSON serializability
        findings_payload = make_json_safe(findings_payload)

        # 9. Generate Downloadable PDF Forensic Dossier
        report_pdf_name = f"Forensic_Report_{analysis_id}.pdf"
        report_pdf_path = os.path.join(Config.REPORTS_FOLDER, report_pdf_name)

        analysis_dict_for_pdf = {
            'analysis_id': analysis_id,
            'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'query_filename': clean_name,
            'query_sha256': query_sha256,
            'query_phash': query_phash,
            'sha256_match': bool(sha256_match),
            'phash_similarity': float(phash_similarity),
            'is_registered_match': bool(is_registered),
            'watermark_detected': bool(wm_res['watermark_detected']),
            'watermark_confidence': float(wm_res['confidence']),
            'extracted_payload': wm_res['extracted_payload'],
            'ssim_score': float(ssim_score) if ssim_score is not None else None,
            'ela_anomaly_score': float(forensic_res['ela']['anomaly_score']),
            'noise_inconsistency_score': float(forensic_res['noise']['inconsistency_score']),
            'copymove_detected': bool(forensic_res['copymove']['copymove_detected']),
            'copymove_count': int(forensic_res['copymove']['match_count']),
            'ai_manipulation_score': float(forensic_res['ai']['manipulation_score']),
            'verdict': verdict,
            'verdict_badge': verdict_badge,
            'confidence_rating': confidence_rating,
            'verdict_summary': verdict_summary,
            'registered_image': registered_record.to_dict() if registered_record else None,
            'findings': findings_payload
        }
        ReportService.generate_pdf_report(analysis_dict_for_pdf, report_pdf_path)

        # 10. Save record to DB
        new_analysis = AnalysisRecord(
            analysis_id=analysis_id,
            query_filename=clean_name,
            query_path=query_path,
            query_sha256=query_sha256,
            query_phash=query_phash,
            matched_registered_id=registered_record.id if registered_record else None,
            match_type=match_type,
            is_registered_match=bool(is_registered),
            sha256_match=bool(sha256_match),
            phash_similarity=float(phash_similarity),
            watermark_detected=bool(wm_res['watermark_detected']),
            watermark_confidence=float(wm_res['confidence']),
            extracted_payload=wm_res['extracted_payload'],
            ssim_score=float(ssim_score) if ssim_score is not None else None,
            ela_anomaly_score=float(forensic_res['ela']['anomaly_score']),
            noise_inconsistency_score=float(forensic_res['noise']['inconsistency_score']),
            copymove_detected=bool(forensic_res['copymove']['copymove_detected']),
            copymove_count=int(forensic_res['copymove']['match_count']),
            ai_manipulation_score=float(forensic_res['ai']['manipulation_score']),
            verdict=verdict,
            verdict_badge=verdict_badge,
            confidence_rating=confidence_rating,
            verdict_summary=verdict_summary,
            findings_json=json.dumps(findings_payload, default=json_default_serializer),
            report_path=report_pdf_path
        )
        db.add(new_analysis)
        db.commit()
        db.refresh(new_analysis)

        return jsonify({
            'success': True,
            'analysis_id': analysis_id,
            'is_registered': is_registered,
            'registered_image_id': registered_record.image_id if registered_record else None,
            'match_type': match_type,
            'query_sha256': query_sha256,
            'query_phash': query_phash,
            'sha256_match': sha256_match,
            'phash_similarity': phash_similarity,
            'verdict': verdict,
            'verdict_badge': verdict_badge,
            'confidence_rating': confidence_rating,
            'verdict_summary': verdict_summary,
            'query_image_url': f"/static/uploads/query/{query_filename}",
            'registered_image': registered_record.to_dict() if registered_record else None,
            'findings': findings_payload,
            'report_pdf_url': f"/api/download/report/{analysis_id}",
            'web_report_url': f"/report/{analysis_id}"
        })

    except Exception as e:
        db.rollback()
        return jsonify({'success': False, 'error': str(e)}), 500
    finally:
        db.close()
        gc.collect()


@app.route('/api/download/report/<analysis_id>')
def download_pdf_report(analysis_id):
    """Downloads the generated forensic PDF dossier (regenerating from DB if ephemeral disk cleared)."""
    db = get_db()
    try:
        rec = db.query(AnalysisRecord).filter(AnalysisRecord.analysis_id == analysis_id).first()
        if not rec:
            return jsonify({'success': False, 'error': 'PDF Report record not found'}), 404
        report_path = rec.report_path
        if not report_path or not os.path.exists(report_path):
            report_path = os.path.join(Config.REPORTS_FOLDER, f"Forensic_Report_{analysis_id}.pdf")
            ReportService.generate_pdf_report(rec.to_dict(), report_path)
            rec.report_path = report_path
            db.commit()
        return send_file(
            report_path,
            as_attachment=True,
            download_name=f"TruthLens_Report_{analysis_id}.pdf",
            mimetype='application/pdf'
        )
    finally:
        db.close()


@app.route('/api/registered-preview/<image_id>')
def registered_preview_image(image_id):
    """Serves registered original from disk, or falls back to DB reference preview after ephemeral disk reset."""
    db = get_db()
    try:
        rec = db.query(RegisteredImage).filter(RegisteredImage.image_id == image_id).first()
        if not rec:
            return jsonify({'success': False, 'error': 'Registered image not found'}), 404
        source_path, ref_b64 = _resolve_reference_source(db, rec)
        if source_path:
            return send_file(source_path)
        if ref_b64:
            raw = base64.b64decode(ref_b64)
            return send_file(io.BytesIO(raw), mimetype='image/jpeg')
        return jsonify({'success': False, 'error': 'Registered preview unavailable'}), 404
    finally:
        db.close()


@app.route('/api/download/watermarked/<image_id>')
def download_watermarked_image(image_id):
    """Downloads the watermarked original image."""
    db = get_db()
    try:
        rec = db.query(RegisteredImage).filter(RegisteredImage.image_id == image_id).first()
        if not rec or not rec.watermarked_path or not os.path.exists(rec.watermarked_path):
            return jsonify({'success': False, 'error': 'Watermarked file not found'}), 404
        return send_file(
            rec.watermarked_path,
            as_attachment=True,
            download_name=f"TruthLens_{image_id}_watermarked.png"
        )
    finally:
        db.close()

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5000))
    is_dev = os.getenv('FLASK_ENV', 'development').lower() == 'development'
    print(f"\n[TruthLens] Starting server on http://127.0.0.1:{port}")
    app.run(host='0.0.0.0', port=port, debug=is_dev, use_reloader=False)
