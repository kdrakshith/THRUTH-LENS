from datetime import datetime, timezone
import json
from sqlalchemy import (
    create_engine, Column, Integer, String, Text, BigInteger, 
    DateTime, Boolean, Float, ForeignKey, inspect, event, text
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from config import Config

def get_utc_now():
    return datetime.now(timezone.utc)

# Get database connection URL and active driver
DB_URI, ACTIVE_DB_NAME = Config.get_database_uri()
IS_SQLITE = DB_URI.startswith("sqlite")

# Engine and session creation
engine_kwargs = {
    "echo": False,
}
if IS_SQLITE:
    engine_kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
else:
    engine_kwargs["pool_pre_ping"] = True
    engine_kwargs["pool_recycle"] = 300

engine = create_engine(DB_URI, **engine_kwargs)

if IS_SQLITE:
    @event.listens_for(engine, "connect")
    def _configure_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class RegisteredImage(Base):
    __tablename__ = 'registered_images'

    id = Column(Integer, primary_key=True, autoincrement=True)
    image_id = Column(String(36), unique=True, nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    original_path = Column(String(500), nullable=False)
    watermarked_path = Column(String(500), nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True)
    watermarked_sha256 = Column(String(64), nullable=True)
    phash = Column(String(64), nullable=False, index=True)
    dhash = Column(String(64), nullable=True)
    watermark_payload = Column(String(128), nullable=False)
    file_size = Column(BigInteger, nullable=False)
    width = Column(Integer, nullable=False)
    height = Column(Integer, nullable=False)
    mime_type = Column(String(64), nullable=False)
    metadata_json = Column(Text, nullable=True)
    reference_b64 = Column(Text, nullable=True)
    registered_at = Column(DateTime, default=get_utc_now, nullable=False)

    # Relationships
    analyses = relationship("AnalysisRecord", back_populates="registered_image", cascade="all, delete-orphan")

    def to_dict(self):
        metadata = {}
        if self.metadata_json:
            try:
                metadata = json.loads(self.metadata_json)
            except Exception:
                metadata = {}
        return {
            'id': self.id,
            'image_id': self.image_id,
            'filename': self.filename,
            'original_path': self.original_path,
            'watermarked_path': self.watermarked_path,
            'sha256_hash': self.sha256_hash,
            'watermarked_sha256': self.watermarked_sha256,
            'phash': self.phash,
            'dhash': self.dhash,
            'watermark_payload': self.watermark_payload,
            'file_size': self.file_size,
            'width': self.width,
            'height': self.height,
            'mime_type': self.mime_type,
            'metadata': metadata,
            'has_reference_preview': bool(self.reference_b64),
            'registered_at': self.registered_at.strftime('%Y-%m-%d %H:%M:%S') if self.registered_at else ''
        }


class AnalysisRecord(Base):
    __tablename__ = 'analysis_records'

    id = Column(Integer, primary_key=True, autoincrement=True)
    analysis_id = Column(String(36), unique=True, nullable=False, index=True)
    query_filename = Column(String(255), nullable=False)
    query_path = Column(String(500), nullable=False)
    query_sha256 = Column(String(64), nullable=False, index=True)
    query_phash = Column(String(64), nullable=False)
    matched_registered_id = Column(Integer, ForeignKey('registered_images.id', ondelete='SET NULL'), nullable=True)
    
    match_type = Column(String(50), default='UNREGISTERED', nullable=False)
    is_registered_match = Column(Boolean, default=False, nullable=False)
    sha256_match = Column(Boolean, default=False, nullable=False)
    phash_similarity = Column(Float, default=0.0, nullable=False)
    watermark_detected = Column(Boolean, default=False, nullable=False)
    watermark_confidence = Column(Float, default=0.0, nullable=False)
    extracted_payload = Column(String(128), nullable=True)
    ssim_score = Column(Float, nullable=True)
    
    # Forensic Scores
    ela_anomaly_score = Column(Float, default=0.0, nullable=False)
    noise_inconsistency_score = Column(Float, default=0.0, nullable=False)
    copymove_detected = Column(Boolean, default=False, nullable=False)
    copymove_count = Column(Integer, default=0, nullable=False)
    ai_manipulation_score = Column(Float, default=0.0, nullable=False)
    
    # Verdict Details
    verdict = Column(String(64), nullable=False)
    verdict_badge = Column(String(32), default='info', nullable=False)
    confidence_rating = Column(String(32), default='Moderate', nullable=False)
    verdict_summary = Column(Text, nullable=False)
    findings_json = Column(Text, nullable=True)
    report_path = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=get_utc_now, nullable=False)

    # Relationships
    registered_image = relationship("RegisteredImage", back_populates="analyses")

    def to_dict(self):
        findings = {}
        if self.findings_json:
            try:
                findings = json.loads(self.findings_json)
            except Exception:
                findings = {}
        return {
            'id': self.id,
            'analysis_id': self.analysis_id,
            'query_filename': self.query_filename,
            'query_path': self.query_path,
            'query_sha256': self.query_sha256,
            'query_phash': self.query_phash,
            'matched_registered_id': self.matched_registered_id,
            'match_type': self.match_type,
            'is_registered_match': self.is_registered_match,
            'sha256_match': self.sha256_match,
            'phash_similarity': round(self.phash_similarity, 2) if self.phash_similarity is not None else 0.0,
            'watermark_detected': self.watermark_detected,
            'watermark_confidence': round(self.watermark_confidence, 2),
            'extracted_payload': self.extracted_payload,
            'ssim_score': round(self.ssim_score, 4) if self.ssim_score is not None else None,
            'ela_anomaly_score': round(self.ela_anomaly_score, 2),
            'noise_inconsistency_score': round(self.noise_inconsistency_score, 2),
            'copymove_detected': self.copymove_detected,
            'copymove_count': self.copymove_count,
            'ai_manipulation_score': round(self.ai_manipulation_score, 2),
            'verdict': self.verdict,
            'verdict_badge': self.verdict_badge,
            'confidence_rating': self.confidence_rating,
            'verdict_summary': self.verdict_summary,
            'findings': findings,
            'report_path': self.report_path,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else '',
            'registered_image': self.registered_image.to_dict() if self.registered_image else None
        }


def init_db():
    """Create tables if they do not exist and ensure required columns."""
    Base.metadata.create_all(bind=engine)
    _ensure_hash_columns()
    print(f"[TruthLens Database] Connected successfully to {ACTIVE_DB_NAME} ({DB_URI.split('@')[-1] if '@' in DB_URI else DB_URI})")


def _ensure_hash_columns():
    """Ensure required cryptographic and perceptual hash columns exist in tables."""
    dialect_name = engine.dialect.name
    bool_default = 'FALSE' if dialect_name == 'postgresql' else '0'
    required_columns = {
        'registered_images': {
            'sha256_hash': 'VARCHAR(64)',
            'watermarked_sha256': 'VARCHAR(64)',
            'phash': 'VARCHAR(64)',
            'dhash': 'VARCHAR(64)',
            'reference_b64': 'TEXT',
        },
        'analysis_records': {
            'query_sha256': 'VARCHAR(64)',
            'query_phash': 'VARCHAR(64)',
            'sha256_match': f'BOOLEAN DEFAULT {bool_default}',
            'phash_similarity': 'FLOAT DEFAULT 0.0',
        }
    }
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    preparer = engine.dialect.identifier_preparer
    with engine.begin() as connection:
        for table, columns in required_columns.items():
            if table not in existing_tables:
                continue
            table_inspector = inspect(connection)
            existing_cols = {c['name'] for c in table_inspector.get_columns(table)}
            quoted_table = preparer.quote(table)
            for col_name, col_type in columns.items():
                if col_name not in existing_cols:
                    quoted_col = preparer.quote(col_name)
                    connection.exec_driver_sql(f'ALTER TABLE {quoted_table} ADD COLUMN {quoted_col} {col_type}')


def check_db_connection():
    """Verify live database connectivity for health checks."""
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return True


def get_db():
    """Dependency / context session provider."""
    db = SessionLocal()
    try:
        return db
    finally:
        pass
