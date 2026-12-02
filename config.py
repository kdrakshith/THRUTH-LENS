import os
import pymysql
from dotenv import load_dotenv

# Load environment variables from .env if present
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'truthlens-security-salt-2026-default')
    
    # Optional persistent data directory (e.g. Render Persistent Disk or Railway Volume at /data)
    DATA_DIR = os.getenv('DATA_DIR', '').strip()

    # Upload Directories
    UPLOAD_FOLDER = os.path.join(DATA_DIR, 'uploads') if DATA_DIR else os.path.join(BASE_DIR, 'static', 'uploads')
    ORIGINALS_FOLDER = os.path.join(UPLOAD_FOLDER, 'originals')
    WATERMARKED_FOLDER = os.path.join(UPLOAD_FOLDER, 'watermarked')
    QUERY_FOLDER = os.path.join(UPLOAD_FOLDER, 'query')
    FORENSIC_CACHE_FOLDER = os.path.join(UPLOAD_FOLDER, 'forensic_cache')
    REPORTS_FOLDER = os.path.join(UPLOAD_FOLDER, 'reports')
    
    ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp', 'bmp', 'tiff'}
    MAX_CONTENT_LENGTH = 32 * 1024 * 1024  # 32MB max upload
    
    # Watermarking Parameters
    WATERMARK_STRENGTH = float(os.getenv('WATERMARK_STRENGTH', '0.035'))
    PAYLOAD_BITS = int(os.getenv('PAYLOAD_BITS', '64'))
    SECRET_SALT = os.getenv('SECRET_SALT', 'TruthLensDLAuthKey2026')

    
    # Database Settings (supports DATABASE_URL for Render/Railway, MySQL, or SQLite)
    DB_TYPE = os.getenv('DB_TYPE', 'auto').lower()
    DATABASE_URL = (
        os.getenv('DATABASE_URL')
        or os.getenv('POSTGRES_URL')
        or os.getenv('MYSQL_URL')
        or os.getenv('MYSQL_PUBLIC_URL')
        or ''
    ).strip()
    SQLITE_PATH = os.getenv('SQLITE_PATH', '').strip()
    MYSQL_HOST = (os.getenv('MYSQL_HOST') or os.getenv('MYSQLHOST') or 'localhost').strip()
    MYSQL_PORT = int(os.getenv('MYSQL_PORT') or os.getenv('MYSQLPORT') or '3306')
    MYSQL_USER = (os.getenv('MYSQL_USER') or os.getenv('MYSQLUSER') or 'root').strip()
    MYSQL_PASSWORD = os.getenv('MYSQL_PASSWORD') if os.getenv('MYSQL_PASSWORD') is not None else os.getenv('MYSQLPASSWORD', '')
    MYSQL_DATABASE = (os.getenv('MYSQL_DATABASE') or os.getenv('MYSQLDATABASE') or 'truthlens_db').strip()

    @staticmethod
    def _normalize_database_url(raw_url):
        """Normalize cloud provider URLs for SQLAlchemy 2.x drivers."""
        url = raw_url.strip()
        if url.startswith('postgres://'):
            url = 'postgresql+psycopg2://' + url[len('postgres://'):]
            return url, 'PostgreSQL'
        if url.startswith('postgresql://'):
            url = 'postgresql+psycopg2://' + url[len('postgresql://'):]
            return url, 'PostgreSQL'
        if url.startswith('postgresql+'):
            return url, 'PostgreSQL'
        if url.startswith('mysql://'):
            url = 'mysql+pymysql://' + url[len('mysql://'):]
            return url, 'MySQL'
        if url.startswith('mysql2://'):
            url = 'mysql+pymysql://' + url[len('mysql2://'):]
            return url, 'MySQL'
        if url.startswith('mysql+'):
            return url, 'MySQL'
        if url.startswith('sqlite:'):
            return url, 'SQLite'
        return url, 'SQL'

    @classmethod
    def get_database_uri(cls):
        """
        Determines and tests database connectivity.
        1. Uses DATABASE_URL (PostgreSQL / MySQL) when provided (Render / Railway).
        2. Otherwise tries MySQL when configured/reachable.
        3. Falls back transparently to local (or DATA_DIR/SQLITE_PATH) SQLite.
        """
        if cls.DB_TYPE != 'sqlite' and cls.DATABASE_URL:
            return cls._normalize_database_url(cls.DATABASE_URL)

        if cls.DB_TYPE in ['mysql', 'auto']:
            try:
                # Try pinging MySQL server
                conn = pymysql.connect(
                    host=cls.MYSQL_HOST,
                    port=cls.MYSQL_PORT,
                    user=cls.MYSQL_USER,
                    password=cls.MYSQL_PASSWORD,
                    connect_timeout=2
                )
                with conn.cursor() as cursor:
                    cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{cls.MYSQL_DATABASE}` CHARACTER SET utf8mb4;")
                conn.commit()
                conn.close()
                
                # Format SQLAlchemy MySQL URL
                pwd_part = f":{cls.MYSQL_PASSWORD}" if cls.MYSQL_PASSWORD else ""
                mysql_uri = f"mysql+pymysql://{cls.MYSQL_USER}{pwd_part}@{cls.MYSQL_HOST}:{cls.MYSQL_PORT}/{cls.MYSQL_DATABASE}"
                return mysql_uri, "MySQL"
            except Exception as e:
                if cls.DB_TYPE == 'mysql':
                    print(f"[TruthLens Config Warning] MySQL connection failed: {e}. Falling back to SQLite.")
        
        # SQLite Fallback (respects SQLITE_PATH or DATA_DIR for persistent disks)
        if cls.SQLITE_PATH:
            sqlite_path = cls.SQLITE_PATH
        elif cls.DATA_DIR:
            sqlite_path = os.path.join(cls.DATA_DIR, 'truthlens.db')
        else:
            sqlite_path = os.path.join(BASE_DIR, 'truthlens.db')
        os.makedirs(os.path.dirname(os.path.abspath(sqlite_path)), exist_ok=True)
        sqlite_uri = f"sqlite:///{sqlite_path}"
        return sqlite_uri, "SQLite"

# Ensure all upload subdirectories exist
for path in [
    Config.UPLOAD_FOLDER,
    Config.ORIGINALS_FOLDER,
    Config.WATERMARKED_FOLDER,
    Config.QUERY_FOLDER,
    Config.FORENSIC_CACHE_FOLDER,
    Config.REPORTS_FOLDER
]:
    os.makedirs(path, exist_ok=True)
