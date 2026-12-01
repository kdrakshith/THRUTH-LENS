import os
import pymysql
from dotenv import load_dotenv

# Load environment variables from .env if present
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'truthlens-security-salt-2026-default')
    
    # Upload Directories
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')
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

    
    # Database Settings
    DB_TYPE = os.getenv('DB_TYPE', 'auto').lower()
    MYSQL_HOST = os.getenv('MYSQL_HOST', 'localhost')
    MYSQL_PORT = int(os.getenv('MYSQL_PORT', '3306'))
    MYSQL_USER = os.getenv('MYSQL_USER', 'root')
    MYSQL_PASSWORD = os.getenv('MYSQL_PASSWORD', '')
    MYSQL_DATABASE = os.getenv('MYSQL_DATABASE', 'truthlens_db')
    
    @classmethod
    def get_database_uri(cls):
        """
        Determines and tests database connectivity.
        If MySQL is available and configured, uses MySQL via PyMySQL.
        Otherwise, falls back transparently to local SQLite.
        """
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
        
        # SQLite Fallback
        sqlite_path = os.path.join(BASE_DIR, 'truthlens.db')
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
