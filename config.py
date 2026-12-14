import os
import secrets
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, '.env'))


def _env_int(name: str, default: int, min_val: int = 1, max_val: int | None = None) -> int:
    try:
        val = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        val = default
    if val < min_val:
        val = min_val
    if max_val is not None and val > max_val:
        val = max_val
    return val


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ('1', 'true', 'yes', 'on')


def _resolve_secret_key() -> str:
    env_key = os.environ.get('SECRET_KEY', '').strip()
    if env_key:
        return env_key

    instance_dir = os.path.join(BASE_DIR, 'instance')
    os.makedirs(instance_dir, exist_ok=True)
    key_file = os.path.join(instance_dir, '.secret_key')
    if os.path.isfile(key_file):
        try:
            with open(key_file, 'r', encoding='utf-8') as f:
                saved = f.read().strip()
                if len(saved) >= 32:
                    return saved
        except OSError:
            pass

    generated = secrets.token_hex(32)
    try:
        with open(key_file, 'w', encoding='utf-8') as f:
            f.write(generated)
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
    except OSError:
        pass
    return generated


class Config:
    BASE_DIR = BASE_DIR
    SECRET_KEY = _resolve_secret_key()
    DEBUG = _env_bool('FLASK_DEBUG', False)
    HOST = os.environ.get('HOST', '127.0.0.1')
    PORT = _env_int('PORT', 5000, min_val=1, max_val=65535)
    TRUST_PROXY = _env_bool('TRUST_PROXY', False)

    # Storage & Database
    DATABASE_PATH = os.environ.get('DATABASE_PATH') or os.path.join(BASE_DIR, 'nocel.db')
    UPLOAD_DIR = os.environ.get('UPLOAD_DIR') or os.path.join(BASE_DIR, 'uploads')
    LEGACY_UPLOAD_DIR = os.path.join(BASE_DIR, 'static', 'uploads')

    # Quotas & Limits
    MAX_SESSION_STORAGE_MB = _env_int('MAX_SESSION_STORAGE_MB', 140, min_val=1, max_val=2048)
    MAX_SESSION_STORAGE = MAX_SESSION_STORAGE_MB * 1024 * 1024
    # Allow slight overhead for multipart headers above MAX_SESSION_STORAGE
    MAX_CONTENT_LENGTH = MAX_SESSION_STORAGE + (2 * 1024 * 1024)
    MAX_NOTE_LENGTH = _env_int('MAX_NOTE_LENGTH', 100_000, min_val=100, max_val=1_000_000)
    MAX_SESSION_NAME_LENGTH = 60
    MAX_FILES_PER_SESSION = _env_int('MAX_FILES_PER_SESSION', 100, min_val=1, max_val=1000)
    MAX_NOTES_PER_SESSION = _env_int('MAX_NOTES_PER_SESSION', 500, min_val=1, max_val=5000)

    # Session Lifetimes
    SESSION_LIFETIME_HOURS = _env_int('SESSION_LIFETIME_HOURS', 3, min_val=1, max_val=720)
    MAX_SESSION_LIFETIME_HOURS = _env_int(
        'MAX_SESSION_LIFETIME_HOURS',
        max(24, SESSION_LIFETIME_HOURS),
        min_val=SESSION_LIFETIME_HOURS,
        max_val=720,
    )
    ALLOWED_LIFETIMES = sorted(
        set(
            filter(
                lambda h, cap=MAX_SESSION_LIFETIME_HOURS: h <= cap,
                (1, 3, 6, 12, 24, SESSION_LIFETIME_HOURS),
            )
        )
    )

    # Timezone & Pagination
    TIMEZONE_OFFSET = _env_int('TIMEZONE_OFFSET', 7, min_val=-12, max_val=14)
    SESSIONS_PER_PAGE = _env_int('SESSIONS_PER_PAGE', 10, min_val=5, max_val=50)
    CLEANUP_INTERVAL_SECONDS = _env_int('CLEANUP_INTERVAL_SECONDS', 30, min_val=5, max_val=3600)

    # Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_SECURE = _env_bool('SESSION_COOKIE_SECURE', False)
    PERMANENT_SESSION_LIFETIME = 86400 * 7  # 7 days

    # Safe inline preview extensions (NEVER include SVG, HTML, XML, JS!)
    SAFE_IMAGE_EXT = frozenset({'png', 'jpg', 'jpeg', 'gif', 'webp'})
    SAFE_VIDEO_EXT = frozenset({'mp4', 'webm', 'mov'})
    SAFE_AUDIO_EXT = frozenset({'mp3', 'wav', 'ogg', 'm4a'})
    INLINE_PREVIEW_EXT = SAFE_IMAGE_EXT | SAFE_VIDEO_EXT | SAFE_AUDIO_EXT

    # Rate Limiting (requests per window)
    RATE_LIMIT_PRIVATE_ACCESS = (_env_int('RATE_LIMIT_PRIVATE_MAX', 10, 1), 300)  # 10 / 5 min
    RATE_LIMIT_CREATE_SESSION = (_env_int('RATE_LIMIT_CREATE_MAX', 15, 1), 600)   # 15 / 10 min
    RATE_LIMIT_WRITE_ACTIONS = (_env_int('RATE_LIMIT_WRITE_MAX', 120, 1), 60)     # 120 / min
