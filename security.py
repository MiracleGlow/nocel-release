import hashlib
import hmac
import html
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import abort, current_app, jsonify, request, session
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename


# --- Rate Limiter (Thread-Safe Sliding Window) ---

class RateLimiter:
    def __init__(self):
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(bucket[0] + window_seconds - now) + 1)
                return False, retry_after
            bucket.append(now)
            # Periodic memory hygiene
            if len(self._buckets) > 5000:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
            return True, 0

    def reset(self):
        with self._lock:
            self._buckets.clear()


rate_limiter = RateLimiter()


def get_client_ip() -> str:
    if current_app.config.get('TRUST_PROXY'):
        forwarded = request.headers.get('X-Forwarded-For', '')
        if forwarded:
            return forwarded.split(',')[0].strip()
    return request.remote_addr or 'unknown'


def enforce_rate_limit(scope: str, limit: int, window_seconds: int) -> int | None:
    """Return retry_after seconds if rate limit exceeded, else None."""
    if current_app.config.get('TESTING') and not current_app.config.get('ENABLE_RATE_LIMIT_IN_TESTS'):
        return None
    key = f"{scope}:{get_client_ip()}"
    allowed, retry_after = rate_limiter.check(key, limit, window_seconds)
    return None if allowed else retry_after


# --- CSRF Protection ---

def generate_csrf_token() -> str:
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


def validate_csrf() -> bool:
    expected = session.get('_csrf_token')
    if not expected:
        return False
    provided = (
        request.form.get('csrf_token')
        or request.headers.get('X-CSRFToken')
        or request.headers.get('X-CSRF-Token')
        or ''
    )
    if not provided:
        return False
    return hmac.compare_digest(str(expected), str(provided))


# --- Private Session Code Hashing & Verification ---

def generate_private_code() -> str:
    """Generate a high-entropy 12-character hex access code (48 bits)."""
    return secrets.token_hex(6)


def hash_private_code(code: str) -> str:
    return generate_password_hash(code, method='pbkdf2:sha256:260000')


def verify_private_code(stored_hash: str | None, legacy_plain: str | None, candidate: str) -> bool:
    if not candidate:
        return False
    if stored_hash:
        return check_password_hash(stored_hash, candidate)
    if legacy_plain:
        return hmac.compare_digest(legacy_plain, candidate)
    return False


# --- Browser Session Authorization for Private Sessions ---

def _get_auth_map() -> dict:
    auth = session.get('authorized_private_sessions')
    if not isinstance(auth, dict):
        auth = {}
    return auth


def authorize_private_session(session_id: int, full_code: str | None = None) -> None:
    auth = dict(_get_auth_map())
    auth[str(session_id)] = full_code or True
    session['authorized_private_sessions'] = auth
    session.modified = True


def revoke_private_session(session_id: int) -> None:
    auth = dict(_get_auth_map())
    if str(session_id) in auth:
        del auth[str(session_id)]
        session['authorized_private_sessions'] = auth
        session.modified = True


def is_private_session_authorized(session_id: int) -> bool:
    return str(session_id) in _get_auth_map()


def get_authorized_private_code(session_id: int) -> str | None:
    val = _get_auth_map().get(str(session_id))
    return val if isinstance(val, str) else None


def mark_session_created(session_id: int) -> None:
    created = list(session.get('created_sessions', []))
    sid = str(session_id)
    if sid not in created:
        created.append(sid)
        # Keep list bounded
        session['created_sessions'] = created[-50:]
        session.modified = True


def can_delete_session(session_row) -> bool:
    sid = str(session_row['id'])
    if session_row['type'] == 'private':
        return is_private_session_authorized(session_row['id'])
    return sid in set(session.get('created_sessions', []))


# --- Filename & Path Safety ---

def safe_session_name(name: str, max_len: int = 60) -> str:
    cleaned = secure_filename((name or '').strip()).strip('._-')
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].strip('._-')
    return cleaned


def sanitize_display_filename(original_filename: str) -> str:
    """Clean original filename for safe UI display & download header."""
    if not original_filename:
        return 'file'
    # Strip any path components
    name = os.path.basename(original_filename.replace('\\', '/')).strip()
    # Remove control characters and dangerous chars
    name = re.sub(r'[\x00-\x1f\x7f"<>|*?:/\\]', '_', name).strip('. ')
    if not name:
        return 'file'
    if len(name) > 150:
        base, dot, ext = name.rpartition('.')
        if dot and len(ext) <= 15:
            name = base[:150 - len(ext) - 1] + '.' + ext
        else:
            name = name[:150]
    return name


def extract_safe_extension(filename: str) -> str:
    """Return lowercase alphanumeric extension without dot, or empty string."""
    if not filename or '.' not in filename:
        return ''
    raw_ext = filename.rsplit('.', 1)[-1].lower()
    cleaned = re.sub(r'[^a-z0-9]', '', raw_ext)
    return cleaned[:12]


def is_safe_subpath(base_dir: str, target_path: str) -> bool:
    """Verify target_path resolves strictly inside base_dir (prevents path traversal)."""
    real_base = os.path.realpath(base_dir)
    real_target = os.path.realpath(target_path)
    try:
        return os.path.commonpath([real_base, real_target]) == real_base and real_target != real_base
    except ValueError:
        return False


def sniff_image_magic(stream) -> str | None:
    """Inspect leading magic bytes to verify genuine raster image format."""
    pos = stream.tell()
    try:
        header = stream.read(16)
    finally:
        stream.seek(pos)

    if header.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'png'
    if header.startswith(b'\xff\xd8\xff'):
        return 'jpeg'
    if header.startswith((b'GIF87a', b'GIF89a')):
        return 'gif'
    if len(header) >= 12 and header[:4] == b'RIFF' and header[8:12] == b'WEBP':
        return 'webp'
    return None


# --- Safe URL Linkifier for Notes ---

_URL_RE = re.compile(r'(https?://[^\s<>"\']+)')


def linkify_safe(text: str) -> Markup:
    """Escape HTML and convert http/https URLs into safe external links."""
    if not text:
        return Markup('')

    parts: list[str] = []
    last_idx = 0
    for match in _URL_RE.finditer(text):
        start, end = match.span()
        if start > last_idx:
            parts.append(html.escape(text[last_idx:start]))
        url = match.group(1)
        trailing = ''
        while url and url[-1] in '.,;:!?)]}':
            trailing = url[-1] + trailing
            url = url[:-1]
        if url:
            safe_url = html.escape(url, quote=True)
            parts.append(
                f'<a href="{safe_url}" target="_blank" rel="noopener noreferrer" '
                f'class="note-link">{safe_url}</a>'
            )
            if trailing:
                parts.append(html.escape(trailing))
        else:
            parts.append(html.escape(match.group(1)))
        last_idx = end

    if last_idx < len(text):
        parts.append(html.escape(text[last_idx:]))

    return Markup(''.join(parts))


# --- Security Response Headers ---

def apply_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault(
        'Permissions-Policy',
        'camera=(), microphone=(), geolocation=(), payment=()'
    )

    if 'Content-Security-Policy' not in response.headers:
        csp = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' data: https://cdn.jsdelivr.net https://fonts.gstatic.com; "
            "img-src 'self' data: blob:; "
            "media-src 'self' blob:; "
            "connect-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com https://fonts.gstatic.com; "
            "manifest-src 'self'; "
            "worker-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers['Content-Security-Policy'] = csp

    # Prevent caching private session pages and private file responses
    if request.path.startswith(('/session/private/', '/files/private/', '/api/session/private/', '/success')):
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Referrer-Policy'] = 'no-referrer'

    if current_app.config.get('SESSION_COOKIE_SECURE'):
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')

    return response
