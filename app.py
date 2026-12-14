import base64
import io
import logging
import mimetypes
import os
import shutil
import tempfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session as flask_session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

try:
    import qrcode
except ImportError:  # pragma: no cover
    qrcode = None

from config import Config
from database import (
    add_note,
    count_session_files,
    count_session_notes,
    create_session,
    delete_expired_sessions,
    delete_file_record,
    delete_note,
    delete_session_by_id,
    get_db,
    get_file,
    get_file_by_id,
    get_note,
    get_public_sessions,
    get_session,
    get_session_files,
    get_session_fingerprint,
    get_session_notes,
    get_session_storage_usage,
    init_db,
    save_file,
    update_note,
)
from security import (
    apply_security_headers,
    authorize_private_session,
    can_delete_session,
    enforce_rate_limit,
    extract_safe_extension,
    generate_csrf_token,
    generate_private_code,
    get_authorized_private_code,
    hash_private_code,
    is_private_session_authorized,
    is_safe_subpath,
    linkify_safe,
    mark_session_created,
    revoke_private_session,
    safe_session_name,
    sanitize_display_filename,
    sniff_image_magic,
    validate_csrf,
    verify_private_code,
)

HARI_INDO = ['Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu', 'Minggu']
BULAN_INDO = ['', 'Jan', 'Feb', 'Mar', 'Apr', 'Mei', 'Jun', 'Jul', 'Agu', 'Sep', 'Okt', 'Nov', 'Des']

_cleanup_lock = threading.Lock()
_last_cleanup_ts = 0.0
_upload_locks: dict[int, threading.Lock] = {}
_upload_locks_guard = threading.Lock()


def _get_session_upload_lock(session_id: int) -> threading.Lock:
    with _upload_locks_guard:
        lock = _upload_locks.get(session_id)
        if lock is None:
            if len(_upload_locks) > 1000:
                _upload_locks.clear()
            lock = threading.Lock()
            _upload_locks[session_id] = lock
        return lock


def _is_ajax_or_api() -> bool:
    return (
        request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        or request.path.startswith('/api/')
        or request.accept_mimetypes.best == 'application/json'
    )


def format_bytes(num_bytes: int) -> str:
    if not num_bytes or num_bytes <= 0:
        return '0 B'
    units = ['B', 'KB', 'MB', 'GB']
    val = float(num_bytes)
    idx = 0
    while val >= 1024 and idx < len(units) - 1:
        val /= 1024.0
        idx += 1
    if idx == 0:
        return f"{int(val)} B"
    return f"{val:.1f} {units[idx]}"


def compute_remaining_info(expires_at_str: str | None) -> dict:
    if not expires_at_str:
        return {'seconds': 0, 'label': 'Tidak terbatas', 'iso': '', 'urgent': False}
    try:
        exp_dt = datetime.strptime(expires_at_str, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        total_sec = int((exp_dt - now).total_seconds())
        iso = exp_dt.strftime('%Y-%m-%dT%H:%M:%SZ')
        if total_sec <= 0:
            return {'seconds': 0, 'label': 'Hampir habis', 'iso': iso, 'urgent': True}

        days, rem = divmod(total_sec, 86400)
        hours, rem = divmod(rem, 3600)
        minutes, _ = divmod(rem, 60)

        if days > 0:
            label = f"{days}h {hours}j"
        elif hours > 0:
            label = f"{hours}j {minutes}m"
        elif minutes > 0:
            label = f"{minutes}m"
        else:
            label = "< 1m"

        return {
            'seconds': total_sec,
            'label': label,
            'iso': iso,
            'urgent': total_sec < 1800,  # < 30 minutes
        }
    except ValueError:
        return {'seconds': 0, 'label': '-', 'iso': '', 'urgent': False}


def generate_qr_base64(data: str) -> str | None:
    if not data or qrcode is None:
        return None
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buffered = io.BytesIO()
    img.save(buffered, format="PNG")
    return base64.b64encode(buffered.getvalue()).decode("utf-8")


def build_pagination_window(current_page: int, total_pages: int, radius: int = 2) -> list[int | None]:
    """Return page numbers with None representing an ellipsis gap."""
    if total_pages <= 1:
        return []
    pages = sorted({
        1,
        total_pages,
        *[p for p in range(current_page - radius, current_page + radius + 1) if 1 <= p <= total_pages],
    })
    window: list[int | None] = []
    prev = None
    for p in pages:
        if prev is not None and p - prev > 1:
            window.append(None)
        window.append(p)
        prev = p
    return window


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
        # Recompute derived byte limit if MB changed in test config
        if 'MAX_SESSION_STORAGE_MB' in test_config and 'MAX_SESSION_STORAGE' not in test_config:
            app.config['MAX_SESSION_STORAGE'] = app.config['MAX_SESSION_STORAGE_MB'] * 1024 * 1024
        if 'MAX_SESSION_STORAGE' in app.config and 'MAX_CONTENT_LENGTH' not in test_config:
            app.config['MAX_CONTENT_LENGTH'] = app.config['MAX_SESSION_STORAGE'] + (2 * 1024 * 1024)

    if app.config.get('TRUST_PROXY'):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    # Configure logging
    if not app.logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter('[%(asctime)s] %(levelname)s in %(module)s: %(message)s'))
        app.logger.addHandler(handler)
    app.logger.setLevel(logging.DEBUG if app.config.get('DEBUG') else logging.INFO)

    os.makedirs(app.config['UPLOAD_DIR'], exist_ok=True)
    init_db(app)

    # --- Template Filters & Globals ---

    @app.template_filter('format_waktu')
    def format_waktu(value):
        try:
            if isinstance(value, str):
                dt = datetime.strptime(value, '%Y-%m-%d %H:%M:%S')
            else:
                dt = value
            dt = dt + timedelta(hours=app.config['TIMEZONE_OFFSET'])
            hari = HARI_INDO[dt.weekday()]
            bulan = BULAN_INDO[dt.month]
            return f"{hari}, {dt.day} {bulan} {dt.year} • {dt.strftime('%H:%M')}"
        except Exception:
            return value or ''

    @app.template_filter('format_bytes')
    def format_bytes_filter(value):
        return format_bytes(value)

    @app.template_filter('linkify')
    def linkify_filter(value):
        return linkify_safe(value)

    @app.context_processor
    def inject_globals():
        return {
            'csrf_token': generate_csrf_token,
            'current_year': datetime.now(timezone.utc).year,
            'max_storage_mb': app.config['MAX_SESSION_STORAGE_MB'],
            'default_lifetime_hours': app.config['SESSION_LIFETIME_HOURS'],
        }

    # --- Helpers bound to app ---

    def get_storage_info(session_id: int) -> dict:
        used = get_session_storage_usage(session_id)
        limit = app.config['MAX_SESSION_STORAGE']
        percentage = round((used / limit) * 100, 1) if limit > 0 else 0.0
        used_mb = round(used / (1024 * 1024), 2)
        limit_mb = round(limit / (1024 * 1024), 2)
        free_bytes = max(0, limit - used)
        return {
            'used': used,
            'limit': limit,
            'free': free_bytes,
            'used_mb': used_mb,
            'limit_mb': int(limit_mb) if float(limit_mb).is_integer() else limit_mb,
            'free_mb': round(free_bytes / (1024 * 1024), 2),
            'used_human': format_bytes(used),
            'free_human': format_bytes(free_bytes),
            'limit_human': format_bytes(limit),
            'percentage': min(percentage, 100.0),
        }

    def classify_uploaded_file(ext: str, stream) -> str:
        if ext in app.config['SAFE_IMAGE_EXT']:
            if sniff_image_magic(stream) is not None:
                return 'image'
            return 'other'
        if ext in app.config['SAFE_VIDEO_EXT']:
            return 'video'
        if ext in app.config['SAFE_AUDIO_EXT']:
            return 'audio'
        return 'other'

    def remove_session_folder(session_id: int) -> None:
        upload_dir = app.config['UPLOAD_DIR']
        folder = os.path.join(upload_dir, str(int(session_id)))
        if is_safe_subpath(upload_dir, folder) and os.path.isdir(folder):
            shutil.rmtree(folder, ignore_errors=True)

    def require_authorized_session(session_type: str, session_name: str, allow_locked_page: bool = False):
        """
        Validate session_type, check private auth BEFORE leaking existence, then fetch active session.
        Returns (session_row, safe_name, error_response_or_None).
        """
        if session_type not in ('public', 'private'):
            if _is_ajax_or_api():
                return None, '', (jsonify({'error': 'Tipe sesi tidak valid.'}), 404)
            abort(404)

        cleaned = safe_session_name(session_name, app.config['MAX_SESSION_NAME_LENGTH'])
        if not cleaned:
            if _is_ajax_or_api():
                return None, '', (jsonify({'error': 'Sesi tidak ditemukan.'}), 404)
            abort(404)

        session_row = get_session(cleaned, session_type)

        if session_type == 'private':
            # Uniform 403 response whether session exists or not to prevent session name enumeration!
            if not session_row or not is_private_session_authorized(session_row['id']):
                if _is_ajax_or_api():
                    return None, cleaned, (
                        jsonify({'error': 'Akses ditolak. Sesi private memerlukan kode akses.'}),
                        403,
                    )
                if allow_locked_page:
                    return None, cleaned, (
                        render_template(
                            'error.html',
                            code=403,
                            title='Sesi Private Terkunci',
                            message='Masukkan kode akses sesi private untuk membuka catatan dan file di dalamnya.',
                            show_private_unlock=True,
                            prefill_session_name=cleaned,
                        ),
                        403,
                    )
                abort(403)

        if not session_row:
            if _is_ajax_or_api():
                return None, cleaned, (jsonify({'error': 'Sesi tidak ditemukan atau sudah kedaluwarsa.'}), 404)
            abort(404)

        return session_row, cleaned, None

    # --- Request Hooks ---

    @app.before_request
    def security_and_cleanup_hooks():
        # 1. CSRF check on all state-changing requests
        if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            if not validate_csrf():
                app.logger.warning('CSRF validation failed for %s %s', request.method, request.path)
                if _is_ajax_or_api():
                    return jsonify({'error': 'Token keamanan tidak valid. Muat ulang halaman lalu coba lagi.'}), 403
                return render_template(
                    'error.html',
                    code=403,
                    title='Permintaan Tidak Valid',
                    message='Token keamanan (CSRF) tidak valid atau kedaluwarsa. Silakan muat ulang halaman dan coba lagi.',
                ), 403

        # 2. Throttled cleanup of expired sessions (skip static/health)
        if request.path.startswith(('/static/', '/health', '/service-worker.js', '/offline')):
            return

        global _last_cleanup_ts
        now_mono = time.monotonic()
        interval = app.config['CLEANUP_INTERVAL_SECONDS']
        should_run = False
        with _cleanup_lock:
            if now_mono - _last_cleanup_ts >= interval:
                _last_cleanup_ts = now_mono
                should_run = True

        if should_run:
            try:
                expired_ids = delete_expired_sessions()
                for sid in expired_ids:
                    remove_session_folder(sid)
                if expired_ids:
                    app.logger.info('Cleaned up %d expired session(s).', len(expired_ids))
            except Exception as exc:
                app.logger.exception('Failed to clean up expired sessions: %s', exc)

    @app.after_request
    def add_headers(response):
        return apply_security_headers(response)

    # --- PWA & Health Routes ---

    @app.route('/service-worker.js')
    def service_worker():
        response = send_from_directory(
            os.path.join(app.root_path, 'static'),
            'service-worker.js',
            mimetype='application/javascript',
        )
        response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
        response.headers['Service-Worker-Allowed'] = '/'
        return response

    @app.route('/offline')
    def offline_page():
        return render_template('offline.html')

    @app.route('/health')
    def healthcheck():
        try:
            db = get_db()
            db.execute('SELECT 1').fetchone()
            upload_ok = os.path.isdir(app.config['UPLOAD_DIR']) and os.access(app.config['UPLOAD_DIR'], os.W_OK)
            if not upload_ok:
                return jsonify({'status': 'degraded', 'reason': 'upload_dir_not_writable'}), 503
            return jsonify({
                'status': 'ok',
                'timestamp': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            }), 200
        except Exception as exc:
            app.logger.exception('Healthcheck failed: %s', exc)
            return jsonify({'status': 'error'}), 503

    # --- Main Routes ---

    @app.route('/')
    def index():
        search_query = request.args.get('q', '').strip()[:80]
        page = request.args.get('page', 1, type=int) or 1
        per_page = app.config['SESSIONS_PER_PAGE']

        all_sessions = get_public_sessions(search_query if search_query else None)
        total_sessions = len(all_sessions)
        total_pages = (total_sessions + per_page - 1) // per_page

        if page < 1:
            page = 1
        if total_pages > 0 and page > total_pages:
            page = total_pages

        start_idx = (page - 1) * per_page
        paginated = all_sessions[start_idx:start_idx + per_page]

        for s in paginated:
            s['remaining'] = compute_remaining_info(s.get('expires_at'))
            s['total_human'] = format_bytes(s.get('total_bytes', 0))

        pagination_window = build_pagination_window(page, total_pages)
        open_private = request.args.get('open_private') == '1'

        return render_template(
            'index.html',
            sessions=paginated,
            total_sessions=total_sessions,
            current_page=page,
            total_pages=total_pages,
            pagination_window=pagination_window,
            search_query=search_query,
            open_private=open_private,
        )

    @app.route('/access-private', methods=['POST'])
    def access_private():
        limit, window = app.config['RATE_LIMIT_PRIVATE_ACCESS']
        retry_after = enforce_rate_limit('private_access', limit, window)
        if retry_after is not None:
            msg = f'Terlalu banyak percobaan. Coba lagi dalam {retry_after} detik.'
            if _is_ajax_or_api():
                return jsonify({'error': msg}), 429, {'Retry-After': str(retry_after)}
            flash(msg, 'danger')
            return redirect(url_for('index', open_private='1'))

        code = request.form.get('private_code', '').strip()
        if not code or '-' not in code:
            msg = 'Format kode tidak valid. Gunakan format nama_sesi-kode.'
            if _is_ajax_or_api():
                return jsonify({'error': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('index', open_private='1'))

        session_name_part, code_part = code.rsplit('-', 1)
        cleaned = safe_session_name(session_name_part, app.config['MAX_SESSION_NAME_LENGTH'])
        session_row = get_session(cleaned, 'private') if cleaned else None

        if session_row and verify_private_code(
            session_row['private_code_hash'],
            session_row['private_code'],
            code_part.strip(),
        ):
            full_code = f"{cleaned}-{code_part.strip()}"
            authorize_private_session(session_row['id'], full_code=full_code)
            target_url = url_for('edit_session', session_type='private', session_name=cleaned)
            if _is_ajax_or_api():
                return jsonify({'success': True, 'redirect': target_url})
            flash('Berhasil masuk ke sesi private.', 'success')
            return redirect(target_url)

        msg = 'Kode privat salah atau sesi tidak ditemukan.'
        if _is_ajax_or_api():
            return jsonify({'error': msg}), 401
        flash(msg, 'danger')
        return redirect(url_for('index', open_private='1'))

    @app.route('/access/<path:code>')
    def access_private_link(code):
        limit, window = app.config['RATE_LIMIT_PRIVATE_ACCESS']
        retry_after = enforce_rate_limit('private_access', limit, window)
        if retry_after is not None:
            return render_template(
                'error.html',
                code=429,
                title='Terlalu Banyak Percobaan',
                message=f'Anda terlalu sering mencoba mengakses sesi private. Tunggu {retry_after} detik sebelum mencoba lagi.',
            ), 429, {'Retry-After': str(retry_after)}

        cleaned_code = (code or '').strip()
        if not cleaned_code or '-' not in cleaned_code:
            return render_template(
                'error.html',
                code=404,
                title='Tautan Tidak Valid',
                message='Tautan sesi private tidak valid atau sudah kedaluwarsa.',
            ), 404

        session_name_part, code_part = cleaned_code.rsplit('-', 1)
        cleaned = safe_session_name(session_name_part, app.config['MAX_SESSION_NAME_LENGTH'])
        session_row = get_session(cleaned, 'private') if cleaned else None

        if session_row and verify_private_code(
            session_row['private_code_hash'],
            session_row['private_code'],
            code_part.strip(),
        ):
            full_code = f"{cleaned}-{code_part.strip()}"
            authorize_private_session(session_row['id'], full_code=full_code)
            flash('Berhasil membuka sesi private.', 'success')
            return redirect(url_for('edit_session', session_type='private', session_name=cleaned))

        return render_template(
            'error.html',
            code=404,
            title='Sesi Tidak Ditemukan',
            message='Kode privat salah atau sesi sudah kedaluwarsa.',
        ), 404

    @app.route('/new/<session_type>', methods=['GET', 'POST'])
    def new_session(session_type):
        if session_type not in ('public', 'private'):
            abort(404)

        allowed_lifetimes = app.config['ALLOWED_LIFETIMES']
        default_lifetime = app.config['SESSION_LIFETIME_HOURS']

        if request.method == 'POST':
            limit, window = app.config['RATE_LIMIT_CREATE_SESSION']
            retry_after = enforce_rate_limit('create_session', limit, window)
            if retry_after is not None:
                flash(f'Terlalu banyak sesi dibuat. Tunggu {retry_after} detik.', 'danger')
                return render_template(
                    'new_session.html',
                    session_type=session_type,
                    allowed_lifetimes=allowed_lifetimes,
                    selected_lifetime=default_lifetime,
                    entered_name=request.form.get('session_name', ''),
                ), 429

            raw_session = request.form.get('session_name', '').strip()
            session_name = safe_session_name(raw_session, app.config['MAX_SESSION_NAME_LENGTH'])

            try:
                requested_lifetime = int(request.form.get('lifetime_hours', default_lifetime))
            except (TypeError, ValueError):
                requested_lifetime = default_lifetime
            if requested_lifetime not in allowed_lifetimes:
                requested_lifetime = default_lifetime

            if not session_name or len(session_name) < 2:
                flash('Nama sesi minimal 2 karakter (gunakan huruf, angka, tanda hubung, atau garis bawah).', 'danger')
                return render_template(
                    'new_session.html',
                    session_type=session_type,
                    allowed_lifetimes=allowed_lifetimes,
                    selected_lifetime=requested_lifetime,
                    entered_name=raw_session,
                ), 400

            private_code = None
            private_code_hash = None
            if session_type == 'private':
                private_code = generate_private_code()
                private_code_hash = hash_private_code(private_code)

            session_row = create_session(
                session_name,
                session_type,
                private_code_hash=private_code_hash,
                lifetime_hours=requested_lifetime,
            )
            if session_row is None:
                flash('Nama sesi sudah digunakan dan masih aktif. Silakan pilih nama lain.', 'warning')
                return render_template(
                    'new_session.html',
                    session_type=session_type,
                    allowed_lifetimes=allowed_lifetimes,
                    selected_lifetime=requested_lifetime,
                    entered_name=raw_session,
                ), 409

            mark_session_created(session_row['id'])

            if session_type == 'private':
                full_code = f"{session_name}-{private_code}"
                authorize_private_session(session_row['id'], full_code=full_code)
                flask_session['_pending_private_success'] = {
                    'session_name': session_name,
                    'code': full_code,
                    'lifetime_hours': requested_lifetime,
                }
                return redirect(url_for('new_session_success'))

            flash(f'Sesi publik "{session_name}" berhasil dibuat!', 'success')
            return redirect(url_for('edit_session', session_type='public', session_name=session_name))

        return render_template(
            'new_session.html',
            session_type=session_type,
            allowed_lifetimes=allowed_lifetimes,
            selected_lifetime=default_lifetime,
            entered_name='',
        )

    @app.route('/success')
    def new_session_success():
        pending = flask_session.get('_pending_private_success')
        if not pending or not isinstance(pending, dict):
            flash('Tidak ada data sesi private baru untuk ditampilkan.', 'info')
            return redirect(url_for('index'))

        session_name = pending.get('session_name', '')
        code = pending.get('code', '')
        lifetime_hours = pending.get('lifetime_hours', app.config['SESSION_LIFETIME_HOURS'])

        access_url = request.host_url.rstrip('/') + url_for('access_private_link', code=code)
        qr_b64 = generate_qr_base64(access_url)

        return render_template(
            'new_session_success.html',
            session_name=session_name,
            code=code,
            access_url=access_url,
            qr_b64=qr_b64,
            lifetime_hours=lifetime_hours,
        )

    @app.route('/session/<session_type>/<session_name>')
    def edit_session(session_type, session_name):
        session_row, cleaned, err = require_authorized_session(
            session_type, session_name, allow_locked_page=True
        )
        if err:
            return err

        # Clear one-time creation secret once user enters the private session
        pending = flask_session.get('_pending_private_success')
        if isinstance(pending, dict) and pending.get('session_name') == cleaned:
            flask_session.pop('_pending_private_success', None)

        notes = get_session_notes(session_row['id'])
        db_files = get_session_files(session_row['id'])
        storage_info = get_storage_info(session_row['id'])
        remaining = compute_remaining_info(session_row['expires_at'])

        items = []
        for n in notes:
            items.append({
                'type': 'note',
                'id': n['id'],
                'content': n['content'],
                'created_at': n['created_at'],
                'updated_at': n['updated_at'],
            })
        for f in db_files:
            display_name = f['original_filename'] or f['filename']
            file_url = url_for(
                'serve_file',
                session_type=session_type,
                session_name=cleaned,
                filename=f['filename'],
            )
            download_url = url_for(
                'serve_file',
                session_type=session_type,
                session_name=cleaned,
                filename=f['filename'],
                download='1',
            )
            items.append({
                'type': 'file',
                'id': f['id'],
                'name': display_name,
                'stored_name': f['filename'],
                'url': file_url,
                'download_url': download_url,
                'kind': f['kind'] or 'other',
                'mimetype': f['mimetype'] or '',
                'filesize': f['filesize'] or 0,
                'filesize_human': format_bytes(f['filesize'] or 0),
                'created_at': f['created_at'],
            })

        items.sort(key=lambda x: (x['created_at'] or '', x['id']))

        # Build share URL
        share_code = None
        if session_type == 'public':
            share_url = request.host_url.rstrip('/') + url_for(
                'edit_session', session_type='public', session_name=cleaned
            )
        else:
            share_code = get_authorized_private_code(session_row['id'])
            share_url = (
                request.host_url.rstrip('/') + url_for('access_private_link', code=share_code)
                if share_code
                else ''
            )

        return render_template(
            'session.html',
            session_type=session_type,
            session_name=cleaned,
            items=items,
            note_count=len(notes),
            file_count=len(db_files),
            storage_info=storage_info,
            remaining=remaining,
            remaining_time_str=remaining['label'],
            can_delete=can_delete_session(session_row),
            share_url=share_url,
            share_code=share_code,
            fingerprint=get_session_fingerprint(session_row['id']),
            max_note_length=app.config['MAX_NOTE_LENGTH'],
            max_files_per_session=app.config['MAX_FILES_PER_SESSION'],
        )

    # --- Note CRUD ---

    @app.route('/session/<session_type>/<session_name>/note/add', methods=['POST'])
    def add_note_route(session_type, session_name):
        limit, window = app.config['RATE_LIMIT_WRITE_ACTIONS']
        retry_after = enforce_rate_limit('write_actions', limit, window)
        if retry_after is not None:
            if _is_ajax_or_api():
                return jsonify({'error': f'Terlalu cepat. Coba lagi dalam {retry_after} detik.'}), 429
            flash('Terlalu banyak aksi dalam waktu singkat. Coba sebentar lagi.', 'warning')
            return redirect(url_for('edit_session', session_type=session_type, session_name=session_name))

        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        content = request.form.get('content', '').strip()
        if not content:
            if _is_ajax_or_api():
                return jsonify({'error': 'Catatan tidak boleh kosong.'}), 400
            flash('Catatan tidak boleh kosong.', 'warning')
            return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

        if len(content) > app.config['MAX_NOTE_LENGTH']:
            msg = f"Catatan terlalu panjang (maksimal {app.config['MAX_NOTE_LENGTH']:,} karakter)."
            if _is_ajax_or_api():
                return jsonify({'error': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

        if count_session_notes(session_row['id']) >= app.config['MAX_NOTES_PER_SESSION']:
            msg = f"Batas maksimal {app.config['MAX_NOTES_PER_SESSION']} catatan per sesi tercapai."
            if _is_ajax_or_api():
                return jsonify({'error': msg}), 400
            flash(msg, 'danger')
            return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

        note_id = add_note(session_row['id'], content)
        if _is_ajax_or_api():
            return jsonify({'success': True, 'note_id': note_id}), 201

        flash('Catatan ditambahkan.', 'success')
        return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned) + f'#note-{note_id}')

    @app.route('/session/<session_type>/<session_name>/note/<int:note_id>/edit', methods=['POST'])
    def edit_note_route(session_type, session_name, note_id):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        note = get_note(note_id)
        if not note or note['session_id'] != session_row['id']:
            abort(404)

        content = request.form.get('content', '').strip()
        if not content:
            flash('Catatan tidak boleh kosong.', 'warning')
            return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

        if len(content) > app.config['MAX_NOTE_LENGTH']:
            flash(f"Catatan melebihi batas {app.config['MAX_NOTE_LENGTH']:,} karakter.", 'danger')
            return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

        update_note(note_id, content)
        flash('Catatan diperbarui.', 'success')
        return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned) + f'#note-{note_id}')

    @app.route('/session/<session_type>/<session_name>/note/<int:note_id>/delete', methods=['POST'])
    def delete_note_route(session_type, session_name, note_id):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        note = get_note(note_id)
        if not note or note['session_id'] != session_row['id']:
            abort(404)

        delete_note(note_id)
        flash('Catatan dihapus.', 'info')
        return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

    # --- File Upload, Serve, Delete & ZIP Export ---

    @app.route('/session/<session_type>/<session_name>/upload', methods=['POST'])
    def upload_to_session(session_type, session_name):
        limit, window = app.config['RATE_LIMIT_WRITE_ACTIONS']
        retry_after = enforce_rate_limit('write_actions', limit, window)
        if retry_after is not None:
            return jsonify({'error': f'Terlalu banyak upload. Coba lagi dalam {retry_after} detik.'}), 429

        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        uploaded_files = [f for f in request.files.getlist('file') if f and f.filename]
        if not uploaded_files:
            uploaded_files = [f for f in request.files.getlist('files') if f and f.filename]
        if not uploaded_files:
            return jsonify({'error': 'Tidak ada file yang dipilih.'}), 400

        session_id = session_row['id']
        lock = _get_session_upload_lock(session_id)
        saved_count = 0

        with lock:
            existing_count = count_session_files(session_id)
            if existing_count + len(uploaded_files) > app.config['MAX_FILES_PER_SESSION']:
                return jsonify({
                    'error': f"Maksimal {app.config['MAX_FILES_PER_SESSION']} file per sesi."
                }), 400

            current_usage = get_session_storage_usage(session_id)
            max_storage = app.config['MAX_SESSION_STORAGE']
            session_upload_dir = os.path.join(app.config['UPLOAD_DIR'], str(int(session_id)))
            os.makedirs(session_upload_dir, exist_ok=True)

            for uploaded in uploaded_files:
                display_name = sanitize_display_filename(uploaded.filename)
                safe_ext = extract_safe_extension(display_name)
                stored_name = f"{uuid.uuid4().hex}.{safe_ext}" if safe_ext else uuid.uuid4().hex
                disk_path = os.path.join(session_upload_dir, stored_name)

                if not is_safe_subpath(app.config['UPLOAD_DIR'], disk_path):
                    return jsonify({'error': 'Nama file tidak valid.'}), 400

                # Stream to disk while strictly enforcing remaining quota
                remaining = max_storage - current_usage
                written = 0
                exceeded = False
                stream = uploaded.stream
                try:
                    stream.seek(0)
                except Exception:
                    pass

                file_kind = classify_uploaded_file(safe_ext, stream)

                try:
                    with open(disk_path, 'wb') as out:
                        while True:
                            chunk = stream.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > remaining:
                                exceeded = True
                                break
                            out.write(chunk)
                except OSError as exc:
                    if os.path.exists(disk_path):
                        os.remove(disk_path)
                    app.logger.exception('Disk write failed during upload: %s', exc)
                    return jsonify({'error': 'Gagal menyimpan file di server.'}), 500

                if exceeded:
                    if os.path.exists(disk_path):
                        os.remove(disk_path)
                    used_mb = round(current_usage / (1024 * 1024), 1)
                    limit_mb = app.config['MAX_SESSION_STORAGE_MB']
                    rem_mb = round(max(0, remaining) / (1024 * 1024), 1)
                    return jsonify({
                        'error': (
                            f'Penyimpanan sesi penuh! Terpakai {used_mb} MB dari {limit_mb} MB. '
                            f'Sisa ruang: {rem_mb} MB.'
                        )
                    }), 413

                if written == 0:
                    if os.path.exists(disk_path):
                        os.remove(disk_path)
                    return jsonify({'error': f'File "{display_name}" kosong (0 byte).'}), 400

                guessed_mime = mimetypes.guess_type(display_name)[0] or 'application/octet-stream'
                # Force safe octet-stream for non-previewable files (e.g., SVG/HTML/JS)
                if file_kind == 'other':
                    guessed_mime = 'application/octet-stream'

                relative_path = f"{int(session_id)}/{stored_name}"
                save_file(
                    session_id=session_id,
                    filename=stored_name,
                    original_filename=display_name,
                    filepath=relative_path,
                    mimetype=guessed_mime,
                    kind=file_kind,
                    filesize=written,
                )
                current_usage += written
                saved_count += 1

        storage_info = get_storage_info(session_id)
        if _is_ajax_or_api():
            return jsonify({
                'success': True,
                'uploaded_count': saved_count,
                'storage': storage_info,
            }), 200

        flash(f'{saved_count} file berhasil diupload.', 'success')
        return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

    @app.route('/session/<session_type>/<session_name>/file/<int:file_id>/delete', methods=['POST'])
    def delete_file_route(session_type, session_name, file_id):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        file_record = get_file_by_id(file_id)
        if not file_record or file_record['session_id'] != session_row['id']:
            abort(404)

        if file_record['filepath']:
            disk_path = os.path.join(app.config['UPLOAD_DIR'], file_record['filepath'])
            if is_safe_subpath(app.config['UPLOAD_DIR'], disk_path) and os.path.isfile(disk_path):
                try:
                    os.remove(disk_path)
                except OSError as exc:
                    app.logger.warning('Could not delete file on disk %s: %s', disk_path, exc)

        delete_file_record(file_id)
        flash('File berhasil dihapus.', 'info')
        return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

    @app.route('/files/<session_type>/<session_name>/<path:filename>')
    def serve_file(session_type, session_name, filename):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        # Disallow path separators inside filename param
        if '/' in filename or '\\' in filename or '..' in filename:
            abort(404)

        file_record = get_file(session_row['id'], filename)
        if not file_record or not file_record['filepath']:
            abort(404)

        session_upload_dir = os.path.join(app.config['UPLOAD_DIR'], str(int(session_row['id'])))
        disk_path = os.path.join(session_upload_dir, file_record['filename'])
        if not is_safe_subpath(app.config['UPLOAD_DIR'], disk_path) or not os.path.isfile(disk_path):
            abort(404)

        display_name = sanitize_display_filename(file_record['original_filename'] or file_record['filename'])
        ext = extract_safe_extension(file_record['filename'])
        force_download = (
            request.args.get('download') == '1'
            or ext not in app.config['INLINE_PREVIEW_EXT']
            or (file_record['kind'] not in ('image', 'video', 'audio'))
        )

        mime = file_record['mimetype'] or 'application/octet-stream'
        if force_download:
            mime = 'application/octet-stream'

        response = send_from_directory(
            session_upload_dir,
            file_record['filename'],
            mimetype=mime,
            as_attachment=force_download,
            download_name=display_name,
        )
        response.headers['X-Content-Type-Options'] = 'nosniff'
        if force_download:
            response.headers['Content-Security-Policy'] = "default-src 'none'; sandbox"
        else:
            response.headers['Content-Security-Policy'] = "default-src 'none'; media-src 'self'; img-src 'self'"
        return response

    @app.route('/session/<session_type>/<session_name>/download-all')
    def download_all_zip(session_type, session_name):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        db_files = get_session_files(session_row['id'])
        notes = get_session_notes(session_row['id'])
        if not db_files and not notes:
            flash('Sesi masih kosong, tidak ada yang dapat diunduh.', 'info')
            return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

        tmp = tempfile.NamedTemporaryFile(prefix='nocel_', suffix='.zip', delete=False)
        tmp_path = tmp.name
        tmp.close()

        used_names: set[str] = set()

        def _unique_zip_name(candidate: str) -> str:
            base_name = sanitize_display_filename(candidate)
            if base_name not in used_names:
                used_names.add(base_name)
                return base_name
            stem, dot, ext = base_name.rpartition('.')
            idx = 2
            while True:
                alt = f"{stem}_{idx}.{ext}" if dot else f"{base_name}_{idx}"
                if alt not in used_names:
                    used_names.add(alt)
                    return alt
                idx += 1

        try:
            with zipfile.ZipFile(tmp_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                if notes:
                    lines = [f"=== Nocel Session: {cleaned} ===\n"]
                    for idx, n in enumerate(notes, 1):
                        lines.append(f"--- Catatan #{idx} ({format_waktu(n['created_at'])}) ---")
                        lines.append(n['content'])
                        lines.append("")
                    zf.writestr(_unique_zip_name('catatan.txt'), '\n'.join(lines).encode('utf-8'))

                for f in db_files:
                    if not f['filepath']:
                        continue
                    disk_path = os.path.join(app.config['UPLOAD_DIR'], f['filepath'])
                    if is_safe_subpath(app.config['UPLOAD_DIR'], disk_path) and os.path.isfile(disk_path):
                        arcname = _unique_zip_name(f['original_filename'] or f['filename'])
                        zf.write(disk_path, arcname=arcname)
        except Exception as exc:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            app.logger.exception('Failed to create zip archive: %s', exc)
            abort(500)

        class _AutoDeleteFile:
            """File-like wrapper that deletes the underlying temp file when closed (Windows-safe)."""
            def __init__(self, path: str):
                self._path = path
                self._fh = open(path, 'rb')

            def read(self, size: int = -1):
                return self._fh.read(size)

            def seek(self, offset: int, whence: int = 0):
                return self._fh.seek(offset, whence)

            def tell(self):
                return self._fh.tell()

            def close(self):
                try:
                    self._fh.close()
                finally:
                    try:
                        if os.path.exists(self._path):
                            os.remove(self._path)
                    except OSError:
                        pass

        return send_file(
            _AutoDeleteFile(tmp_path),
            mimetype='application/zip',
            as_attachment=True,
            download_name=f"nocel-{cleaned}.zip",
        )

    # --- Session Management (Delete / Lock) ---

    @app.route('/session/<session_type>/<session_name>/delete', methods=['POST'])
    def delete_session_route(session_type, session_name):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        if not can_delete_session(session_row):
            flash('Anda tidak memiliki izin untuk menghapus sesi publik milik orang lain.', 'danger')
            return redirect(url_for('edit_session', session_type=session_type, session_name=cleaned))

        sid = session_row['id']
        delete_session_by_id(sid)
        remove_session_folder(sid)
        revoke_private_session(sid)

        flash(f'Sesi "{cleaned}" dan seluruh isinya telah dihapus permanen.', 'success')
        return redirect(url_for('index'))

    @app.route('/session/private/<session_name>/lock', methods=['POST'])
    def lock_private_session_route(session_name):
        session_row, cleaned, err = require_authorized_session('private', session_name)
        if err:
            return err

        revoke_private_session(session_row['id'])
        flash(f'Akses sesi private "{cleaned}" dikunci dari browser ini.', 'info')
        return redirect(url_for('index'))

    # --- JSON API Endpoints ---

    @app.route('/session/<session_type>/<session_name>/storage')
    @app.route('/api/session/<session_type>/<session_name>/storage')
    def session_storage(session_type, session_name):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err
        data = get_storage_info(session_row['id'])
        data['remaining'] = compute_remaining_info(session_row['expires_at'])
        return jsonify(data)

    @app.route('/api/session/<session_type>/<session_name>/sync')
    def session_sync(session_type, session_name):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err
        return jsonify({
            'fingerprint': get_session_fingerprint(session_row['id']),
            'storage': get_storage_info(session_row['id']),
            'remaining': compute_remaining_info(session_row['expires_at']),
        })

    @app.route('/api/session/<session_type>/<session_name>/qr')
    def session_qr(session_type, session_name):
        session_row, cleaned, err = require_authorized_session(session_type, session_name)
        if err:
            return err

        if session_type == 'public':
            share_url = request.host_url.rstrip('/') + url_for(
                'edit_session', session_type='public', session_name=cleaned
            )
            code = None
        else:
            code = get_authorized_private_code(session_row['id'])
            if not code:
                return jsonify({'error': 'Kode akses tidak tersimpan di sesi browser ini.'}), 404
            share_url = request.host_url.rstrip('/') + url_for('access_private_link', code=code)

        qr_b64 = generate_qr_base64(share_url)
        return jsonify({
            'share_url': share_url,
            'code': code,
            'qr_b64': qr_b64,
        })

    # --- Error Handlers ---

    @app.errorhandler(400)
    def handle_400(error):
        if _is_ajax_or_api():
            return jsonify({'error': 'Permintaan tidak valid.'}), 400
        return render_template(
            'error.html',
            code=400,
            title='Permintaan Tidak Valid',
            message='Data yang dikirim tidak valid. Periksa kembali isian Anda.',
        ), 400

    @app.errorhandler(403)
    def handle_403(error):
        if _is_ajax_or_api():
            return jsonify({'error': 'Akses ditolak.'}), 403
        return render_template(
            'error.html',
            code=403,
            title='Akses Ditolak',
            message='Anda tidak memiliki izin untuk mengakses halaman atau tindakan ini.',
        ), 403

    @app.errorhandler(404)
    def handle_404(error):
        if _is_ajax_or_api():
            return jsonify({'error': 'Halaman atau sesi tidak ditemukan.'}), 404
        return render_template(
            'error.html',
            code=404,
            title='Tidak Ditemukan',
            message='Sesi atau file yang Anda cari tidak ditemukan atau sudah kedaluwarsa secara otomatis.',
        ), 404

    @app.errorhandler(413)
    def handle_413(error):
        max_mb = app.config['MAX_SESSION_STORAGE_MB']
        msg = f'File terlalu besar! Maksimal {max_mb} MB per sesi.'
        if _is_ajax_or_api():
            return jsonify({'error': msg}), 413
        return render_template(
            'error.html',
            code=413,
            title='File Terlalu Besar',
            message=msg,
        ), 413

    @app.errorhandler(429)
    def handle_429(error):
        if _is_ajax_or_api():
            return jsonify({'error': 'Terlalu banyak permintaan. Coba beberapa saat lagi.'}), 429
        return render_template(
            'error.html',
            code=429,
            title='Terlalu Banyak Permintaan',
            message='Anda melakukan terlalu banyak permintaan dalam waktu singkat. Silakan tunggu sebentar.',
        ), 429

    @app.errorhandler(500)
    def handle_500(error):
        app.logger.exception('Unhandled internal server error: %s', error)
        if _is_ajax_or_api():
            return jsonify({'error': 'Terjadi kesalahan internal pada server.'}), 500
        return render_template(
            'error.html',
            code=500,
            title='Kesalahan Server',
            message='Terjadi kesalahan tak terduga di server. Silakan coba beberapa saat lagi.',
        ), 500

    return app


app = create_app()


if __name__ == '__main__':
    if app.config['DEBUG']:
        app.run(debug=True, host=app.config['HOST'], port=app.config['PORT'])
    else:
        try:
            from waitress import serve
            print(f"Nocel running in production mode on http://{app.config['HOST']}:{app.config['PORT']}")
            serve(app, host=app.config['HOST'], port=app.config['PORT'], threads=8)
        except ImportError:
            app.run(debug=False, host=app.config['HOST'], port=app.config['PORT'])
