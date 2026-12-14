import io
import os
import re
import shutil
import sqlite3
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone

from app import compute_remaining_info, create_app
from security import rate_limiter

# Minimal valid 1x1 PNG image
VALID_PNG_BYTES = (
    b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01'
    b'\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0'
    b'\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82'
)


class NocelTestCase(unittest.TestCase):
    def setUp(self):
        rate_limiter.reset()
        self.tmpdir = tempfile.mkdtemp(prefix='nocel_test_')
        self.db_path = os.path.join(self.tmpdir, 'test.db')
        self.upload_dir = os.path.join(self.tmpdir, 'uploads')

        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-secret-key-at-least-32-chars-long',
            'DATABASE_PATH': self.db_path,
            'UPLOAD_DIR': self.upload_dir,
            'LEGACY_UPLOAD_DIR': os.path.join(self.tmpdir, 'nonexistent_legacy'),
            'MAX_SESSION_STORAGE_MB': 1,
            'MAX_NOTE_LENGTH': 500,
            'CLEANUP_INTERVAL_SECONDS': 1,
        })
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _get_csrf(self, client=None) -> str:
        c = client or self.client
        resp = c.get('/')
        html = resp.get_data(as_text=True)
        m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
        self.assertIsNotNone(m, 'CSRF meta token missing in response')
        return m.group(1)

    def _create_public_session(self, name='public_demo', client=None, lifetime='3'):
        c = client or self.client
        csrf = self._get_csrf(c)
        return c.post(
            '/new/public',
            data={'csrf_token': csrf, 'session_name': name, 'lifetime_hours': lifetime},
            follow_redirects=False,
        )

    def _create_private_session(self, name='secret_room', client=None):
        c = client or self.client
        csrf = self._get_csrf(c)
        resp = c.post(
            '/new/private',
            data={'csrf_token': csrf, 'session_name': name, 'lifetime_hours': '3'},
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers['Location'], '/success')
        success_resp = c.get('/success')
        self.assertEqual(success_resp.status_code, 200)
        html = success_resp.get_data(as_text=True)
        m = re.search(r'id="privateCodeInput"[^>]*value="([^"]+)"', html)
        self.assertIsNotNone(m, 'Private access code missing on /success page')
        return m.group(1)

    # ------------------------------------------------------------------
    # SECURITY TESTS
    # ------------------------------------------------------------------

    def test_private_session_auth_bypass_and_enumeration_blocked(self):
        code = self._create_private_session('topsecret')
        csrf_a = self._get_csrf(self.client)

        # Client A (authorized creator) adds a private note and file
        self.client.post(
            '/session/private/topsecret/note/add',
            data={'csrf_token': csrf_a, 'content': 'RAHASIA_BESAR_123'},
        )
        upload_resp = self.client.post(
            '/session/private/topsecret/upload',
            data={'file': (io.BytesIO(VALID_PNG_BYTES), 'secret.png')},
            headers={'X-CSRFToken': csrf_a, 'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(upload_resp.status_code, 200)

        # Fetch stored filename from DB
        conn = sqlite3.connect(self.db_path)
        stored_name = conn.execute("SELECT filename FROM files LIMIT 1").fetchone()[0]
        conn.close()

        # Client B (unauthenticated attacker) tries every endpoint
        attacker = self.app.test_client()
        csrf_b = self._get_csrf(attacker)

        r_page = attacker.get('/session/private/topsecret')
        self.assertEqual(r_page.status_code, 403)
        self.assertNotIn('RAHASIA_BESAR_123', r_page.get_data(as_text=True))

        # Non-existent private session returns the EXACT same 403 (prevents enumeration)
        r_missing = attacker.get('/session/private/doesnotexist999')
        self.assertEqual(r_missing.status_code, 403)

        self.assertEqual(attacker.get(f'/files/private/topsecret/{stored_name}').status_code, 403)
        self.assertEqual(attacker.get('/api/session/private/topsecret/storage').status_code, 403)
        self.assertEqual(attacker.get('/api/session/private/topsecret/sync').status_code, 403)
        self.assertEqual(attacker.get('/api/session/private/topsecret/qr').status_code, 403)
        self.assertEqual(attacker.get('/session/private/topsecret/download-all').status_code, 403)
        self.assertEqual(
            attacker.post(
                '/session/private/topsecret/note/add',
                data={'csrf_token': csrf_b, 'content': 'hacked'},
            ).status_code,
            403,
        )
        self.assertEqual(
            attacker.post(
                '/session/private/topsecret/upload',
                data={'file': (io.BytesIO(b'evil'), 'evil.txt')},
                headers={'X-CSRFToken': csrf_b, 'X-Requested-With': 'XMLHttpRequest'},
            ).status_code,
            403,
        )

        # Attacker unlocks properly using code -> now succeeds
        r_unlock = attacker.post(
            '/access-private',
            data={'csrf_token': csrf_b, 'private_code': code},
            headers={'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(r_unlock.status_code, 200)
        r_page_after = attacker.get('/session/private/topsecret')
        self.assertEqual(r_page_after.status_code, 200)
        self.assertIn('RAHASIA_BESAR_123', r_page_after.get_data(as_text=True))

        # Locking revokes access immediately
        r_lock = attacker.post(
            '/session/private/topsecret/lock',
            data={'csrf_token': csrf_b},
        )
        self.assertEqual(r_lock.status_code, 302)
        self.assertEqual(attacker.get('/session/private/topsecret').status_code, 403)

    def test_private_code_hashed_in_db_and_qr_link_unlock(self):
        full_code = self._create_private_session('vault')
        raw_secret = full_code.rsplit('-', 1)[1]
        self.assertGreaterEqual(len(raw_secret), 12)

        conn = sqlite3.connect(self.db_path)
        row = conn.execute("SELECT private_code, private_code_hash FROM sessions WHERE name='vault'").fetchone()
        conn.close()
        self.assertIsNone(row[0], 'Plaintext private_code must not be stored in DB')
        self.assertTrue(row[1].startswith('pbkdf2:sha256:'))
        self.assertNotIn(raw_secret, row[1])

        # Second client opens via /access/<code link>
        client2 = self.app.test_client()
        r_link = client2.get(f'/access/{full_code}', follow_redirects=False)
        self.assertEqual(r_link.status_code, 302)
        self.assertEqual(r_link.headers['Location'], '/session/private/vault')
        self.assertEqual(client2.get('/session/private/vault').status_code, 200)

    def test_csrf_protection_enforced(self):
        # Missing CSRF on session creation -> 403
        r1 = self.client.post('/new/public', data={'session_name': 'nocsrf'})
        self.assertEqual(r1.status_code, 403)

        # Wrong CSRF -> 403
        self._get_csrf()
        r2 = self.client.post('/new/public', data={'csrf_token': 'invalid-token', 'session_name': 'badcsrf'})
        self.assertEqual(r2.status_code, 403)

    def test_svg_html_and_fake_png_xss_blocked(self):
        self._create_public_session('xss_test')
        csrf = self._get_csrf()

        # 1. Malicious SVG upload
        svg_payload = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>'
        r_svg = self.client.post(
            '/session/public/xss_test/upload',
            data={'file': (io.BytesIO(svg_payload), 'evil.svg')},
            headers={'X-CSRFToken': csrf, 'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(r_svg.status_code, 200)

        # 2. Fake PNG containing HTML script
        fake_png = b'<html><script>alert(1)</script></html>'
        r_fake = self.client.post(
            '/session/public/xss_test/upload',
            data={'file': (io.BytesIO(fake_png), 'disguised.png')},
            headers={'X-CSRFToken': csrf, 'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(r_fake.status_code, 200)

        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT filename, original_filename, kind FROM files ORDER BY id ASC").fetchall()
        conn.close()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][2], 'other', 'SVG must never be classified as inline image')
        self.assertEqual(rows[1][2], 'other', 'Disguised HTML-as-PNG must fail magic byte check')

        # Serving both MUST force download attachment + sandbox CSP + nosniff
        for stored_name, _, _ in rows:
            resp = self.client.get(f'/files/public/xss_test/{stored_name}')
            self.assertEqual(resp.status_code, 200)
            self.assertIn('attachment', resp.headers.get('Content-Disposition', '').lower())
            self.assertEqual(resp.headers.get('X-Content-Type-Options'), 'nosniff')
            self.assertIn('sandbox', resp.headers.get('Content-Security-Policy', ''))
            self.assertEqual(resp.mimetype, 'application/octet-stream')
            resp.close()

        # Verify files are NOT accessible via /static/uploads/
        r_static = self.client.get(f'/static/uploads/1/{rows[0][0]}')
        self.assertEqual(r_static.status_code, 404)

    def test_note_xss_escaped_and_urls_safely_linkified(self):
        self._create_public_session('links_room')
        csrf = self._get_csrf()
        payload = '<script>alert("xss")</script> Cek "https://example.com/path?a=1&b=2".'
        self.client.post(
            '/session/public/links_room/note/add',
            data={'csrf_token': csrf, 'content': payload},
        )
        html = self.client.get('/session/public/links_room').get_data(as_text=True)
        self.assertNotIn('<script>alert', html)
        self.assertIn('&lt;script&gt;alert', html)
        self.assertIn('href="https://example.com/path?a=1&amp;b=2"', html)
        self.assertIn('rel="noopener noreferrer"', html)

    def test_security_headers_and_strict_csp(self):
        r = self.client.get('/')
        self.assertEqual(r.headers.get('X-Content-Type-Options'), 'nosniff')
        self.assertEqual(r.headers.get('X-Frame-Options'), 'DENY')
        csp = r.headers.get('Content-Security-Policy', '')
        self.assertIn("script-src 'self' https://cdn.jsdelivr.net;", csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)
        for origin in ("'self'", 'https://cdn.jsdelivr.net', 'https://fonts.googleapis.com', 'https://fonts.gstatic.com'):
            self.assertIn(origin, csp)

        r_sw = self.client.get('/service-worker.js')
        sw_csp = r_sw.headers.get('Content-Security-Policy', '')
        for origin in ("'self'", 'https://cdn.jsdelivr.net', 'https://fonts.googleapis.com', 'https://fonts.gstatic.com'):
            self.assertIn(origin, sw_csp)
        r_sw.close()

        # Private session must send no-store cache headers
        self._create_private_session('priv_hdr')
        r_priv = self.client.get('/session/private/priv_hdr')
        self.assertIn('no-store', r_priv.headers.get('Cache-Control', ''))
        self.assertEqual(r_priv.headers.get('Referrer-Policy'), 'no-referrer')

    def test_path_traversal_blocked(self):
        self._create_public_session('trav')
        self.assertEqual(self.client.get('/files/public/trav/../test.db').status_code, 404)
        self.assertEqual(self.client.get('/files/public/trav/..%2Ftest.db').status_code, 404)

    def test_rate_limiting_on_private_access(self):
        self.app.config['ENABLE_RATE_LIMIT_IN_TESTS'] = True
        self.app.config['RATE_LIMIT_PRIVATE_ACCESS'] = (3, 60)
        csrf = self._get_csrf()

        for _ in range(3):
            r = self.client.post(
                '/access-private',
                data={'csrf_token': csrf, 'private_code': 'foo-wrong'},
                headers={'X-Requested-With': 'XMLHttpRequest'},
            )
            self.assertEqual(r.status_code, 401)

        r4 = self.client.post(
            '/access-private',
            data={'csrf_token': csrf, 'private_code': 'foo-wrong'},
            headers={'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(r4.status_code, 429)
        self.assertIn('Retry-After', r4.headers)

    def test_storage_quota_strictly_enforced(self):
        self._create_public_session('quota_room')
        csrf = self._get_csrf()

        # Quota is 1 MB; upload 600 KB -> OK
        chunk = b'A' * (600 * 1024)
        r1 = self.client.post(
            '/session/public/quota_room/upload',
            data={'file': (io.BytesIO(chunk), 'part1.bin')},
            headers={'X-CSRFToken': csrf, 'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(r1.status_code, 200)

        # Upload another 600 KB -> 413 Too Large, and no orphan partial file left
        r2 = self.client.post(
            '/session/public/quota_room/upload',
            data={'file': (io.BytesIO(chunk), 'part2.bin')},
            headers={'X-CSRFToken': csrf, 'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(r2.status_code, 413)

        session_dir = os.path.join(self.upload_dir, '1')
        self.assertEqual(len(os.listdir(session_dir)), 1)

    # ------------------------------------------------------------------
    # FUNCTIONAL TESTS
    # ------------------------------------------------------------------

    def test_notes_crud_and_limits(self):
        self._create_public_session('notes_room')
        csrf = self._get_csrf()

        # Oversized note rejected (limit = 500)
        self.client.post(
            '/session/public/notes_room/note/add',
            data={'csrf_token': csrf, 'content': 'X' * 501},
        )
        html = self.client.get('/session/public/notes_room').get_data(as_text=True)
        self.assertNotIn('X' * 100, html)

        # Add valid note
        self.client.post(
            '/session/public/notes_room/note/add',
            data={'csrf_token': csrf, 'content': 'Catatan Pertama'},
        )
        html = self.client.get('/session/public/notes_room').get_data(as_text=True)
        self.assertIn('Catatan Pertama', html)

        # Edit note
        self.client.post(
            '/session/public/notes_room/note/1/edit',
            data={'csrf_token': csrf, 'content': 'Catatan Diedit'},
        )
        html = self.client.get('/session/public/notes_room').get_data(as_text=True)
        self.assertIn('Catatan Diedit', html)
        self.assertIn('Diedit', html)

        # Delete note
        self.client.post(
            '/session/public/notes_room/note/1/delete',
            data={'csrf_token': csrf},
        )
        html = self.client.get('/session/public/notes_room').get_data(as_text=True)
        self.assertNotIn('Catatan Diedit', html)

    def test_multi_file_upload_and_zip_download(self):
        self._create_public_session('zip_room')
        csrf = self._get_csrf()

        # Add note + upload 2 files simultaneously (real PNG + txt)
        self.client.post(
            '/session/public/zip_room/note/add',
            data={'csrf_token': csrf, 'content': 'Halo dari catatan'},
        )
        r_up = self.client.post(
            '/session/public/zip_room/upload',
            data={
                'file': [
                    (io.BytesIO(VALID_PNG_BYTES), 'foto_liburan.png'),
                    (io.BytesIO(b'Isi dokumen penting'), 'dokumen.txt'),
                ]
            },
            headers={'X-CSRFToken': csrf, 'X-Requested-With': 'XMLHttpRequest'},
        )
        self.assertEqual(r_up.status_code, 200)
        self.assertEqual(r_up.get_json()['uploaded_count'], 2)

        # Real PNG should be classified as 'image' and served inline
        conn = sqlite3.connect(self.db_path)
        png_row = conn.execute("SELECT filename, kind FROM files WHERE original_filename='foto_liburan.png'").fetchone()
        conn.close()
        self.assertEqual(png_row[1], 'image')
        r_png = self.client.get(f'/files/public/zip_room/{png_row[0]}')
        self.assertEqual(r_png.status_code, 200)
        self.assertNotIn('attachment', r_png.headers.get('Content-Disposition', '').lower())
        r_png.close()

        # Download ZIP containing catatan.txt + both files
        r_zip = self.client.get('/session/public/zip_room/download-all')
        self.assertEqual(r_zip.status_code, 200)
        self.assertEqual(r_zip.mimetype, 'application/zip')
        zip_bytes = r_zip.get_data()
        r_zip.close()

        with zipfile.ZipFile(io.BytesIO(zip_bytes), 'r') as zf:
            names = set(zf.namelist())
            self.assertEqual(names, {'catatan.txt', 'foto_liburan.png', 'dokumen.txt'})
            self.assertIn('Halo dari catatan', zf.read('catatan.txt').decode('utf-8'))
            self.assertEqual(zf.read('dokumen.txt'), b'Isi dokumen penting')

    def test_remaining_time_over_24_hours_and_expiration(self):
        future_48h = (datetime.now(timezone.utc) + timedelta(hours=48, minutes=5)).strftime('%Y-%m-%d %H:%M:%S')
        info = compute_remaining_info(future_48h)
        self.assertTrue(info['label'].startswith('2h '), f"Expected >=2 days label, got {info['label']}")

        # Expired session cannot be accessed and name can be reused
        self._create_public_session('temp_room')
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime('%Y-%m-%d %H:%M:%S')
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE sessions SET expires_at = ? WHERE name = 'temp_room'", (past,))
        conn.commit()
        conn.close()

        self.assertEqual(self.client.get('/session/public/temp_room').status_code, 404)
        # Reusing the expired name now succeeds!
        r_reuse = self._create_public_session('temp_room')
        self.assertEqual(r_reuse.status_code, 302)

    def test_public_session_delete_ownership(self):
        self._create_public_session('owned_room')

        # Another client cannot delete creator's public session
        other = self.app.test_client()
        csrf_other = self._get_csrf(other)
        other.post('/session/public/owned_room/delete', data={'csrf_token': csrf_other})
        self.assertEqual(self.client.get('/session/public/owned_room').status_code, 200)

        # Creator CAN delete it
        csrf_owner = self._get_csrf(self.client)
        self.client.post('/session/public/owned_room/delete', data={'csrf_token': csrf_owner})
        self.assertEqual(self.client.get('/session/public/owned_room').status_code, 404)

    def test_sync_qr_pwa_and_health(self):
        self._create_public_session('api_room')
        csrf = self._get_csrf()

        s1 = self.client.get('/api/session/public/api_room/sync').get_json()
        self.client.post(
            '/session/public/api_room/note/add',
            data={'csrf_token': csrf, 'content': 'Update trigger'},
        )
        s2 = self.client.get('/api/session/public/api_room/sync').get_json()
        self.assertNotEqual(s1['fingerprint'], s2['fingerprint'])

        qr = self.client.get('/api/session/public/api_room/qr')
        self.assertEqual(qr.status_code, 200)
        self.assertTrue(qr.get_json()['qr_b64'])

        sw = self.client.get('/service-worker.js')
        self.assertEqual(sw.status_code, 200)
        self.assertEqual(sw.headers.get('Service-Worker-Allowed'), '/')
        sw.close()

        self.assertEqual(self.client.get('/offline').status_code, 200)
        health = self.client.get('/health')
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()['status'], 'ok')

    def test_templates_strict_csp_and_csrf_fields(self):
        """Ensure ZERO inline scripts/event handlers and CSRF hidden inputs on every POST form."""
        templates_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'templates')
        for fname in os.listdir(templates_dir):
            if not fname.endswith('.html'):
                continue
            with open(os.path.join(templates_dir, fname), 'r', encoding='utf-8') as f:
                content = f.read()

            # Check no inline <script> without src=
            for script_tag in re.findall(r'<script\b[^>]*>', content, flags=re.IGNORECASE):
                self.assertIn('src=', script_tag.lower(), f'Inline <script> found in {fname}: {script_tag}')

            # Check no inline JS event handlers (onclick=, onsubmit=, onload=, etc.)
            self.assertIsNone(
                re.search(r'\son[a-z]+\s*=', content, flags=re.IGNORECASE),
                f'Inline event handler found in {fname}',
            )

            # Check every POST form contains csrf_token input
            for form_body in re.findall(
                r'<form\b[^>]*method=["\']POST["\'][^>]*>(.*?)</form>',
                content,
                flags=re.IGNORECASE | re.DOTALL,
            ):
                self.assertIn(
                    'name="csrf_token"',
                    form_body,
                    f'POST form missing csrf_token in {fname}',
                )

    def test_legacy_database_and_uploads_migration(self):
        """Verify legacy schema + plaintext private_code + static/uploads migrate seamlessly."""
        mig_dir = tempfile.mkdtemp(prefix='nocel_mig_')
        try:
            db_path = os.path.join(mig_dir, 'legacy.db')
            legacy_uploads = os.path.join(mig_dir, 'static_uploads')
            new_uploads = os.path.join(mig_dir, 'private_uploads')
            os.makedirs(os.path.join(legacy_uploads, '1'), exist_ok=True)
            with open(os.path.join(legacy_uploads, '1', 'old.png'), 'wb') as f:
                f.write(VALID_PNG_BYTES)

            # Create legacy schema matching original nocel.db
            conn = sqlite3.connect(db_path)
            conn.executescript('''
                CREATE TABLE sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    type TEXT NOT NULL,
                    private_code TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(name, type)
                );
                CREATE TABLE notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER NOT NULL,
                    content TEXT NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    filepath TEXT,
                    mimetype TEXT,
                    kind TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(session_id, filename)
                );
            ''')
            conn.execute(
                "INSERT INTO sessions (id, name, type, private_code) VALUES (1, 'oldpriv', 'private', 'deadbeef')"
            )
            conn.execute(
                "INSERT INTO files (session_id, filename, filepath, mimetype, kind) VALUES (1, 'old.png', '1/old.png', 'image/png', 'image')"
            )
            conn.commit()
            conn.close()

            mig_app = create_app({
                'TESTING': True,
                'SECRET_KEY': 'mig-secret-key-at-least-32-chars-long',
                'DATABASE_PATH': db_path,
                'UPLOAD_DIR': new_uploads,
                'LEGACY_UPLOAD_DIR': legacy_uploads,
            })

            # Plaintext private_code must be cleared and replaced by hash
            conn = sqlite3.connect(db_path)
            row = conn.execute("SELECT private_code, private_code_hash, expires_at FROM sessions WHERE id=1").fetchone()
            file_row = conn.execute("SELECT original_filename, filesize FROM files WHERE session_id=1").fetchone()
            conn.close()

            self.assertIsNone(row[0])
            self.assertTrue(row[1].startswith('pbkdf2:sha256:'))
            self.assertIsNotNone(row[2])
            self.assertEqual(file_row[0], 'old.png')
            self.assertTrue(os.path.isfile(os.path.join(new_uploads, '1', 'old.png')))

            # Verify legacy code still unlocks migrated session!
            c = mig_app.test_client()
            r = c.get('/access/oldpriv-deadbeef', follow_redirects=False)
            self.assertEqual(r.status_code, 302)
            r_img = c.get('/files/private/oldpriv/old.png')
            self.assertEqual(r_img.status_code, 200)
            r_img.close()
        finally:
            shutil.rmtree(mig_dir, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
