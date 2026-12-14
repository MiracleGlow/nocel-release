import os
import re
import shutil
import sqlite3
from datetime import datetime, timedelta, timezone
from flask import current_app, g

from security import hash_private_code


def _db_path() -> str:
    return current_app.config['DATABASE_PATH']


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _utc_future_str(hours: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).strftime('%Y-%m-%d %H:%M:%S')


def get_db():
    """Get database connection for current request (stored in Flask's g object)."""
    if 'db' not in g:
        db = sqlite3.connect(_db_path(), timeout=30.0)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 5000")
        g.db = db
    return g.db


def close_db(e=None):
    """Close database connection at end of request."""
    db = g.pop('db', None)
    if db is not None:
        db.close()


def _column_exists(db: sqlite3.Connection, table: str, column: str) -> bool:
    rows = db.execute(f"PRAGMA table_info({table})").fetchall()
    return any(r[1] == column for r in rows)


def _migrate_legacy_uploads(app):
    """Move legacy files from static/uploads to private UPLOAD_DIR cleanly."""
    legacy_dir = app.config.get('LEGACY_UPLOAD_DIR')
    upload_dir = app.config['UPLOAD_DIR']
    os.makedirs(upload_dir, exist_ok=True)

    if not legacy_dir or not os.path.isdir(legacy_dir):
        return
    if os.path.realpath(legacy_dir) == os.path.realpath(upload_dir):
        return

    for entry in os.listdir(legacy_dir):
        src = os.path.join(legacy_dir, entry)
        dst = os.path.join(upload_dir, entry)
        if not os.path.exists(dst):
            try:
                shutil.move(src, dst)
            except OSError:
                pass


def init_db(app):
    """Initialize database: create tables, run migrations, configure WAL, register teardown."""
    with app.app_context():
        os.makedirs(os.path.dirname(os.path.abspath(_db_path())), exist_ok=True)
        _migrate_legacy_uploads(app)

        db = sqlite3.connect(_db_path(), timeout=30.0)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = NORMAL")
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 5000")

        db.executescript('''
            CREATE TABLE IF NOT EXISTS sessions (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                name              TEXT NOT NULL,
                type              TEXT NOT NULL CHECK(type IN ('public', 'private')),
                private_code      TEXT,
                private_code_hash TEXT,
                created_at        DATETIME DEFAULT CURRENT_TIMESTAMP,
                expires_at        DATETIME,
                UNIQUE(name, type)
            );

            CREATE TABLE IF NOT EXISTS notes (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                content     TEXT NOT NULL,
                created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at  DATETIME
            );

            CREATE TABLE IF NOT EXISTS files (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id        INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                filename          TEXT NOT NULL,
                original_filename TEXT,
                filepath          TEXT,
                mimetype          TEXT,
                kind              TEXT,
                filesize          INTEGER DEFAULT 0,
                created_at        DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(session_id, filename)
            );
        ''')

        # Schema migrations for existing databases
        if not _column_exists(db, 'files', 'filesize'):
            db.execute("ALTER TABLE files ADD COLUMN filesize INTEGER DEFAULT 0")
        if not _column_exists(db, 'files', 'original_filename'):
            db.execute("ALTER TABLE files ADD COLUMN original_filename TEXT")
            db.execute("UPDATE files SET original_filename = filename WHERE original_filename IS NULL")
        if not _column_exists(db, 'notes', 'updated_at'):
            db.execute("ALTER TABLE notes ADD COLUMN updated_at DATETIME")
        if not _column_exists(db, 'sessions', 'private_code_hash'):
            db.execute("ALTER TABLE sessions ADD COLUMN private_code_hash TEXT")
        if not _column_exists(db, 'sessions', 'expires_at'):
            db.execute("ALTER TABLE sessions ADD COLUMN expires_at DATETIME")

        # Backfill expires_at for legacy sessions
        default_hours = app.config.get('SESSION_LIFETIME_HOURS', 3)
        db.execute(
            "UPDATE sessions SET expires_at = datetime(created_at, ?) WHERE expires_at IS NULL",
            (f'+{default_hours} hours',)
        )

        # Migrate legacy plaintext private_code -> hashed private_code_hash and wipe plaintext
        legacy_privates = db.execute(
            "SELECT id, private_code FROM sessions WHERE type = 'private' AND private_code IS NOT NULL AND (private_code_hash IS NULL OR private_code_hash = '')"
        ).fetchall()
        for row in legacy_privates:
            db.execute(
                "UPDATE sessions SET private_code_hash = ?, private_code = NULL WHERE id = ?",
                (hash_private_code(row['private_code']), row['id'])
            )

        # Performance indexes
        db.executescript('''
            CREATE INDEX IF NOT EXISTS idx_sessions_type_expires ON sessions(type, expires_at);
            CREATE INDEX IF NOT EXISTS idx_sessions_created ON sessions(created_at);
            CREATE INDEX IF NOT EXISTS idx_notes_session ON notes(session_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_files_session ON files(session_id, created_at);
        ''')

        db.commit()
        db.close()

    app.teardown_appcontext(close_db)


# --- Cleanup & Expiry ---

def is_session_expired(session_row) -> bool:
    if not session_row:
        return True
    expires_at = session_row['expires_at']
    if not expires_at:
        return False
    try:
        exp_dt = datetime.strptime(expires_at, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) >= exp_dt
    except ValueError:
        return False


def delete_expired_sessions() -> list[int]:
    """Delete all expired sessions. Returns list of deleted session IDs."""
    db = get_db()
    now_str = _utc_now_str()
    expired = db.execute(
        "SELECT id FROM sessions WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (now_str,)
    ).fetchall()
    expired_ids = [row['id'] for row in expired]
    if expired_ids:
        placeholders = ','.join('?' * len(expired_ids))
        db.execute(f"DELETE FROM notes WHERE session_id IN ({placeholders})", expired_ids)
        db.execute(f"DELETE FROM files WHERE session_id IN ({placeholders})", expired_ids)
        db.execute(f"DELETE FROM sessions WHERE id IN ({placeholders})", expired_ids)
        db.commit()
    return expired_ids


def delete_session_by_id(session_id: int) -> None:
    """Explicitly delete a session and its notes/files records."""
    db = get_db()
    db.execute("DELETE FROM notes WHERE session_id = ?", (session_id,))
    db.execute("DELETE FROM files WHERE session_id = ?", (session_id,))
    db.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
    db.commit()


# --- Session Helpers ---

def create_session(name: str, session_type: str, private_code_hash: str | None = None, lifetime_hours: int = 3):
    """Create a new session. Returns the session row or None if name already exists."""
    db = get_db()
    now_str = _utc_now_str()
    exp_str = _utc_future_str(lifetime_hours)

    # First remove any expired session with the same (name, type) so users can reuse expired names
    existing = db.execute(
        "SELECT * FROM sessions WHERE name = ? AND type = ?",
        (name, session_type)
    ).fetchone()
    if existing and is_session_expired(existing):
        delete_session_by_id(existing['id'])
        folder = os.path.join(current_app.config['UPLOAD_DIR'], str(existing['id']))
        if os.path.isdir(folder):
            shutil.rmtree(folder, ignore_errors=True)

    try:
        db.execute(
            """INSERT INTO sessions (name, type, private_code, private_code_hash, created_at, expires_at)
               VALUES (?, ?, NULL, ?, ?, ?)""",
            (name, session_type, private_code_hash, now_str, exp_str)
        )
        db.commit()
        return db.execute(
            "SELECT * FROM sessions WHERE name = ? AND type = ?",
            (name, session_type)
        ).fetchone()
    except sqlite3.IntegrityError:
        return None


def get_session(name: str, session_type: str):
    """Get an active (non-expired) session by name and type."""
    db = get_db()
    row = db.execute(
        "SELECT * FROM sessions WHERE name = ? AND type = ?",
        (name, session_type)
    ).fetchone()
    if row and is_session_expired(row):
        delete_session_by_id(row['id'])
        folder = os.path.join(current_app.config['UPLOAD_DIR'], str(row['id']))
        if os.path.isdir(folder):
            shutil.rmtree(folder, ignore_errors=True)
        return None
    return row


def get_public_sessions(search_query: str | None = None) -> list[dict]:
    """Get active public sessions with note/file counts, newest first."""
    db = get_db()
    now_str = _utc_now_str()
    rows = db.execute(
        """
        SELECT
            s.id,
            s.name,
            s.created_at,
            s.expires_at,
            (SELECT COUNT(*) FROM notes n WHERE n.session_id = s.id) AS note_count,
            (SELECT COUNT(*) FROM files f WHERE f.session_id = s.id) AS file_count,
            (SELECT COALESCE(SUM(f.filesize), 0) FROM files f WHERE f.session_id = s.id) AS total_bytes
        FROM sessions s
        WHERE s.type = 'public' AND (s.expires_at IS NULL OR s.expires_at > ?)
        ORDER BY s.created_at DESC
        """,
        (now_str,)
    ).fetchall()

    results = [dict(r) for r in rows]
    if not search_query:
        return results

    clean_query = re.sub(r'[\W_]+', '', search_query).lower()
    raw_query = search_query.lower()

    filtered = []
    for item in results:
        clean_name = re.sub(r'[\W_]+', '', item['name']).lower()
        if raw_query in item['name'].lower() or (clean_query and clean_query in clean_name):
            filtered.append(item)
    return filtered


# --- Note Helpers ---

def add_note(session_id: int, content: str) -> int:
    """Add a note to a session. Returns new note ID."""
    db = get_db()
    now_str = _utc_now_str()
    cur = db.execute(
        "INSERT INTO notes (session_id, content, created_at) VALUES (?, ?, ?)",
        (session_id, content, now_str)
    )
    db.commit()
    return cur.lastrowid


def get_session_notes(session_id: int):
    """Get all notes for a session, ordered by creation time (oldest first)."""
    db = get_db()
    return db.execute(
        "SELECT * FROM notes WHERE session_id = ? ORDER BY created_at ASC, id ASC",
        (session_id,)
    ).fetchall()


def get_note(note_id: int):
    """Get a single note by ID."""
    db = get_db()
    return db.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()


def update_note(note_id: int, content: str) -> None:
    """Update a note's content and updated_at timestamp."""
    db = get_db()
    now_str = _utc_now_str()
    db.execute(
        "UPDATE notes SET content = ?, updated_at = ? WHERE id = ?",
        (content, now_str, note_id)
    )
    db.commit()


def delete_note(note_id: int) -> None:
    """Delete a note by ID."""
    db = get_db()
    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()


def count_session_notes(session_id: int) -> int:
    db = get_db()
    row = db.execute("SELECT COUNT(*) AS c FROM notes WHERE session_id = ?", (session_id,)).fetchone()
    return row['c'] if row else 0


# --- File Helpers ---

def get_session_files(session_id: int):
    """Get all files for a session, ordered by creation time (oldest first)."""
    db = get_db()
    return db.execute(
        "SELECT * FROM files WHERE session_id = ? ORDER BY created_at ASC, id ASC",
        (session_id,)
    ).fetchall()


def count_session_files(session_id: int) -> int:
    db = get_db()
    row = db.execute("SELECT COUNT(*) AS c FROM files WHERE session_id = ?", (session_id,)).fetchone()
    return row['c'] if row else 0


def save_file(
    session_id: int,
    filename: str,
    original_filename: str | None = None,
    filepath: str | None = None,
    mimetype: str | None = None,
    kind: str | None = None,
    filesize: int = 0
) -> int:
    """Save a file record to a session. Returns file ID."""
    db = get_db()
    now_str = _utc_now_str()
    cur = db.execute(
        """INSERT INTO files (session_id, filename, original_filename, filepath, mimetype, kind, filesize, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(session_id, filename) DO UPDATE SET
               original_filename = excluded.original_filename,
               filepath = excluded.filepath,
               mimetype = excluded.mimetype,
               kind = excluded.kind,
               filesize = excluded.filesize""",
        (session_id, filename, original_filename or filename, filepath, mimetype, kind, filesize, now_str)
    )
    db.commit()
    return cur.lastrowid


def get_file(session_id: int, filename: str):
    """Get a single file by session_id and stored filename."""
    db = get_db()
    return db.execute(
        "SELECT * FROM files WHERE session_id = ? AND filename = ?",
        (session_id, filename)
    ).fetchone()


def get_file_by_id(file_id: int):
    """Get a single file by ID."""
    db = get_db()
    return db.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()


def delete_file_record(file_id: int) -> None:
    """Delete a file record by ID."""
    db = get_db()
    db.execute("DELETE FROM files WHERE id = ?", (file_id,))
    db.commit()


def get_session_storage_usage(session_id: int) -> int:
    """Get total storage used by a session in bytes."""
    db = get_db()
    row = db.execute(
        "SELECT COALESCE(SUM(filesize), 0) AS total FROM files WHERE session_id = ?",
        (session_id,)
    ).fetchone()
    return row['total'] if row else 0


def get_session_fingerprint(session_id: int) -> str:
    """Compute a lightweight version string for live sync polling."""
    db = get_db()
    n = db.execute(
        "SELECT COUNT(*) AS c, COALESCE(MAX(id), 0) AS max_id, COALESCE(MAX(COALESCE(updated_at, created_at)), '') AS last_ts FROM notes WHERE session_id = ?",
        (session_id,)
    ).fetchone()
    f = db.execute(
        "SELECT COUNT(*) AS c, COALESCE(MAX(id), 0) AS max_id, COALESCE(SUM(filesize), 0) AS bytes FROM files WHERE session_id = ?",
        (session_id,)
    ).fetchone()
    return f"n:{n['c']}:{n['max_id']}:{n['last_ts']}|f:{f['c']}:{f['max_id']}:{f['bytes']}"
