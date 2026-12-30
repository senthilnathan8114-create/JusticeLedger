"""Phase 1 - SQLite access + schema. Connections run in autocommit; multi-step writes use explicit BEGIN."""
import secrets, sqlite3
from flask import g, current_app
from .config import DEFAULT_SETTINGS

SCHEMA = """
CREATE TABLE IF NOT EXISTS ownership_disputes(
  id INTEGER PRIMARY KEY, doc_id INTEGER NOT NULL, claimant_id INTEGER NOT NULL, statement TEXT NOT NULL, attestation TEXT,
  status TEXT NOT NULL DEFAULT 'Open', decided_by INTEGER, decision_note TEXT, block_index INTEGER, created_at TEXT NOT NULL, decided_at TEXT);
CREATE TABLE IF NOT EXISTS node_nonces(nid TEXT NOT NULL, nonce TEXT NOT NULL, exp REAL NOT NULL, PRIMARY KEY(nid, nonce));
CREATE TABLE IF NOT EXISTS login_guard(user_id INTEGER NOT NULL, ip TEXT NOT NULL, fails INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0, last_ok REAL NOT NULL DEFAULT 0, updated REAL NOT NULL DEFAULT 0, PRIMARY KEY(user_id, ip));
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member', org TEXT DEFAULT '', active INTEGER NOT NULL DEFAULT 1,
  otp_secret TEXT, otp_enabled INTEGER NOT NULL DEFAULT 0, bio_pubkey TEXT,
  qr_hash TEXT, qr_expires TEXT, failed_logins INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases(
  id INTEGER PRIMARY KEY, case_no TEXT UNIQUE NOT NULL, title TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'Civil',
  status TEXT NOT NULL DEFAULT 'Active', court TEXT DEFAULT '', created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS hearings(
  id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL, title TEXT NOT NULL, hearing_date TEXT NOT NULL,
  court TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'Scheduled', created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS documents(
  id INTEGER PRIMARY KEY, doc_no TEXT UNIQUE, title TEXT NOT NULL, doc_type TEXT DEFAULT 'General', case_id INTEGER,
  owner_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'Pending', current_version INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS doc_versions(
  id INTEGER PRIMARY KEY, doc_id INTEGER NOT NULL, version INTEGER NOT NULL, filename TEXT, mime TEXT, size INTEGER,
  sha256 TEXT NOT NULL, cid TEXT NOT NULL, block_index INTEGER NOT NULL, ai_score REAL, ai_report TEXT,
  signature TEXT, uploaded_by INTEGER, created_at TEXT NOT NULL, UNIQUE(doc_id, version));
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY, ev_no TEXT UNIQUE, name TEXT NOT NULL, ev_type TEXT DEFAULT 'Digital File', case_id INTEGER,
  key_salt TEXT NOT NULL, key_hash TEXT NOT NULL, failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'Verified', file_name TEXT, file_cid TEXT,
  file_sha256 TEXT, block_index INTEGER, notes TEXT DEFAULT '', created_by INTEGER, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS consents(
  id INTEGER PRIMARY KEY, doc_id INTEGER NOT NULL, grantor_id INTEGER NOT NULL, org_role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', block_index INTEGER, created_at TEXT NOT NULL, revoked_at TEXT, expires_at TEXT);
CREATE TABLE IF NOT EXISTS share_requests(
  id INTEGER PRIMARY KEY, doc_id INTEGER NOT NULL, requester_id INTEGER NOT NULL, org_role TEXT NOT NULL,
  reason TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', consent_id INTEGER, decided_by INTEGER,
  created_at TEXT NOT NULL, decided_at TEXT);
CREATE TABLE IF NOT EXISTS activity(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, user_id INTEGER, username TEXT, action TEXT NOT NULL, detail TEXT,
  ip TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocks(
  idx INTEGER PRIMARY KEY, ts REAL NOT NULL, prev_hash TEXT NOT NULL, merkle_root TEXT NOT NULL, nonce INTEGER NOT NULL,
  difficulty INTEGER NOT NULL, validator TEXT NOT NULL DEFAULT '', signature TEXT NOT NULL DEFAULT '', txs TEXT NOT NULL, hash TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS peers(id INTEGER PRIMARY KEY, url TEXT UNIQUE NOT NULL, name TEXT DEFAULT '', node_id TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS doc_text(doc_id INTEGER NOT NULL, version INTEGER NOT NULL, text_enc BLOB NOT NULL, PRIMARY KEY(doc_id, version));
CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT UNIQUE NOT NULL, user_id INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS webauthn_creds(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, cred_id TEXT UNIQUE NOT NULL, public_key BLOB NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0, label TEXT DEFAULT '', created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS webauthn_challenges(id TEXT PRIMARY KEY, challenge BLOB NOT NULL, user_id INTEGER, kind TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS webhooks(id INTEGER PRIMARY KEY, url TEXT NOT NULL, secret_enc BLOB NOT NULL, events TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, sus_json TEXT NOT NULL, sus_score REAL NOT NULL, comments TEXT DEFAULT '', tasks_json TEXT DEFAULT '{}', created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_ver_sha ON doc_versions(sha256);
"""


def connect(path):
    conn = sqlite3.connect(str(path), timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA trusted_schema=OFF")       # a tampered database file cannot make SQLite run functions/views it embeds
    conn.execute("PRAGMA secure_delete=ON")         # deleted rows (e.g. a rejected upload's shell record) are overwritten, not left in the file
    return conn


MIGRATIONS = [("users", "tver", "INTEGER NOT NULL DEFAULT 0"), ("users", "otp_last_step", "INTEGER NOT NULL DEFAULT 0"), ("users", "otp_pending", "BLOB"),
              ("evidence", "holder", "TEXT"), ("users", "email", "TEXT"), ("users", "phone", "TEXT"), ("users", "sign_pub", "TEXT"), ("users", "sign_priv_enc", "BLOB"),
              ("doc_versions", "content_root", "TEXT"), ("doc_versions", "chunk_count", "INTEGER"), ("doc_versions", "redact_secret_enc", "BLOB"),
              ("documents", "public_ref", "TEXT"), ("documents", "ownership_verified_by", "INTEGER"),
              ("documents", "ownership_verified_at", "TEXT"), ("users", "must_change", "INTEGER NOT NULL DEFAULT 0")]


def _migrate(conn):
    for table, col, typ in MIGRATIONS:
        if col not in {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
    # every document gets an unguessable public reference (80 random bits) for QR codes / public verification links, so public
    # pages never expose the sequential DOC-nnn numbers (which could be counted and enumerated)
    for r in conn.execute("SELECT id FROM documents WHERE public_ref IS NULL").fetchall():
        conn.execute("UPDATE documents SET public_ref=? WHERE id=?", (secrets.token_hex(10), r["id"]))
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_documents_public_ref ON documents(public_ref)")


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    _migrate(conn)
    for k, v in DEFAULT_SETTINGS.items():
        conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, v))
    conn.close()


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["JL"].DB_PATH)
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def get_setting(db, key, cast=int):
    row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return cast(row["value"] if row else DEFAULT_SETTINGS[key])
