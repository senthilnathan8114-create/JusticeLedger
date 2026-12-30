"""Phase 1 - configuration. Secrets are generated on first run and kept in the data dir."""
import os, secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def write_private(path: Path, data: bytes, overwrite=False):
    """Create a secret file that is owner-only (0600) FROM THE FIRST BYTE - no window where another local user could read it
    (write_bytes() followed by chmod() leaves one). Existing files are never silently replaced unless overwrite=True."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def lock_down(path: Path, mode: int):
    """Best-effort permission tightening for files/dirs created by older versions (no-op where unsupported, e.g. Windows)."""
    try:
        if path.exists() and (path.stat().st_mode & 0o777) != mode:
            os.chmod(path, mode)
    except OSError:
        pass


def _persisted_secret(path: Path, nbytes: int) -> bytes:
    if path.exists():
        lock_down(path, 0o600)
        return path.read_bytes()
    key = secrets.token_bytes(nbytes)
    write_private(path, key)
    return key


class Config:
    def __init__(self, data_dir=None):
        os.umask(0o077)                     # everything this process creates (database, vault blobs, keys) is owner-only
        self.DATA_DIR = Path(data_dir or os.environ.get("JL_DATA_DIR", BASE_DIR / "data"))
        self.DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_down(self.DATA_DIR, 0o700)
        self.DB_PATH = self.DATA_DIR / "justice_ledger.db"
        self.VAULT_DIR = self.DATA_DIR / "vault"
        self.SECRET_KEY = _persisted_secret(self.DATA_DIR / "secret.key", 32)
        self.KEYS_DIR = self.DATA_DIR / "keys"                                  # versioned AES-256 master keys (keys.py)
        self.SIGNING_KEY_PATH = self.DATA_DIR / "signing.pem"                  # Ed25519 node + institution key
        self.GENESIS_PATH = self.DATA_DIR / "genesis.json"                     # network definition (copy from founder to join)
        self.OWNERSHIP_REQUIRED = os.environ.get("JL_OWNERSHIP_REQUIRED", "1") != "0"   # web uploads need re-authentication + a signed ownership declaration (env-only)
        self.ADMIN_SEPARATE = os.environ.get("JL_ADMIN_SEPARATE", "1") != "0"   # admins may sign in ONLY through the admin portal (env-only: cannot be switched off from inside the app)
        self.NODE_NAME = os.environ.get("JL_NODE_NAME", "node-1")
        self.IPFS_API = os.environ.get("JL_IPFS_API", "")                      # e.g. http://127.0.0.1:5001 -> real IPFS storage
        self.MAX_UPLOAD_MB = int(os.environ.get("JL_MAX_UPLOAD_MB", 25))
        self.LLM_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
        self.LLM_MODEL = os.environ.get("JL_LLM_MODEL", "claude-sonnet-5-5")


# Runtime-tunable defaults (stored in the `settings` table, editable by admins)
DEFAULT_SETTINGS = {
    "pow_difficulty": "3",          # leading hex zeros required in a block hash
    "evidence_max_attempts": "3",   # wrong keys before lockout (report s7.5)
    "evidence_lock_seconds": "30",  # lock duration (report s7.5)
    "login_max_attempts": "5",
    "login_lock_seconds": "60",
    "ai_reject_threshold": "60",    # forgery risk >= this -> document rejected
    "token_ttl_minutes": "480",
    "admin_token_minutes": "15",    # admin-portal session length (5-120)
    "rate_limit_per_min": "120",    # requests per IP per minute on /api/auth and public /api/verify
    "api_rate_limit_per_min": "600",    # requests per IP per minute across the whole API
    "heavy_rate_limit_per_min": "30",   # uploads, evidence, filings and AI calls (CPU / paid-LLM heavy) per IP per minute
}

# Safe ranges for administrator-editable settings: a typo or a compromised admin session must not be able to switch the
# brute-force defences off (e.g. 0 attempts, a 10-year token life, rate limiting disabled).
SETTING_BOUNDS = {
    "pow_difficulty": (0, 5), "evidence_max_attempts": (1, 10), "evidence_lock_seconds": (5, 86400),
    "login_max_attempts": (3, 20), "login_lock_seconds": (10, 86400), "ai_reject_threshold": (1, 100),
    "token_ttl_minutes": (5, 1440), "admin_token_minutes": (5, 120), "rate_limit_per_min": (10, 10000),
    "api_rate_limit_per_min": (30, 100000), "heavy_rate_limit_per_min": (5, 1000),
}

ROLES = {
    "efiling": "E-filing system (API)",
    "admin": "Administrator",
    "member": "Member / Legal user",
    "court": "Court",
    "police": "Police department",
    "registry": "Registration office",
    "legal_service": "Legal service authority",
}
ORG_ROLES = {"court", "police", "registry", "legal_service"}

PERMISSIONS = {
    "efiling": {"doc.write", "case.read", "verify"},
    "admin": {"*"},
    "member": {"doc.read", "doc.write", "case.read", "case.write", "hearing.read", "hearing.write",
               "evidence.read", "evidence.write", "ai.use", "consent.manage", "verify", "report.read"},
    "court": {"doc.shared", "case.read", "hearing.read", "verify", "share.request", "ai.use"},
    "police": {"doc.shared", "case.read", "verify", "share.request", "ai.use"},
    "registry": {"doc.shared", "verify", "share.request", "ai.use"},
    "legal_service": {"doc.shared", "case.read", "verify", "share.request", "ai.use"},
}
