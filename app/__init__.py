"""Application factory: wires config, database, key ring, vault, node identity and the multi-node ledger."""
import json, logging, os
from pathlib import Path
from flask import Flask, g, send_from_directory, jsonify, request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from .config import Config, write_private, lock_down
from .db import init_db, close_db, get_db, get_setting, connect
from .blockchain import Ledger, node_id_of
from .keys import KeyRing
from .storage import Vault, LocalBackend, IPFSBackend
from .network import Net, http_transport


def _load_signing_key(path: Path):
    if path.exists():
        lock_down(path, 0o600)
        return serialization.load_pem_private_key(path.read_bytes(), None)
    key = Ed25519PrivateKey.generate()
    write_private(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return key


def _seal_legacy_otp_secrets(cfg, keyring):
    """Databases from older versions hold TOTP secrets as plain text: encrypt them under the master key (idempotent)."""
    conn = connect(cfg.DB_PATH)
    try:
        for r in conn.execute("SELECT id, otp_secret FROM users WHERE otp_secret IS NOT NULL AND typeof(otp_secret)='text'").fetchall():
            conn.execute("UPDATE users SET otp_secret=? WHERE id=?", (keyring.seal(r["otp_secret"].encode()), r["id"]))
    finally:
        conn.close()


def _genesis_config(cfg, signer, override):
    if override:
        return override
    if cfg.GENESIS_PATH.exists():
        return json.loads(cfg.GENESIS_PATH.read_text())
    gen = {"network": "justice-ledger", "validators": [{"node_id": node_id_of(signer), "name": cfg.NODE_NAME}]}
    cfg.GENESIS_PATH.write_text(json.dumps(gen, indent=2))
    return gen


def get_net():
    if "net" not in g:
        from flask import current_app
        g.net = Net(get_ledger(), current_app.config["SIGNER"], get_db(), current_app.config["TRANSPORT"])
    return g.net


def get_ledger():
    if "ledger" not in g:
        from flask import current_app
        db = get_db()
        app = current_app

        def replicate(block):
            Net(g.ledger, app.config["SIGNER"], db, app.config["TRANSPORT"]).broadcast(block)

        g.ledger = Ledger(db, difficulty=get_setting(db, "pow_difficulty"), signer=app.config["SIGNER"],
                          genesis=app.config["GENESIS"], on_block=replicate)
    return g.ledger


def create_app(data_dir=None, genesis=None, transport=None, webhook_transport=None):
    cfg = Config(data_dir)
    init_db(cfg.DB_PATH)
    static = str(Path(__file__).resolve().parent.parent / "static")
    app = Flask(__name__, static_folder=static, static_url_path="")
    signer = _load_signing_key(cfg.SIGNING_KEY_PATH)
    keyring = KeyRing(cfg.KEYS_DIR)
    backend = IPFSBackend(cfg.IPFS_API) if cfg.IPFS_API else LocalBackend(cfg.VAULT_DIR)
    app.config.update(JL=cfg, MAX_CONTENT_LENGTH=cfg.MAX_UPLOAD_MB * 1024 * 1024, SIGNER=signer, KEYRING=keyring,
                      VAULT=Vault(cfg.VAULT_DIR, keyring, backend), GENESIS=_genesis_config(cfg, signer, genesis),
                      TRANSPORT=transport or http_transport, WEBHOOK_TRANSPORT=webhook_transport, NODE_ID=node_id_of(signer))
    app.teardown_appcontext(close_db)
    if os.environ.get("JL_ALLOW_DEBUG") != "1":
        app.debug = False                       # never run the interactive debugger / verbose errors, whatever FLASK_DEBUG says
    app.config.update(PROPAGATE_EXCEPTIONS=False, JSON_AS_ASCII=True)
    from . import hardening, bootstrap
    hardening.init(app)
    _seal_legacy_otp_secrets(cfg, keyring)
    _conn = connect(cfg.DB_PATH)
    if _conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0] == 0:
        bootstrap.ensure_code(cfg)
    else:
        bootstrap.retire(cfg)
    _conn.close()

    from . import routes_auth, routes_core, routes_trust, routes_node, routes_keys, routes_contracts, routes_extra, routes_interop, routes_webauthn, routes_admin_login, routes_disputes
    for m in (routes_auth, routes_core, routes_trust, routes_node, routes_keys, routes_contracts, routes_extra, routes_interop, routes_webauthn, routes_admin_login, routes_disputes):
        app.register_blueprint(m.bp, url_prefix="/api")

    @app.get("/")
    def index():
        return send_from_directory(static, "index.html")

    @app.get("/sw.js")
    def sw():                      # served from the root so its scope covers the whole app
        r = send_from_directory(static, "sw.js", mimetype="text/javascript")
        r.headers["Cache-Control"] = "no-cache"
        return r

    @app.get("/api/branding")
    def branding():                # lets the UI use the government logo only if the file was supplied (avoids a 404 in the console)
        import os
        return jsonify(logo=os.path.isfile(os.path.join(static, "img", "tn-logo.png")))

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", chain_height=get_ledger().height())

    @app.errorhandler(413)
    def too_big(_):
        return jsonify(error="file too large"), 413

    from .util import BadInput

    @app.errorhandler(BadInput)
    def bad_input(e):
        return jsonify(error=str(e)), 400

    @app.errorhandler(405)
    def bad_method(_):
        return jsonify(error="method not allowed"), 405

    @app.errorhandler(400)
    def bad_request(_):
        return jsonify(error="bad request"), 400

    @app.errorhandler(500)
    def server_error(e):                        # never leak tracebacks, paths or SQL to the client; details go to the server log only
        logging.getLogger("justice_ledger").exception("unhandled error on %s %s", request.method, request.path, exc_info=getattr(e, "original_exception", e))
        return jsonify(error="internal server error"), 500

    @app.errorhandler(404)
    def nf(_):
        return jsonify(error="not found"), 404

    from .contracts import ContractError

    @app.errorhandler(ContractError)
    def contract_refused(e):
        return jsonify(error=str(e)), 503

    @app.errorhandler(PermissionError)
    def not_validator(e):
        return jsonify(error=str(e)), 503

    return app
