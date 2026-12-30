"""Production entry point (multi-threaded WSGI server):  python serve.py
Env: JL_HOST (default 0.0.0.0), JL_PORT (5000), JL_THREADS (8). Put TLS (reverse proxy) in front for real use -
WebAuthn passkeys also require HTTPS (or localhost) and JL_RP_ID / JL_ORIGIN set to the public host name."""
import os
from waitress import serve
from app import create_app

if __name__ == "__main__":
    host, port = os.environ.get("JL_HOST", "0.0.0.0"), int(os.environ.get("JL_PORT", 5000))
    print(f"Justice Ledger on http://{host}:{port}")
    serve(create_app(), host=host, port=port, threads=int(os.environ.get("JL_THREADS", 8)))
