import re
from flask import jsonify, request


def ok(data=None, code=200, **extra):
    body = data if isinstance(data, (dict, list)) else {}
    if isinstance(data, dict):
        body = {**data, **extra}
    return jsonify(body), code


def err(msg, code=400, **extra):
    return jsonify(error=msg, **extra), code


def body():
    """JSON request body as a dict. Anything else (a list, a string, invalid JSON) becomes {} instead of crashing a handler."""
    b = request.get_json(silent=True)
    return b if isinstance(b, dict) else {}


class BadInput(ValueError):
    """Raised by the validators below; turned into a clean HTTP 400 by the app-level error handler."""


def qint(name, default, lo, hi, source=None):
    """Read an integer query/form parameter and clamp-check it. Bad input -> HTTP 400, never an unhandled exception."""
    raw = (source or request.args).get(name)
    if raw in (None, ""):
        return default
    try:
        v = int(raw)
    except (TypeError, ValueError):
        raise BadInput(f"{name} must be a whole number")
    if not lo <= v <= hi:
        raise BadInput(f"{name} must be between {lo} and {hi}")
    return v


def clean(v, name, maxlen, required=False, choices=None):
    """A bounded plain-text field: must be a string (not a list/dict/number), trimmed, length-limited, optionally one of `choices`."""
    if v is None or v == "":
        if required:
            raise BadInput(f"{name} is required")
        return ""
    if not isinstance(v, str):
        raise BadInput(f"{name} must be text")
    v = v.strip()
    if required and not v:
        raise BadInput(f"{name} is required")
    if len(v) > maxlen:
        raise BadInput(f"{name} must be at most {maxlen} characters")
    if any(ord(c) < 32 and c not in "\n\t" for c in v):
        raise BadInput(f"{name} contains control characters")
    if choices is not None and v not in choices:
        raise BadInput(f"{name} must be one of: {', '.join(sorted(choices))}")
    return v


def rd(row):
    return None if row is None else {k: row[k] for k in row.keys()}


def rds(rows):
    return [rd(r) for r in rows]


# ---- uploads: allowlist of file types, sanitised names, server-chosen MIME types (the client's Content-Type is never trusted)
DOC_TYPES = {"pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif",
             "tif": "image/tiff", "tiff": "image/tiff", "bmp": "image/bmp", "webp": "image/webp", "txt": "text/plain",
             "rtf": "application/rtf", "csv": "text/csv", "odt": "application/vnd.oasis.opendocument.text",
             "doc": "application/msword", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
             "xls": "application/vnd.ms-excel", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
EVIDENCE_TYPES = {**DOC_TYPES, "mp3": "audio/mpeg", "wav": "audio/wav", "m4a": "audio/mp4", "mp4": "video/mp4", "mov": "video/quicktime",
                  "avi": "video/x-msvideo", "mkv": "video/x-matroska", "eml": "message/rfc822", "json": "application/json",
                  "zip": "application/zip"}


def safe_filename(name):
    """Base name only, no path separators or control characters, bounded length (the name ends up in DB, ledger and headers)."""
    name = re.sub(r"[\x00-\x1f\x7f\\/]+", "_", str(name or "").replace("\\", "/").split("/")[-1]).strip(" .")
    return name[:150] or "file"


def upload_problem(name, allowed):
    ext = safe_filename(name).rsplit(".", 1)[-1].lower() if "." in safe_filename(name) else ""
    if ext not in allowed:
        return f"file type '.{ext}' is not accepted; allowed: " + ", ".join(sorted(allowed))
    return None


def upload_mime(name, allowed):
    return allowed.get(safe_filename(name).rsplit(".", 1)[-1].lower(), "application/octet-stream")
