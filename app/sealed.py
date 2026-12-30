"""Every column that holds data sealed under the master key, in one place - so key rotation can never forget one.
Rotation re-seals all of them; the old key is retired only when NONE still depends on it.
(Table/column names below are constants of this module - never user input - which is why the f-string SQL is safe.)"""
SEALED = [("doc_text", "text_enc", ("doc_id", "version")),
          ("users", "sign_priv_enc", ("id",)),
          ("doc_versions", "redact_secret_enc", ("id",)),
          ("webhooks", "secret_enc", ("id",)),
          ("users", "otp_secret", ("id",)),            # TOTP shared secrets are encrypted at rest (a leaked database must not leak 2FA seeds)
          ("users", "otp_pending", ("id",))]


def versions_in_use(db, ring) -> set:
    out = set()
    for table, col, _ in SEALED:
        for r in db.execute(f"SELECT {col} c FROM {table} WHERE {col} IS NOT NULL AND typeof({col})='blob'").fetchall():
            out.add(ring.sealed_with(bytes(r["c"])))
    return out


def reseal_all(db, ring) -> dict:
    counts = {}
    for table, col, keys in SEALED:
        n = 0
        for r in db.execute(f"SELECT {', '.join(keys)}, {col} c FROM {table} WHERE {col} IS NOT NULL AND typeof({col})='blob'").fetchall():
            where = " AND ".join(f"{k}=?" for k in keys)
            db.execute(f"UPDATE {table} SET {col}=? WHERE {where}", (ring.reseal(bytes(r["c"])), *[r[k] for k in keys]))
            n += 1
        counts[f"{table}.{col}"] = n
    return counts
