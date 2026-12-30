"""Object-level access control: WHICH records a user may touch.

auth.can() answers "may this ROLE perform this KIND of action" (e.g. members may read documents). That alone is the classic
broken-access-control hole: any member could then read EVERY member's documents. The rules below add the missing question,
"is this record theirs (or explicitly shared with them)?":

  documents  - the owner; administrators (oversight); organisations only through an active, ledger-recorded consent
  cases      - administrators and the institutional roles (court, police, legal service) read every case by design; members and
               e-filing integrations see a case only if they created it or own a document / evidence item in it
  hearings   - follow the case
  evidence   - its creator, its current custodian (hand-over), administrators

All table aliases and clause text here are constants of this module, never user input; every value is a bound parameter."""

CASE_GLOBAL_ROLES = frozenset({"admin", "court", "police", "legal_service"})


def is_admin(u):
    return u["role"] == "admin"


def case_clause(u, alias="c"):
    if u["role"] in CASE_GLOBAL_ROLES:
        return "1=1", []
    return (f"({alias}.created_by=? OR EXISTS(SELECT 1 FROM documents d WHERE d.case_id={alias}.id AND d.owner_id=?) "
            f"OR EXISTS(SELECT 1 FROM evidence e WHERE e.case_id={alias}.id AND e.created_by=?))", [u["id"]] * 3)


def visible_case(db, u, cid):
    clause, args = case_clause(u)
    return db.execute(f"SELECT c.* FROM cases c WHERE c.id=? AND {clause}", [cid, *args]).fetchone()   # nosec B608


def can_edit_case(u, case):
    return is_admin(u) or case["created_by"] == u["id"]


def evidence_clause(u, alias="e"):
    if is_admin(u):
        return "1=1", []
    return f"({alias}.created_by=? OR {alias}.holder=?)", [u["id"], u["username"]]


def visible_evidence(db, u, eid):
    clause, args = evidence_clause(u)
    return db.execute(f"SELECT e.* FROM evidence e WHERE e.id=? AND {clause}", [eid, *args]).fetchone()   # nosec B608


def ownership_status(db, doc):
    """What the registry can honestly say about who owns a document: 'disputed' while a dispute is open, 'verified' once an
    administrator has checked the physical original and recorded it on the ledger, otherwise 'declared' (the uploader's own
    signed statement - software cannot prove a paper original exists)."""
    if db.execute("SELECT 1 FROM ownership_disputes WHERE doc_id=? AND status='Open'", (doc["id"],)).fetchone():
        return "disputed"
    return "verified" if doc["ownership_verified_by"] else "declared"


def owns_doc(u, doc):
    return doc["owner_id"] == u["id"]
