"""Offline rollback planner. Never executes Docker or authorizes production."""
import re

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
def plan(current, previous, evidence, environment):
    if environment not in {"DEV", "INT", "REC", "PREPROD"}:
        raise ValueError("production or unknown environment prohibited")
    if not all(isinstance(d,str) and DIGEST.fullmatch(d) for d in (current,previous)) or current == previous:
        raise ValueError("invalid or identical digests")
    if evidence.get("qualified_digest") != previous:
        raise ValueError("qualification does not match rollback target")
    for key in ("qualification_verified", "schema_compatible", "backup_verified", "rollback_authorized"):
        if evidence.get(key) is not True:
            raise ValueError("missing evidence: "+key)
    return {"action":"propose_rollback","environment":environment,"from":current,"to":previous,"execute":False}
