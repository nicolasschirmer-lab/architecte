"""Offline evidence collector; no command execution or qualification."""
import hashlib
from pathlib import Path

def collect(root, project, commit, campaign, paths):
    root = Path(root).resolve(strict=True)
    if len(commit)!=40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValueError("invalid commit")
    if not project or not campaign:
        raise ValueError("missing identity")
    artifacts=[]
    seen=set()
    for name in paths:
        p=(root/name).resolve(strict=True)
        if not p.is_relative_to(root) or not p.is_file():
            raise ValueError("invalid artifact")
        rel=p.relative_to(root).as_posix()
        if rel in seen:
            raise ValueError("duplicate artifact")
        seen.add(rel)
        with p.open("rb") as f:
            digest=hashlib.file_digest(f,"sha256").hexdigest()
        artifacts.append({"path":rel,"sha256":digest})
    return {"project":project,"commit":commit,"campaign":campaign,"status":"NOT_RUN","artifacts":artifacts}
