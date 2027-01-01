"""Local disposable SQLite backup/restore proof; no production access."""
import hashlib
import json
import sqlite3
import tempfile
from pathlib import Path

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

with tempfile.TemporaryDirectory(prefix="env05-") as directory:
    root = Path(directory)
    source, backup, restored = [root / n for n in ("source.db", "backup.db", "restored.db")]
    with sqlite3.connect(source) as db:
        db.execute("CREATE TABLE transactions (id INTEGER PRIMARY KEY, amount INTEGER)")
        db.execute("INSERT INTO transactions VALUES (1, 100)")
    with sqlite3.connect(source) as db, sqlite3.connect(backup) as target:
        db.backup(target)
    expected = digest(backup)
    with sqlite3.connect(source) as db:
        db.execute("INSERT INTO transactions VALUES (2, 200)")
    with sqlite3.connect(backup) as db, sqlite3.connect(restored) as target:
        db.backup(target)
    with sqlite3.connect(restored) as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT * FROM transactions").fetchall() == [(1, 100)]
    with sqlite3.connect(source) as db:
        assert db.execute("SELECT COUNT(*) FROM transactions").fetchone() == (2,)
    assert digest(backup) == expected
    print(json.dumps({"scenario":"isolated_restore","status":"PASS","backup_sha256":expected,"source_preserved":True,"synthetic_data":True}))
