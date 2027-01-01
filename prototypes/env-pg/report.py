"""Generate an unsigned draft recipe PV; never grant qualification."""
import argparse, hashlib, json, pathlib, re
from datetime import datetime, timezone

def build(project, commit, image, scripts):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid commit")
    if not re.fullmatch(r"postgres@sha256:[0-9a-f]{64}", image):
        raise ValueError("invalid image")
    if not scripts:
        raise ValueError("empty campaign")
    return {"schema_version":"0.1","project":project,"environment":"REC",
            "created_at":datetime.now(timezone.utc).isoformat(),
            "commit":commit,"image":image,
            "scripts":[{"name":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),
                        "status":"NOT_RUN"} for p in scripts],
            "execution_verified":False,"independent_qualification":False,
            "verdict":"NO_GO","promotion_allowed":False}

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--project",required=True)
    p.add_argument("--commit",required=True)
    p.add_argument("--image",required=True)
    p.add_argument("scripts",nargs="+",type=pathlib.Path)
    a=p.parse_args()
    print(json.dumps(build(a.project,a.commit,a.image,a.scripts),indent=2))
