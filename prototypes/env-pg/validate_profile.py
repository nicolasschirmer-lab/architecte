"""Offline profile validator; emits ordered paths, never executes SQL."""
import json, pathlib, re, sys

def validate(profile, root):
    if profile.get("version") != 1 or profile.get("environment") != "REC":
        raise ValueError("unsupported profile")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", profile.get("project","")):
        raise ValueError("invalid project")
    root=pathlib.Path(root).resolve(strict=True)
    directory=profile["directory"]
    if not isinstance(directory,str) or not re.fullmatch(r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*",directory):
        raise ValueError("invalid directory")
    base=root/directory
    if base.resolve(strict=True)!=base or not base.is_dir():
        raise ValueError("unsafe directory")
    paths=[]
    for group in ("migrations","tests"):
        entries=profile[group]
        if not isinstance(entries,list) or not entries:
            raise ValueError("empty or invalid group")
        for name in entries:
            if not isinstance(name,str) or not re.fullmatch(r"[a-zA-Z0-9_-]+[.]sql",name):
                raise ValueError("invalid SQL filename")
            p=base/name
            if p.resolve(strict=True)!=p or not p.is_file() or p in paths:
                raise ValueError("unsafe or duplicate file")
            paths.append(p)
    return paths

if __name__=="__main__":
    profile=json.loads(pathlib.Path(sys.argv[1]).read_text())
    print(json.dumps([str(p) for p in validate(profile,sys.argv[2])]))
