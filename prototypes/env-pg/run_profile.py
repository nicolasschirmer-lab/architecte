"""Prepare a validated recipe; execution requires explicit operator action."""
import argparse, json, pathlib, subprocess, re
from validate_profile import validate

def prepare(profile, root, commit):
    root=pathlib.Path(root).resolve(strict=True)
    if not re.fullmatch(r"[0-9a-f]{40}",commit):
        raise ValueError("invalid commit")
    def git(*args):
        return subprocess.check_output(["git","-C",str(root),*args],text=True).strip()
    if pathlib.Path(git("rev-parse","--show-toplevel")).resolve()!=root:
        raise ValueError("not checkout root")
    if git("rev-parse","HEAD")!=commit or git("status","--porcelain","--untracked-files=all"):
        raise ValueError("checkout mismatch or dirty")
    paths=validate(profile,root)
    for p in paths:
        subprocess.run(["git","-C",str(root),"ls-files","--error-unmatch","--",str(p.relative_to(root))],check=True,stdout=subprocess.DEVNULL)
    return paths

def main():
    p=argparse.ArgumentParser()
    p.add_argument("profile",type=pathlib.Path)
    p.add_argument("checkout",type=pathlib.Path)
    p.add_argument("commit")
    p.add_argument("--execute",action="store_true")
    a=p.parse_args()
    paths=prepare(json.loads(a.profile.read_text()),a.checkout,a.commit)
    if not a.execute:
        print(json.dumps({"status":"NOT_RUN","paths":[str(x) for x in paths],"verdict":"NO_GO"}))
        return
    runner=pathlib.Path(__file__).resolve().with_name("run-hardened.sh")
    subprocess.run(["sh",str(runner),*[str(x) for x in paths]],check=True)

if __name__=="__main__": main()
