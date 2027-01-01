"""Trusted local operator only. Not a remote execution API or sandbox."""
import subprocess
import sys
import tempfile
from pathlib import Path
from collector import collect

def run(root, project, commit, campaign, argv, timeout=60):
    root=Path(root).resolve(strict=True)
    if not isinstance(argv,list) or not argv or not all(isinstance(x,str) and x for x in argv):
        raise ValueError("invalid command")
    if type(timeout) is not int or not 1<=timeout<=600:
        raise ValueError("invalid timeout")
    actual=subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip()
    if actual!=commit or subprocess.check_output(["git","status","--porcelain"],cwd=root):
        raise ValueError("checkout mismatch or dirty tree")
    with tempfile.TemporaryDirectory(prefix="recipe-") as directory:
        log=Path(directory)/"execution.log"
        with log.open("wb") as stream:
            try:
                result=subprocess.run(argv,cwd=root,stdout=stream,stderr=subprocess.STDOUT,timeout=timeout,shell=False)
                code=result.returncode
                status="PASS" if code==0 else "FAIL"
            except (OSError,subprocess.TimeoutExpired):
                stream.write(b"\nRunner error or timeout\n")
                code=-1
                status="ERROR"
        evidence=collect(directory,project,commit,campaign,["execution.log"])
        evidence.update(status=status,runtime=sys.version.split()[0],command=argv,exitCode=code)
        return evidence,log.read_bytes()
