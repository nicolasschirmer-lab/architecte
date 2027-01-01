"""Bounded offline source screening; findings are reviews, not proven exploits."""
from __future__ import annotations
import argparse
import ast
import json
import re
import shutil
import subprocess
from pathlib import PurePosixPath
from .preflight import git, LIMIT, PATTERNS

MAX_FILES = 4000
MAX_BYTES = 48 * 1024 * 1024
MAX_COMMITS = 100
MAX_FINDINGS = 2000
MAX_TOTAL_FINDINGS = 8000

# Token shapes, not validity checks. Never output the literal matches.
SIGNATURES = PATTERNS + [
    ("SLACK_TOKEN_SHAPE",re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{15,200}\b")),
    ("OPENAI_TOKEN_SHAPE",re.compile(rb"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,250}\b")),
    ("STRIPE_SECRET_SHAPE",re.compile(rb"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,200}\b")),
    ("GOOGLE_KEY_SHAPE",re.compile(rb"\bAIza[A-Za-z0-9_-]{35}\b")),
    ("JWT_SHAPE",re.compile(rb"\beyJ[A-Za-z0-9_-]{8,500}\.[A-Za-z0-9_-]{8,1000}\.[A-Za-z0-9_-]{8,500}\b")),
    ("AUTH_BEARER_LITERAL",re.compile(rb"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/-]{24,300}(?:=*)")),
]
# Bound generic literal checks. Quoted credentials even in tests require human review;
# explicit examples, test values and placeholders are not silently exempted.
ASSIGNMENT = re.compile(rb"""(?ix)
    \b(?:password|passwd|passphrase|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|secret[_-]?key|authorization|token|secret)
    ["']?\s*(?:=|:)\s*["']([^"'\r\n]{4,300})["']
""")
URL_CREDENTIAL = re.compile(rb"(?i)\b(?:https?|postgres(?:ql)?|mysql|redis|amqps?)://[^\s/:@]{1,100}:[^\s/@]{3,200}@")
SECRET_FILE = re.compile(r"(?i)(?:^|/)(?:\.env(?:\.[^/]+)?|id_(?:rsa|ed25519)|credentials\.json|[^/]+\.(?:p12|pfx|key|pem))$")
JS_SUFFIXES = {".js",".mjs",".cjs"}
JS_RULES = [
    ("JS_DYNAMIC_EVAL",re.compile(r"(?<![\w$])eval\s*\(")),
    ("JS_FUNCTION_CONSTRUCTOR",re.compile(r"(?<![\w$])(?:new\s+)?Function\s*\(")),
    ("JS_HTML_SINK",re.compile(r"\.(?:innerHTML|outerHTML)\s*(?:\+?=)|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(")),
    ("JS_SHELL_EXEC_REVIEW",re.compile(r"\b(?:exec|execSync)\s*\(|\bshell\s*:\s*true\b")),
    ("JS_TLS_VERIFICATION_DISABLED",re.compile(r"\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]")),
]
ACTION = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*([^#\s]+)")
WORKFLOW_EXPR = re.compile(r"\$\{\{\s*github\.event\.(?:pull_request|issue|comment|head_commit)")
PY_UNSAFE = {"builtins.eval","builtins.exec","eval","exec","os.system","os.popen",
             "pickle.load","pickle.loads","cPickle.load","cPickle.loads","marshal.loads",
             "ssl._create_unverified_context","tempfile.mktemp"}
SUBPROC = {"subprocess.run","subprocess.call","subprocess.Popen","subprocess.check_call","subprocess.check_output"}

def masked_path(path):
    value=path.encode("utf-8",errors="backslashreplace")
    for _,pattern in SIGNATURES:
        value=pattern.sub(b"[REDACTED]",value)
    value=URL_CREDENTIAL.sub(b"[REDACTED]",value)
    value=ASSIGNMENT.sub(b"[REDACTED_ASSIGNMENT]",value)
    return value.decode("utf-8",errors="replace")

def observation(rule,path,line=None,severity="REVIEW"):
    result={"rule":rule,"path":masked_path(path),"severity":severity}
    if line is not None: result["line"]=line
    return result

def credentials(data,path):
    out=[]
    if SECRET_FILE.search(path) and not path.endswith((".env.example",".env.sample",".env.template")):
        out.append(observation("SENSITIVE_PATH_REVIEW",path))
    # Signature scanning over the whole blob also sees ASCII sequences inside binary assets.
    # This still cannot decode compressed or encrypted material.
    for rule,pattern in SIGNATURES + [("URL_EMBEDDED_CREDENTIAL",URL_CREDENTIAL),("CREDENTIAL_LITERAL_REVIEW",ASSIGNMENT)]:
        for m in pattern.finditer(data):
            out.append(observation(rule,path,data.count(b"\n",0,m.start())+1))
            if len(out)>=MAX_FINDINGS: return out,True
    return out,False

def dotted(node,aliases):
    if isinstance(node,ast.Name): return aliases.get(node.id,node.id)
    if isinstance(node,ast.Attribute):
        base=dotted(node.value,aliases)
        return base+"."+node.attr if base else None
    return None

def dynamic_expression(node):
    if isinstance(node,(ast.JoinedStr,ast.BinOp)): return True
    return isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr in {"format","format_map","join"}

def python_rules(text,path):
    try: tree=ast.parse(text,filename="<source>")
    except (SyntaxError,ValueError,RecursionError) as exc: return [],[observation("PYTHON_PARSE_ERROR",path,getattr(exc,"lineno",None))]
    aliases={}
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            for x in n.names: aliases[x.asname or x.name.split(".")[0]]=x.name if x.asname else x.name.split(".")[0]
        elif isinstance(n,ast.ImportFrom) and n.module and n.level==0:
            for x in n.names:
                if x.name!="*": aliases[x.asname or x.name]=n.module+"."+x.name
    out=[]
    for n in ast.walk(tree):
        if not isinstance(n,ast.Call): continue
        name=dotted(n.func,aliases) or ""
        if name in PY_UNSAFE: out.append(observation("PYTHON_UNSAFE_CALL_REVIEW",path,n.lineno))
        if name in SUBPROC:
            shell=next((x.value for x in n.keywords if x.arg=="shell"),None)
            if shell is not None and not (isinstance(shell,ast.Constant) and shell.value is False):
                out.append(observation("PYTHON_SUBPROCESS_SHELL",path,n.lineno))
        if name=="yaml.load":
            out.append(observation("PYTHON_YAML_LOADER_REVIEW",path,n.lineno))
        if name.startswith(("requests.","httpx.")):
            if any(x.arg=="verify" and isinstance(x.value,ast.Constant) and x.value.value is False for x in n.keywords):
                out.append(observation("PYTHON_TLS_VERIFICATION_DISABLED",path,n.lineno))
        if isinstance(n.func,ast.Attribute) and n.func.attr in {"execute","executemany","executescript"} and n.args and dynamic_expression(n.args[0]):
            out.append(observation("PYTHON_DYNAMIC_SQL_REVIEW",path,n.lineno))
    return out,[]

def js_rules(text,path,node):
    out=[];unscanned=[]
    for i,line in enumerate(text.splitlines(),1):
        for rule,pattern in JS_RULES:
            if pattern.search(line): out.append(observation(rule,path,i))
    if node is None:
        unscanned.append(observation("JS_SYNTAX_CHECK_UNAVAILABLE",path))
    else:
        mode="commonjs" if PurePosixPath(path).suffix==".cjs" else "module"
        try:
            # Syntax checker only: no import resolution and no execution.
            # Remove NODE_OPTIONS to prevent implicit preloaded code.
            result=subprocess.run([node,"--input-type="+mode,"--check","-"],input=text.encode("utf-8"),
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                                  env={},timeout=10,check=False)
            if result.returncode!=0: unscanned.append(observation("JS_SYNTAX_CHECK_FAILED",path))
        except (OSError,subprocess.TimeoutExpired):
            unscanned.append(observation("JS_SYNTAX_CHECK_UNAVAILABLE",path))
    return out,unscanned

def workflow_rules(text,path):
    out=[]
    for i,line in enumerate(text.splitlines(),1):
        m=ACTION.match(line)
        if m:
            action=m.group(1).strip("'\"")
            if not action.startswith(("./","docker://")) and not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[a-f0-9]{40}",action):
                out.append(observation("WORKFLOW_ACTION_NOT_SHA_PINNED",path,i))
            elif action.startswith("docker://") and "@sha256:" not in action:
                out.append(observation("WORKFLOW_CONTAINER_NOT_DIGEST_PINNED",path,i))
        if re.search(r"\bpull_request_target\b",line): out.append(observation("WORKFLOW_PRIVILEGED_EVENT_REVIEW",path,i))
        if re.search(r"\b(?:contents|actions|packages|pull-requests|id-token):\s*write\b|\bpermissions:\s*write-all",line):
            out.append(observation("WORKFLOW_WRITE_PERMISSION_REVIEW",path,i))
        if WORKFLOW_EXPR.search(line): out.append(observation("WORKFLOW_EVENT_INTERPOLATION_REVIEW",path,i))
    return out

def resolve_commits(repo,refs,history):
    heads=[git(repo,"rev-parse","--verify","--end-of-options",r+"^{commit}").decode().strip() for r in refs]
    if not history: return list(dict.fromkeys(heads)),["Selected snapshots only; not Git history"]
    shallow=git(repo,"rev-parse","--is-shallow-repository").decode().strip()=="true"
    history_commits=git(repo,"rev-list","--max-count="+str(MAX_COMMITS+1),*heads).decode().splitlines()
    limits=["Only ancestors reachable from selected refs; reflogs, other branches, objects outside reachable history and external stores excluded"]
    if shallow: limits.append("Shallow history: incomplete")
    if len(history_commits)>MAX_COMMITS: limits.append("History commit cap reached: incomplete")
    return history_commits[:MAX_COMMITS],limits

def scan(repo,refs,history=False):
    commits,history_limits=resolve_commits(repo,refs,history)
    node=shutil.which("node")
    # Cache source analysis by (blob, suffix/path), retaining separate source observations for each tree.
    cache={};trees={};total_bytes=0;total_entries=0;total_findings=0;truncated=any("incomplete" in x.lower() for x in history_limits)
    for commit in commits:
        tree=git(repo,"rev-parse",commit+"^{tree}").decode().strip()
        if tree in trees:
            trees[tree]["localCommits"].append(commit);continue
        row={"tree":tree,"localCommits":[commit],"trackedEntries":0,"regularBlobsScanned":0,"pythonFiles":0,"jsFiles":0,
             "workflowFiles":0,"findings":[],"unscanned":[]}
        trees[tree]=row
        for record in git(repo,"ls-tree","-r","-z",tree).split(b"\0"):
            if not record: continue
            row["trackedEntries"]+=1;total_entries+=1
            if total_entries>MAX_FILES:
                truncated=True;break
            meta,path_bytes=record.split(b"\t",1)
            mode,kind,oid=meta.decode().split();path=path_bytes.decode("utf-8",errors="backslashreplace")
            if mode not in ("100644","100755") or kind!="blob":
                row["unscanned"].append(observation("UNSUPPORTED_GIT_ENTRY",path));continue
            key=(oid,path)
            if key not in cache:
                size=int(git(repo,"cat-file","-s",oid))
                if size>LIMIT or total_bytes+size>MAX_BYTES:
                    row["unscanned"].append(observation("BYTE_LIMIT",path));truncated=True;continue
                data=git(repo,"cat-file","blob",oid);total_bytes+=len(data)
                hits,hit_cap=credentials(data,path);unknown=[];lang=None
                if hit_cap: truncated=True
                try:
                    text=data.decode("utf-8")
                    if b"\0" in data: raise ValueError("binary")
                except (UnicodeDecodeError,ValueError):
                    unknown.append(observation("BINARY_NO_TEXT_OR_AST_SCAN",path))
                else:
                    ext=PurePosixPath(path).suffix.lower()
                    if ext==".py":
                        lang="python";f,u=python_rules(text,path);hits+=f;unknown+=u
                    elif ext in JS_SUFFIXES:
                        lang="js";f,u=js_rules(text,path,node);hits+=f;unknown+=u
                    elif path.startswith(".github/workflows/") and ext in {".yml",".yaml"}:
                        lang="workflow";hits+=workflow_rules(text,path)
                if len(hits)>MAX_FINDINGS:
                    hits=hits[:MAX_FINDINGS];truncated=True
                cache[key]=(hits,unknown,lang)
            hits,unknown,lang=cache[key]
            row["regularBlobsScanned"]+=1
            if lang=="python": row["pythonFiles"]+=1
            if lang=="js": row["jsFiles"]+=1
            if lang=="workflow": row["workflowFiles"]+=1
            allowed=max(0,min(MAX_FINDINGS-len(row["findings"]),MAX_TOTAL_FINDINGS-total_findings))
            if len(hits)>allowed: truncated=True
            row["findings"].extend(hits[:allowed]);total_findings+=min(len(hits),allowed)
            row["unscanned"].extend(unknown)
        if total_entries>MAX_FILES: break
    return {"schema":"architecte-deep-scan-v1","scope":"BOUNDED_HISTORY" if history else "SELECTED_SNAPSHOTS",
            "status":"REVIEW_REQUIRED" if truncated or any(x["findings"] or x["unscanned"] for x in trees.values()) else "READY_FOR_FURTHER_CHECKS",
            "qualification":"NOT_GRANTED","truncated":truncated,"distinctBlobPathsRead":len(cache),"trees":list(trees.values()),
            "limits":history_limits+["Python AST import alias matching, no dataflow or call-graph; JS syntax only plus regex indicators, comments/strings may trigger, obfuscation may evade",
            "Workflow text heuristics, not YAML semantic validation; raw byte signatures and credential literals, not live validity or entropy certification",
            "No decompression of arbitrary assets, binary text coverage incomplete, no uncommitted content, no full SAST or complete secrets certification"]}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",required=True);p.add_argument("--ref",action="append");p.add_argument("--history",action="store_true")
    a=p.parse_args(argv)
    try: report=scan(a.repo,a.ref or ["HEAD"],a.history)
    except (OSError,ValueError,subprocess.CalledProcessError,RecursionError):
        print(json.dumps({"schema":"architecte-deep-scan-v1","status":"ERROR","qualification":"NOT_GRANTED"}));return 2
    print(json.dumps(report,ensure_ascii=True,sort_keys=True,indent=2))
    return 0 if report["status"]=="READY_FOR_FURTHER_CHECKS" else 1

if __name__=="__main__":
    raise SystemExit(main())
