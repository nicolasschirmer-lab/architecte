"""Bounded deduplicated review of all trees reachable from one selected Git commit.

Does not follow links, check out historical code, run candidate code, export raw paths,
validate credentials against providers or claim a release verdict.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import PurePosixPath
import re
import shutil
import subprocess

from . import deep_scan as rules

CAPS = {
    "commits": 4096,
    "treeEntries": 1_000_000,
    "uniqueContexts": 30_000,
    "blobBytes": 8 * 1024 * 1024,
    "totalBytes": 256 * 1024 * 1024,
    "detailRows": 10_000,
}
LIMITS = [
    "Only trees reachable from the selected commit, not all refs, reflogs, dangling objects, external stores, LFS contents or submodules.",
    "Regular blobs are scanned once for raw signatures per path context; no archive expansion, decryption or live credential validation.",
    "Python AST and JavaScript syntax/heuristics, workflow text checks; no complete SAST, semantic dataflow or call-graph coverage.",
    "Binary blobs get raw byte screening only. Symlink bytes are screened but never followed; no syntax coverage for symlinks.",
    "Reports contain object IDs, path fingerprints, line numbers and rule labels; no raw paths, snippets or secret values.",
]

class ScanError(Exception):
    pass

def git(repo, *args, timeout=30):
    p = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
    )
    if p.returncode:
        raise ScanError("GIT_OPERATION_FAILED")
    return p.stdout

def path_id(raw):
    return hashlib.sha256(raw).hexdigest()

def validate_oid(value, width):
    if not re.fullmatch(r"[a-f0-9]{%s}" % width, value):
        raise ScanError("INVALID_OBJECT_ID")
    return value

def scan(repo, ref="HEAD", caps=None):
    cap = CAPS.copy()
    if caps:
        for k, v in caps.items():
            if k not in cap or type(v) is not int or v < 1 or v > cap[k]:
                raise ScanError("INVALID_CAP")
            cap[k] = v

    alg = git(repo, "rev-parse", "--show-object-format").decode().strip()
    if alg not in ("sha1", "sha256"):
        raise ScanError("UNSUPPORTED_OBJECT_FORMAT")
    width = 40 if alg == "sha1" else 64
    commit = validate_oid(git(repo, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}").decode().strip(), width)
    head_tree = validate_oid(git(repo, "rev-parse", commit+"^{tree}").decode().strip(), width)
    shallow = git(repo,"rev-parse","--is-shallow-repository").decode().strip()
    if shallow not in ("true", "false"):
        raise ScanError("UNKNOWN_REPOSITORY_DEPTH")
    reachable = int(git(repo,"rev-list","--count",commit))
    incomplete = set()
    if shallow == "true":
        incomplete.add("SHALLOW_HISTORY")
    if reachable > cap["commits"]:
        incomplete.add("COMMIT_CAP")
    log = git(repo,"log","--topo-order","--format=%H %T","--max-count="+str(cap["commits"]),commit).decode().splitlines()
    trees = {}
    seen_commits = set()
    for row in log:
        cols = row.split()
        if len(cols) != 2:
            raise ScanError("BAD_COMMIT_TREE_ROW")
        c,t=(validate_oid(s,width) for s in cols)
        if c in seen_commits:
            raise ScanError("DUPLICATE_COMMIT")
        seen_commits.add(c)
        trees.setdefault(t,c)
    if not incomplete and len(seen_commits)!=reachable:
        raise ScanError("COMMIT_COUNT_MISMATCH")
    if head_tree not in trees or commit not in seen_commits:
        raise ScanError("HEAD_NOT_ENUMERATED")

    # Map each (object, path, mode) to a witness commit and whether it exists at HEAD.
    contexts = {}
    entries = 0
    enumerated_trees = 0
    for tree,witness in trees.items():
        complete_tree = True
        raw_tree = git(repo,"ls-tree","-r","-z","-l",tree)
        for record in raw_tree.split(b"\0"):
            if not record:
                continue
            if entries >= cap["treeEntries"]:
                incomplete.add("TREE_ENTRY_CAP");complete_tree=False;break
            entries += 1
            if b"\t" not in record:
                raise ScanError("MALFORMED_TREE_ENTRY")
            meta,path = record.split(b"\t",1)
            parts=meta.decode("ascii").split()
            if len(parts)!=4 or not path:
                raise ScanError("MALFORMED_TREE_ENTRY")
            mode,kind,oid,size=parts
            validate_oid(oid,width)
            if kind not in ("blob","commit"):
                raise ScanError("UNSUPPORTED_TREE_KIND")
            if kind=="blob" and (not size.isdigit() or mode not in ("100644","100755","120000")):
                raise ScanError("MALFORMED_BLOB_ENTRY")
            if kind=="commit" and (mode!="160000" or size!="-"):
                raise ScanError("MALFORMED_SUBMODULE_ENTRY")
            key=(oid,path,mode)
            if key not in contexts:
                if len(contexts)>=cap["uniqueContexts"]:
                    incomplete.add("CONTEXT_CAP");complete_tree=False;break
                contexts[key]={"oid":oid,"path":path,"mode":mode,"kind":kind,
                               "size":int(size) if kind=="blob" else None,
                               "witness":witness,"current":tree==head_tree}
            elif tree==head_tree:
                contexts[key]["current"]=True
        if not complete_tree:
            break
        enumerated_trees+=1

    groups=defaultdict(list)
    for context in contexts.values():
        groups[context["oid"]].append(context)
    counts=Counter()
    current=Counter()
    unknown=Counter()
    current_unknown=Counter()
    detail=[]
    detail_truncated=False
    scanned_blobs=0
    scanned_contexts=0
    bytes_read=0
    node=shutil.which("node")
    language=Counter()

    def observation(kind,rule,ctx,line=None):
        nonlocal detail_truncated
        target=counts if kind=="finding" else unknown
        target[rule]+=1
        if ctx["current"]:
            (current if kind=="finding" else current_unknown)[rule]+=1
        if len(detail)<cap["detailRows"]:
            row={"kind":kind,"rule":rule,"object":ctx["oid"],
                 "pathSha256":path_id(ctx["path"]),"witnessCommit":ctx["witness"],
                 "current":ctx["current"],"mode":ctx["mode"]}
            if isinstance(line,int):
                row["line"]=line
            detail.append(row)
        else:
            detail_truncated=True

    for oid,rows in groups.items():
        if rows[0]["kind"]=="commit":
            for ctx in rows:
                observation("unscanned","SUBMODULE_NOT_TRAVERSED",ctx)
            continue
        size=rows[0]["size"]
        if any(c["kind"]!="blob" or c["size"]!=size for c in rows):
            raise ScanError("INCONSISTENT_OBJECT_METADATA")
        if size>cap["blobBytes"] or bytes_read+size>cap["totalBytes"]:
            incomplete.add("BLOB_BYTE_CAP")
            for ctx in rows:
                observation("unscanned","BYTE_LIMIT",ctx)
            continue
        raw=git(repo,"cat-file","blob",oid)
        actual=hashlib.new(alg,b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
        if actual!=oid or len(raw)!=size:
            raise ScanError("BLOB_INTEGRITY_MISMATCH")
        scanned_blobs+=1
        bytes_read+=size
        for ctx in rows:
            scanned_contexts+=1
            path=ctx["path"].decode("utf-8",errors="backslashreplace")
            found,limit=rules.credentials(raw,path)
            if limit:
                incomplete.add("FINDING_CAP")
            for f in found:
                observation("finding",f["rule"],ctx,f.get("line"))
            if ctx["mode"]=="120000":
                observation("unscanned","SYMLINK_NO_AST",ctx);continue
            if raw.startswith(b"version https://git-lfs.github.com/spec/v1\n"):
                observation("unscanned","LFS_POINTER_EXTERNAL_CONTENT",ctx);continue
            try:
                text=raw.decode("utf-8")
                if b"\0" in raw:
                    raise ValueError("binary")
            except (UnicodeDecodeError,ValueError):
                observation("unscanned","BINARY_NO_TEXT_OR_AST_SCAN",ctx);continue
            suffix=PurePosixPath(path).suffix.lower()
            if suffix==".py":
                language["python"]+=1
                hits,unscanned=rules.python_rules(text,path)
            elif suffix in rules.JS_SUFFIXES:
                language["javascript"]+=1
                hits,unscanned=rules.js_rules(text,path,node)
            elif path.startswith(".github/workflows/") and suffix in {".yml",".yaml"}:
                language["workflow"]+=1
                hits,unscanned=rules.workflow_rules(text,path),[]
            elif suffix in {".ts",".tsx",".jsx",".html",".htm",".sh",".bash",".java",".go",".rb",".php",".sql",".ps1",".cs",".rs",".c",".cpp",".kt",".swift",".vue"}:
                language["otherSource"]+=1
                observation("unscanned","NO_LANGUAGE_STATIC_RULESET",ctx);continue
            else:
                language["textRawOnly"]+=1
                continue
            if len(hits)>rules.MAX_FINDINGS:
                incomplete.add("FINDING_CAP");hits=hits[:rules.MAX_FINDINGS]
            for f in hits:
                observation("finding",f["rule"],ctx,f.get("line"))
            for f in unscanned:
                observation("unscanned",f["rule"],ctx,f.get("line"))

    if enumerated_trees!=len(trees):
        incomplete.add("TREE_ENUMERATION_INCOMPLETE")
    blob_count=sum(rows[0]["kind"]=="blob" for rows in groups.values())
    if scanned_blobs!=blob_count:
        incomplete.add("BLOB_SCAN_INCOMPLETE")
    historic_only=counts-current
    return {
        "schema":"architecte-history-object-review-v1","candidateCommit":commit,"candidateTree":head_tree,
        "status":"REVIEW_REQUIRED" if incomplete or counts or unknown or detail_truncated else "READY_FOR_FURTHER_CHECKS",
        "qualification":"NOT_GRANTED","mergeAuthorization":"NOT_GRANTED","deploymentAuthorization":"NOT_GRANTED",
        "completeReachableTreeEnumeration":not any(x in incomplete for x in ("SHALLOW_HISTORY","COMMIT_CAP","TREE_ENTRY_CAP","CONTEXT_CAP","TREE_ENUMERATION_INCOMPLETE")),
        "completeEnumeratedBlobByteScan":scanned_blobs==blob_count and not incomplete,
        "reachableCommits":reachable,"commitsEnumerated":len(seen_commits),"uniqueTrees":len(trees),
        "treesEnumerated":enumerated_trees,"treeEntriesEnumerated":entries,"uniqueObjectPathModeContexts":len(contexts),
        "uniqueBlobObjects":blob_count,"uniqueBlobObjectsScanned":scanned_blobs,"contextsScanned":scanned_contexts,
        "uniqueBlobBytesScanned":bytes_read,"languageContexts":dict(language),
        "findingCounts":dict(counts),"currentFindingCounts":dict(current),"historicalOnlyFindingCounts":dict(historic_only),
        "unscannedCounts":dict(unknown),"currentUnscannedCounts":dict(current_unknown),
        "incompleteReasons":sorted(incomplete),"detailTruncated":detail_truncated,"caps":cap,
        "details":detail,"limits":LIMITS,
    }

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo",required=True)
    parser.add_argument("--ref",default="HEAD")
    args=parser.parse_args(argv)
    try:
        report=scan(args.repo,args.ref)
    except (ScanError,OSError,UnicodeError,ValueError,subprocess.TimeoutExpired):
        print(json.dumps({"schema":"architecte-history-object-review-v1","status":"ERROR","qualification":"NOT_GRANTED"}))
        return 2
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if report["status"]=="READY_FOR_FURTHER_CHECKS" else 1

if __name__=="__main__":
    raise SystemExit(main())
