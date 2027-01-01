"""Offline screening of a committed Git snapshot. Never a release verdict."""
import argparse
import json
import re
import subprocess
from pathlib import PurePosixPath

LIMIT = 2 * 1024 * 1024
PATTERNS = [
    ("PRIVATE_KEY_MARKER", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("GITHUB_TOKEN_SHAPE", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})\b")),
    ("AWS_ACCESS_KEY_SHAPE", re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
]
SAFE_BINARY = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2"}
DEP_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout

def redact_path(path):
    data = path.encode("utf-8", errors="backslashreplace")
    for _, pattern in PATTERNS:
        data = pattern.sub(b"[REDACTED]", data)
    return data.decode("utf-8", errors="replace")

def issue(code, path, line=None):
    item = {"code": code, "path": redact_path(path)}
    if line is not None:
        item["line"] = line
    return item

def screen(repo, ref="HEAD"):
    # Resolve once: later operations refer only to immutable objects.
    commit = git(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    tree = git(repo, "rev-parse", "--verify", commit + "^{tree}").decode().strip()
    findings, skipped, manifests, locks = [], [], {}, {}
    count = 0
    for entry in git(repo, "ls-tree", "-r", "-z", tree).split(b"\0"):
        if not entry:
            continue
        meta, raw_path = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        path = raw_path.decode("utf-8", errors="backslashreplace")
        p = PurePosixPath(path)
        if mode not in ("100644", "100755") or kind != "blob":
            findings.append(issue("UNSUPPORTED_GIT_ENTRY", path))
            continue
        count += 1
        if (p.name == ".env" or
            (p.name.startswith(".env.") and p.name not in (".env.example", ".env.sample", ".env.template")) or
            p.suffix.lower() in (".p12", ".pfx", ".key") or
            p.name in ("id_rsa", "id_ed25519", "credentials.json")):
            findings.append(issue("SENSITIVE_FILENAME_REVIEW", path))
        if int(git(repo, "cat-file", "-s", oid)) > LIMIT:
            skipped.append(issue("OVERSIZE", path))
            continue
        raw = git(repo, "cat-file", "blob", oid)
        try:
            raw.decode("utf-8")
            if b"\0" in raw:
                raise ValueError("binary")
        except (UnicodeDecodeError, ValueError):
            skipped.append(issue("BINARY_ASSET_NOT_SCANNED" if p.suffix.lower() in SAFE_BINARY
                                 else "UNKNOWN_BINARY_NOT_SCANNED", path))
            continue
        for line_num, line in enumerate(raw.splitlines(), 1):
            for code, pattern in PATTERNS:
                if pattern.search(line):
                    findings.append(issue(code, path, line_num))
        if p.name in ("package.json", "package-lock.json"):
            try:
                obj = json.loads(raw)
                if not isinstance(obj, dict):
                    raise ValueError("not object")
                (manifests if p.name == "package.json" else locks)[str(p.parent)] = obj
            except (ValueError, UnicodeDecodeError):
                findings.append(issue("INVALID_NPM_JSON", path))
    inventory = []
    for directory, manifest in sorted(manifests.items()):
        lock = locks.get(directory)
        label = str(PurePosixPath(directory) / "package.json")
        deps = {}
        valid = True
        for key in DEP_KEYS:
            value = manifest.get(key, {})
            if not isinstance(value, dict) or any(not isinstance(v, str) for v in value.values()):
                valid = False
                continue
            deps[key] = value
        if not valid:
            findings.append(issue("INVALID_DEPENDENCY_DECLARATION", label))
            continue
        if manifest.get("workspaces"):
            findings.append(issue("WORKSPACE_MANUAL_REVIEW", label))
        if lock is None:
            if any(deps.values()):
                findings.append(issue("NPM_LOCK_MISSING", label))
            inventory.append({"manifest": redact_path(label), "lock": "absent", "components": []})
            continue
        packages = lock.get("packages")
        if lock.get("lockfileVersion") not in (2, 3) or not isinstance(packages, dict) or not isinstance(packages.get(""), dict):
            findings.append(issue("NPM_LOCK_UNSUPPORTED", label))
            continue
        root = packages[""]
        for key, value in deps.items():
            if root.get(key, {}) != value:
                findings.append(issue("NPM_LOCK_DECLARATION_MISMATCH", label))
                break
        components = []
        for loc, entry in sorted(packages.items()):
            if loc == "":
                continue
            if (not isinstance(entry, dict) or not isinstance(entry.get("version"), str) or
                not loc.startswith("node_modules/") or entry.get("link")):
                findings.append(issue("NPM_COMPONENT_MANUAL_REVIEW", label))
                continue
            # Do not publish registry URLs or dependency specifications.
            version = entry["version"]
            if (not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?", version)
                or redact_path(version) != version or redact_path(loc) != loc):
                findings.append(issue("NPM_COMPONENT_MANUAL_REVIEW", label))
                continue
            components.append({"location": loc, "version": version})
        inventory.append({"manifest": redact_path(label), "lock": "v" + str(lock["lockfileVersion"]),
                          "components": components})
    for directory in sorted(locks.keys() - manifests.keys()):
        findings.append(issue("NPM_LOCK_WITHOUT_MANIFEST", str(PurePosixPath(directory) / "package-lock.json")))
    # Even permitted binary assets and non-npm ecosystems are explicitly outside coverage.
    review_needed = bool(findings or skipped)
    return {"schema": "architecte-preflight-v1", "commit": commit, "tree": tree,
            "tracked_regular_files": count, "findings": findings, "unscanned": skipped,
            "npm_inventory": inventory,
            "status": "REVIEW_REQUIRED" if review_needed else "READY_FOR_FURTHER_CHECKS",
            "limits": ["heuristic secrets only; committed snapshot only, no history",
                       "npm manifest/lock inventory only; not a qualified SBOM or CVE scan",
                       "no SAST, no runtime, no other ecosystem verification, no release authorization"]}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--ref", default="HEAD")
    args = parser.parse_args()
    try:
        report = screen(args.repo, args.ref)
    except (subprocess.CalledProcessError, ValueError, OSError):
        # Do not echo commands, stderr or arbitrary input in error reports.
        print(json.dumps({"schema": "architecte-preflight-v1", "status": "ERROR"}))
        return 2
    print(json.dumps(report, ensure_ascii=True, indent=2, sort_keys=True))
    return 1 if report["status"] == "REVIEW_REQUIRED" else 0

if __name__ == "__main__":
    raise SystemExit(main())
