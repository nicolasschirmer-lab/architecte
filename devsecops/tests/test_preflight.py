import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from devsecops.preflight import screen, LIMIT

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Synthetic tests")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.DEVNULL).decode().strip()

    def write(self, name, value):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(value if isinstance(value, bytes) else value.encode())

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "Fixture")
        return self.git("rev-parse", "HEAD")

    def report(self, ref="HEAD"):
        return screen(str(self.root), ref)

    def test_committed_snapshot_not_dirty_files(self):
        self.write("README.md", "safe")
        sha = self.commit()
        self.write(".env", "not committed")
        r = self.report()
        self.assertEqual(r["commit"], sha)
        self.assertEqual(r["status"], "READY_FOR_FURTHER_CHECKS")

    def test_secrets_and_no_value_in_report(self):
        value = "gh" + "p_" + "Z" * 36
        self.write("a.txt", "key=" + value)
        self.commit()
        r = self.report()
        self.assertEqual(r["status"], "REVIEW_REQUIRED")
        self.assertEqual(r["findings"][0], {"code": "GITHUB_TOKEN_SHAPE", "path": "a.txt", "line": 1})
        self.assertNotIn(value, json.dumps(r))

    def test_sensitive_path(self):
        self.write(".env.local", "a=example")
        self.commit()
        self.assertIn("SENSITIVE_FILENAME_REVIEW", [x["code"] for x in self.report()["findings"]])

    def test_environment_example_allowed(self):
        self.write(".env.example", "a=placeholder")
        self.commit()
        self.assertEqual(self.report()["status"], "READY_FOR_FURTHER_CHECKS")

    def test_binary_and_oversize_explicit(self):
        self.write("logo.png", b"\x00\xff")
        self.write("large.txt", b"x" * (LIMIT + 1))
        self.commit()
        r = self.report()
        self.assertEqual(r["status"], "REVIEW_REQUIRED")
        self.assertEqual({x["code"] for x in r["unscanned"]}, {"BINARY_ASSET_NOT_SCANNED", "OVERSIZE"})

    def test_symbolic_link_not_followed(self):
        (self.root / "link").symlink_to("/etc/passwd")
        self.commit()
        self.assertEqual(self.report()["findings"][0]["code"], "UNSUPPORTED_GIT_ENTRY")

    def test_no_lock_declared_dependency(self):
        self.write("package.json", '{"dependencies":{"pkg":"1.0.0"}}')
        self.commit()
        self.assertEqual(self.report()["findings"][0]["code"], "NPM_LOCK_MISSING")

    def test_lock_inventory_and_no_registry_url(self):
        self.write("package.json", '{"dependencies":{"pkg":"1.0.0"}}')
        self.write("package-lock.json", json.dumps({"lockfileVersion":3,"packages":{"":{"dependencies":{"pkg":"1.0.0"}},"node_modules/pkg":{"version":"1.0.0","resolved":"https://example.invalid/private"}}}))
        self.commit()
        r = self.report()
        self.assertEqual(r["status"], "READY_FOR_FURTHER_CHECKS")
        self.assertEqual(r["npm_inventory"][0]["components"], [{"location":"node_modules/pkg","version":"1.0.0"}])
        self.assertNotIn("example.invalid", json.dumps(r))

    def test_mismatch_and_workspace(self):
        self.write("package.json", '{"workspaces":["sub"],"dependencies":{"pkg":"2"}}')
        self.write("package-lock.json", '{"lockfileVersion":3,"packages":{"":{"dependencies":{"pkg":"1"}}}}')
        self.commit()
        self.assertEqual({x["code"] for x in self.report()["findings"]}, {"WORKSPACE_MANUAL_REVIEW","NPM_LOCK_DECLARATION_MISMATCH"})

    def test_invalid_syntax(self):
        self.write("package.json", "{")
        self.commit()
        self.assertEqual(self.report()["findings"][0]["code"], "INVALID_NPM_JSON")

    def test_pinned_old_commit(self):
        self.write("a.txt", "safe")
        first = self.commit()
        self.write(".env", "new")
        self.commit()
        self.assertEqual(self.report(first)["status"], "READY_FOR_FURTHER_CHECKS")
        self.assertEqual(self.report()["status"], "REVIEW_REQUIRED")

    def test_secret_filename_redacted_when_reported(self):
        token = "gh" + "p_" + "Z" * 36
        self.write(token + ".key", "synthetic")
        self.commit()
        self.assertNotIn(token, json.dumps(self.report()))

    def test_cli_exit_codes(self):
        script = str(Path(__file__).resolve().parents[1] / "preflight.py")
        self.write("README.md", "safe")
        self.commit()
        call = lambda *more: subprocess.run(["python3", script, "--repo", str(self.root), *more], capture_output=True)
        self.assertEqual(call().returncode, 0)
        self.write(".env", "synthetic")
        self.commit()
        self.assertEqual(call().returncode, 1)
        error = call("--ref", "nonexistent")
        self.assertEqual(error.returncode, 2)
        self.assertEqual(json.loads(error.stdout)["status"], "ERROR")

    def test_invalid_ref_command_has_error(self):
        self.write("README.md", "safe")
        self.commit()
        with self.assertRaises(subprocess.CalledProcessError):
            self.report("--not-a-ref")

if __name__ == "__main__":
    unittest.main()
