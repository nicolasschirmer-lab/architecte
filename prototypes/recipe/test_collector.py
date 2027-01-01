import hashlib
import tempfile
import unittest
from pathlib import Path
from collector import collect

class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/"log.txt").write_bytes(b"fixture")
    def run_collect(self, paths, commit="a"*40):
        return collect(self.root,"citadel",commit,"recipe",paths)
    def test_digest(self):
        result=self.run_collect(["log.txt"])
        self.assertEqual(result["artifacts"][0]["sha256"],hashlib.sha256(b"fixture").hexdigest())
    def test_no_execution_claim(self):
        self.assertEqual(self.run_collect(["log.txt"])["status"],"NOT_RUN")
    def test_invalid_commit(self):
        with self.assertRaises(ValueError): self.run_collect([], "bad")
    def test_duplicate(self):
        with self.assertRaises(ValueError): self.run_collect(["log.txt","./log.txt"])
    def test_missing(self):
        with self.assertRaises(FileNotFoundError): self.run_collect(["missing"])
    def test_directory(self):
        with self.assertRaises(ValueError): self.run_collect(["."])
    def test_external_path(self):
        with tempfile.TemporaryDirectory() as outside:
            p=Path(outside)/"external.txt"
            p.write_text("fixture")
            with self.assertRaises(ValueError): self.run_collect([str(p)])
    def test_external_symlink(self):
        with tempfile.TemporaryDirectory() as outside:
            p=Path(outside)/"external.txt"
            p.write_text("fixture")
            (self.root/"link").symlink_to(p)
            with self.assertRaises(ValueError): self.run_collect(["link"])

if __name__=="__main__":
    unittest.main()
