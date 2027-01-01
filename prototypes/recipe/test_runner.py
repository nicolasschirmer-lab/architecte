import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from runner import run

class RunnerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        def git(*args):
            return subprocess.check_output(["git",*args],cwd=self.root,text=True)
        git("init","-q")
        git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","--allow-empty","-qm","fixture")
        self.commit=git("rev-parse","HEAD").strip()
    def execute(self, script, timeout=5):
        return run(self.root,"fixture",self.commit,"test",[sys.executable,"-c",script],timeout)
    def test_pass(self):
        e,log=self.execute("print('fixture')")
        self.assertEqual(e["status"],"PASS")
        self.assertEqual(e["exitCode"],0)
        self.assertIn(b"fixture",log)
    def test_fail(self):
        e,_=self.execute("raise SystemExit(3)")
        self.assertEqual((e["status"],e["exitCode"]),("FAIL",3))
    def test_timeout(self):
        e,_=self.execute("import time; time.sleep(5)",1)
        self.assertEqual(e["status"],"ERROR")
    def test_dirty(self):
        (self.root/"dirty").write_text("fixture")
        with self.assertRaises(ValueError): self.execute("pass")
    def test_wrong_commit(self):
        with self.assertRaises(ValueError):
            run(self.root,"fixture","0"*40,"test",[sys.executable,"-c","pass"])
    def test_invalid_timeout(self):
        with self.assertRaises(ValueError): self.execute("pass",0)
    def test_invalid_command(self):
        with self.assertRaises(ValueError):
            run(self.root,"fixture",self.commit,"test",[])
