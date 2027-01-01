import tempfile, unittest
from pathlib import Path
from validate_profile import validate
class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/"sql").mkdir()
        for n in ("a.sql","b.sql"): (self.root/"sql"/n).write_text("SELECT 1;")
        self.p={"version":1,"environment":"REC","project":"pilot","directory":"sql","migrations":["a.sql"],"tests":["b.sql"]}
    def test_order(self): self.assertEqual([p.name for p in validate(self.p,self.root)],["a.sql","b.sql"])
    def test_prod(self):
        self.p["environment"]="PROD"
        with self.assertRaises(ValueError): validate(self.p,self.root)
    def test_traversal(self):
        self.p["tests"]=["../b.sql"]
        with self.assertRaises(ValueError): validate(self.p,self.root)
    def test_duplicate(self):
        self.p["tests"]=["a.sql"]
        with self.assertRaises(ValueError): validate(self.p,self.root)
    def test_symlink(self):
        (self.root/"sql"/"link.sql").symlink_to(self.root/"sql"/"b.sql")
        self.p["tests"]=["link.sql"]
        with self.assertRaises(ValueError): validate(self.p,self.root)
