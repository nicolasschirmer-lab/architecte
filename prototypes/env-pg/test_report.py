import unittest, tempfile
from pathlib import Path
from report import build
class ReportTests(unittest.TestCase):
    def test_draft_never_qualifies(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"test.sql"; p.write_text("SELECT 1;")
            r=build("pilot","a"*40,"postgres@sha256:"+"b"*64,[p])
            self.assertEqual(r["verdict"],"NO_GO")
            self.assertFalse(r["promotion_allowed"])
            self.assertEqual(r["scripts"][0]["status"],"NOT_RUN")
    def test_invalid_commit(self):
        with self.assertRaises(ValueError): build("pilot","main","postgres@sha256:"+"b"*64,[])
    def test_empty_campaign(self):
        with self.assertRaises(ValueError): build("pilot","a"*40,"postgres@sha256:"+"b"*64,[])
if __name__=="__main__": unittest.main()
