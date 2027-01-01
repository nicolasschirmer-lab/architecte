import unittest
import json
from report import report, render_json, render_html

class ReportTests(unittest.TestCase):
    def fixture(self):
        return {"project":"fixture","commit":"a"*40,"campaign":"test","status":"NOT_RUN","artifacts":[]}
    def test_not_run(self):
        self.assertEqual(report(self.fixture())["execution_status"],"NOT_RUN")
    def test_pass_never_qualifies(self):
        e=self.fixture()
        e.update(status="PASS",exitCode=0,artifacts=[{"path":"log","sha256":"a"*64}])
        self.assertEqual(report(e)["qualification"],"NO_GO")
    def test_pass_without_evidence(self):
        with self.assertRaises(ValueError): report(dict(self.fixture(),status="PASS",exitCode=0))
    def test_pass_nonzero(self):
        with self.assertRaises(ValueError): report(dict(self.fixture(),status="PASS",exitCode=1,artifacts=[{"path":"log","sha256":"a"*64}]))
    def test_invalid_status(self):
        with self.assertRaises(ValueError): report(dict(self.fixture(),status="GO"))
    def test_json(self):
        pv=report(self.fixture())
        self.assertEqual(json.loads(render_json(pv)),pv)
    def test_html_escape(self):
        pv=report(dict(self.fixture(),project="<script>alert(1)</script>"))
        self.assertNotIn("<script>",render_html(pv))
        self.assertIn("&lt;script&gt;",render_html(pv))
