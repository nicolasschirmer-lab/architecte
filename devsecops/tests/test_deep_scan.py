import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from devsecops.deep_scan import (
    credentials, python_rules, js_rules, workflow_rules, scan,
    resolve_commits, observation, MAX_FINDINGS
)

def codes(items):
    return {i["rule"] for i in items}

class RuleTests(unittest.TestCase):
    def test_generic_literal_masked(self):
        secret="synthetic"+"Password123"
        hits,cap=credentials(("client_secret = '"+secret+"'").encode(),"app.py")
        self.assertIn("CREDENTIAL_LITERAL_REVIEW",codes(hits))
        self.assertNotIn(secret,json.dumps(hits));self.assertFalse(cap)

    def test_signatures_and_safe_report(self):
        fixtures=[
            ("GITHUB_TOKEN_SHAPE","gh"+"p_"+"A"*36),
            ("AWS_ACCESS_KEY_SHAPE","AK"+"IA"+"A"*16),
            ("SLACK_TOKEN_SHAPE","xox"+"b-"+"X"*20),
            ("OPENAI_TOKEN_SHAPE","sk-"+"proj-"+"Z"*30),
            ("STRIPE_SECRET_SHAPE","sk_"+"live_"+"S"*20),
            ("GOOGLE_KEY_SHAPE","AI"+"za"+"G"*35),
            ("JWT_SHAPE","eyJ"+"A"*10+"."+"B"*10+"."+"C"*10),
            ("AUTH_BEARER_LITERAL","Bearer "+"B"*32)
        ]
        for rule,value in fixtures:
            with self.subTest(rule=rule):
                hits,_=credentials(value.encode(),"source.txt")
                self.assertIn(rule,codes(hits));self.assertNotIn(value,json.dumps(hits))

    def test_embedded_credentials_masked(self):
        url="postgresql://test:"+"synthetic"+"@localhost/db"
        hits,_=credentials(url.encode(),"config")
        self.assertIn("URL_EMBEDDED_CREDENTIAL",codes(hits))
        self.assertNotIn(url,json.dumps(hits))

    def test_private_key_shape(self):
        key="-----BEGIN "+"PRIVATE KEY-----"
        hits,_=credentials(key.encode(),"a.bin")
        self.assertIn("PRIVATE_KEY_MARKER",codes(hits))

    def test_no_silent_exclusion_of_examples(self):
        hits,_=credentials(b'password="example"',".env.example")
        self.assertIn("CREDENTIAL_LITERAL_REVIEW",codes(hits))
        self.assertNotIn("SENSITIVE_PATH_REVIEW",codes(hits))

    def test_filename_review(self):
        hits,_=credentials(b"",".env.production")
        self.assertIn("SENSITIVE_PATH_REVIEW",codes(hits))

    def test_path_token_masked(self):
        value="gh"+"p_"+"A"*36
        self.assertNotIn(value,json.dumps(observation("X",value+".txt")))

    def test_generic_sensitive_path_masked(self):
        value="syntheticSecret"
        self.assertNotIn(value,json.dumps(observation("X","secret='"+value+"'")))

    def test_python_aliases(self):
        f,u=python_rules("import os as o\nfrom pickle import loads as x\no.system('dummy')\nx(b'x')\n","a.py")
        self.assertEqual(len(f),2);self.assertEqual(codes(f),{"PYTHON_UNSAFE_CALL_REVIEW"});self.assertFalse(u)

    def test_shell_true_and_unknown(self):
        f,u=python_rules("from subprocess import run as r\nr(['echo'],shell=True)\nr(['echo'],shell=flag)\nr(['echo'],shell=False)\n","a.py")
        self.assertEqual(len(f),2);self.assertEqual(codes(f),{"PYTHON_SUBPROCESS_SHELL"})

    def test_dynamic_sql_and_bound_query(self):
        f,u=python_rules("db.execute(f'SELECT {value}')\ndb.execute('SELECT ?',(value,))\ndb.execute('SELECT '+value)","a.py")
        self.assertEqual(len(f),2);self.assertEqual(codes(f),{"PYTHON_DYNAMIC_SQL_REVIEW"})

    def test_python_tls(self):
        f,u=python_rules("import requests as r\nr.get('https://example.invalid',verify=False)","a.py")
        self.assertEqual(codes(f),{"PYTHON_TLS_VERIFICATION_DISABLED"})

    def test_python_parse_error(self):
        f,u=python_rules("def (","a.py")
        self.assertFalse(f);self.assertEqual(codes(u),{"PYTHON_PARSE_ERROR"})

    def test_js_lexical_indicators(self):
        f,u=js_rules("el.innerHTML = text; eval(code); new Function(code);","a.js",None)
        self.assertEqual(codes(f),{"JS_HTML_SINK","JS_DYNAMIC_EVAL","JS_FUNCTION_CONSTRUCTOR"})
        self.assertEqual(codes(u),{"JS_SYNTAX_CHECK_UNAVAILABLE"})

    def test_workflow_action_refs_and_permissions(self):
        s="- uses: actions/checkout@v5\n- uses: actions/checkout@"+"a"*40+"\n- uses: docker://thing:latest\n  contents: write\non: pull_request_target\n"
        self.assertEqual(codes(workflow_rules(s,".github/workflows/a.yml")),{"WORKFLOW_ACTION_NOT_SHA_PINNED","WORKFLOW_CONTAINER_NOT_DIGEST_PINNED","WORKFLOW_WRITE_PERMISSION_REVIEW","WORKFLOW_PRIVILEGED_EVENT_REVIEW"})

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.git("init","-q");self.git("config","user.email","fixture@example.invalid");self.git("config","user.name","Synthetic")
    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.root),*args],stderr=subprocess.DEVNULL).decode().strip()
    def commit(self):
        self.git("add","-A");self.git("commit","-qm","fixture");return self.git("rev-parse","HEAD")
    def write(self,path,data):
        t=self.root/path;t.parent.mkdir(parents=True,exist_ok=True)
        t.write_bytes(data if isinstance(data,bytes) else data.encode())

    def test_secret_only_committed_snapshot(self):
        self.write("a.txt","safe");first=self.commit()
        self.write("a.txt","password='syntheticSecret'")
        r=scan(str(self.root),[first])
        self.assertEqual(r["status"],"READY_FOR_FURTHER_CHECKS")
        self.assertEqual(r["qualification"],"NOT_GRANTED")

    def test_history_finds_deleted_literal(self):
        self.write("a.txt","password='syntheticSecret'");first=self.commit()
        self.write("a.txt","safe");second=self.commit()
        now=scan(str(self.root),[second])
        hist=scan(str(self.root),[second],True)
        self.assertEqual(now["status"],"READY_FOR_FURTHER_CHECKS")
        self.assertEqual(hist["status"],"REVIEW_REQUIRED")
        self.assertEqual(len(hist["trees"]),2)
        self.assertNotIn("syntheticSecret",json.dumps(hist))

    def test_history_cap_explicit(self):
        self.write("a.txt","first");self.commit()
        self.write("a.txt","second");head=self.commit()
        with patch("devsecops.deep_scan.MAX_COMMITS",1):
            refs,limits=resolve_commits(str(self.root),[head],True)
            self.assertEqual(len(refs),1);self.assertTrue(any("cap reached" in x for x in limits))
            self.assertTrue(scan(str(self.root),[head],True)["truncated"])

    def test_binary_ascii_detection_and_limit(self):
        token="gh"+"p_"+"A"*36
        self.write("logo.png",b"\x00\xff"+token.encode());self.commit()
        r=scan(str(self.root),["HEAD"]);t=r["trees"][0]
        self.assertIn("GITHUB_TOKEN_SHAPE",codes(t["findings"]))
        self.assertIn("BINARY_NO_TEXT_OR_AST_SCAN",codes(t["unscanned"]))
        self.assertNotIn(token,json.dumps(r))

    def test_symlink_not_read(self):
        (self.root/"link").symlink_to("/etc/passwd");self.commit()
        r=scan(str(self.root),["HEAD"])
        self.assertIn("UNSUPPORTED_GIT_ENTRY",codes(r["trees"][0]["unscanned"]))

    def test_byte_limit_block(self):
        self.write("too.txt","123456789");self.commit()
        with patch("devsecops.deep_scan.LIMIT",4):
            r=scan(str(self.root),["HEAD"])
        self.assertTrue(r["truncated"]);self.assertEqual(r["status"],"REVIEW_REQUIRED")

    def test_global_findings_cap(self):
        self.write("a.txt","password='syntheticSecret1'")
        self.write("b.txt","password='syntheticSecret2'")
        self.commit()
        with patch("devsecops.deep_scan.MAX_TOTAL_FINDINGS",1):
            r=scan(str(self.root),["HEAD"])
        self.assertTrue(r["truncated"])
        self.assertEqual(len(r["trees"][0]["findings"]),1)

    def test_node_syntax_parser_no_execution(self):
        self.write("read.mjs","throw new Error('must not execute');");self.commit()
        r=scan(str(self.root),["HEAD"]);t=r["trees"][0]
        self.assertEqual(t["jsFiles"],1)
        if not __import__("shutil").which("node"):self.skipTest("node absent")
        self.assertNotIn("JS_SYNTAX_CHECK_FAILED",codes(t["unscanned"]))

    def test_node_invalid_syntax(self):
        self.write("bad.mjs","const = ;");self.commit()
        r=scan(str(self.root),["HEAD"]);t=r["trees"][0]
        if not __import__("shutil").which("node"):self.skipTest("node absent")
        self.assertIn("JS_SYNTAX_CHECK_FAILED",codes(t["unscanned"]))

if __name__=="__main__":
    unittest.main()
