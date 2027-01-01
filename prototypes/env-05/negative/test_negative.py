"""Offline negative tests; no client or production access."""
import hashlib
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"rollback"))
from plan import plan
A="sha256:"+"a"*64
B="sha256:"+"b"*64
class NegativeTests(unittest.TestCase):
    def setUp(self):
        self.e={"qualified_digest":B,"qualification_verified":True,"schema_compatible":True,"backup_verified":True,"rollback_authorized":True}
    def test_corrupted_backup(self):
        original=b"synthetic backup"
        corrupted=original+b"changed"
        self.assertNotEqual(hashlib.sha256(original).digest(),hashlib.sha256(corrupted).digest())
        with self.assertRaises(ValueError): plan(A,B,{**self.e,"backup_verified":False},"REC")
    def test_missing_approval(self):
        with self.assertRaises(ValueError): plan(A,B,{**self.e,"rollback_authorized":False},"PREPROD")
    def test_production_denied(self):
        with self.assertRaises(ValueError): plan(A,B,self.e,"PROD")
    def test_schema_incompatible(self):
        with self.assertRaises(ValueError): plan(A,B,{**self.e,"schema_compatible":False},"REC")
    def test_stale_qualification(self):
        with self.assertRaises(ValueError): plan(A,B,{**self.e,"qualified_digest":A},"INT")
    def test_truthy_not_boolean(self):
        with self.assertRaises(ValueError): plan(A,B,{**self.e,"rollback_authorized":"true"},"REC")
if __name__=="__main__": unittest.main()
