import unittest
from plan import plan
A="sha256:"+"a"*64
B="sha256:"+"b"*64
class Tests(unittest.TestCase):
    def setUp(self):
        self.e={"qualified_digest":B,"qualification_verified":True,"schema_compatible":True,"backup_verified":True,"rollback_authorized":True}
    def test_valid(self):
        self.assertEqual(plan(A,B,self.e,"REC")["to"],B)
        self.assertFalse(plan(A,B,self.e,"REC")["execute"])
    def test_prod(self):
        with self.assertRaises(ValueError): plan(A,B,self.e,"PROD")
    def test_missing_evidence(self):
        for k in ("qualification_verified","schema_compatible","backup_verified","rollback_authorized"):
            with self.subTest(k=k), self.assertRaises(ValueError): plan(A,B,{**self.e,k:False},"REC")
    def test_wrong_digest(self):
        with self.assertRaises(ValueError): plan(A,B,{**self.e,"qualified_digest":A},"REC")
    def test_tag(self):
        with self.assertRaises(ValueError): plan(A,"latest",self.e,"REC")
    def test_same(self):
        with self.assertRaises(ValueError): plan(A,A,self.e,"REC")
if __name__=="__main__": unittest.main()
