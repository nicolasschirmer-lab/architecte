import json
import pathlib
import subprocess
import tempfile
import unittest

from devsecops.history_objects import scan, path_id, ScanError

def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args],stderr=subprocess.DEVNULL).decode().strip()

class HistoryObjectTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
        git(self.root,"init","-q")
        git(self.root,"config","user.name","Synthetic fixture")
        git(self.root,"config","user.email","fixture@example.invalid")
        (self.root/"constant.txt").write_text("unchanged")
        (self.root/"fixture.py").write_text("x = 1\n")
        self.commit("first")

    def commit(self,msg):
        git(self.root,"add","-A")
        git(self.root,"commit","-qm",msg)
        return git(self.root,"rev-parse","HEAD")

    def test_full_history_deduplicates_unchanged_files_and_finds_deleted_literal(self):
        marker="-----BEGIN "+"PRIVATE KEY-----" # synthetic marker only, not a key
        (self.root/"temporary.txt").write_text(marker)
        second=self.commit("synthetic marker")
        (self.root/"temporary.txt").unlink()
        (self.root/"latest.txt").write_text("latest")
        last=self.commit("remove synthetic marker")
        r=scan(self.root,last)
        self.assertTrue(r["completeReachableTreeEnumeration"])
        self.assertTrue(r["completeEnumeratedBlobByteScan"])
        self.assertEqual(r["reachableCommits"],3)
        self.assertEqual(r["treesEnumerated"],3)
        self.assertEqual(r["uniqueBlobObjectsScanned"],4)
        self.assertEqual(r["uniqueObjectPathModeContexts"],4)
        self.assertEqual(r["historicalOnlyFindingCounts"]["PRIVATE_KEY_MARKER"],1)
        self.assertNotIn("PRIVATE_KEY_MARKER",r["currentFindingCounts"])
        hit=next(x for x in r["details"] if x["rule"]=="PRIVATE_KEY_MARKER")
        self.assertEqual(hit["pathSha256"],path_id(b"temporary.txt"))
        self.assertEqual(hit["witnessCommit"],second)
        self.assertNotIn(marker,json.dumps(r))
        self.assertNotIn("temporary.txt",json.dumps(r))

    def test_rename_retains_path_context_and_raw_blob_only_once(self):
        (self.root/"constant.txt").rename(self.root/"renamed.txt")
        self.commit("rename")
        r=scan(self.root)
        self.assertEqual(r["uniqueBlobObjectsScanned"],2)
        self.assertEqual(r["uniqueObjectPathModeContexts"],3)
        self.assertEqual(r["contextsScanned"],3)

    def test_merge_ancestry_includes_side_branch_tree(self):
        start=git(self.root,"rev-parse","HEAD")
        main=git(self.root,"branch","--show-current")
        git(self.root,"checkout","-qb","side")
        (self.root/"side.txt").write_text("side file")
        self.commit("side")
        git(self.root,"checkout","-q",main)
        (self.root/"main.txt").write_text("main file")
        self.commit("main")
        git(self.root,"merge","--no-ff","-qm","merge","side")
        r=scan(self.root)
        self.assertEqual(r["reachableCommits"],4)
        self.assertEqual(r["commitsEnumerated"],4)
        self.assertEqual(r["treesEnumerated"],4)
        self.assertEqual(r["uniqueBlobObjectsScanned"],4)

    def test_commit_and_entry_cap_fail_closed(self):
        (self.root/"second.txt").write_text("second")
        self.commit("second")
        a=scan(self.root,caps={"commits":1})
        self.assertFalse(a["completeReachableTreeEnumeration"])
        self.assertIn("COMMIT_CAP",a["incompleteReasons"])
        self.assertEqual(a["qualification"],"NOT_GRANTED")
        b=scan(self.root,caps={"treeEntries":1})
        self.assertFalse(b["completeReachableTreeEnumeration"])
        self.assertIn("TREE_ENTRY_CAP",b["incompleteReasons"])

    def test_byte_cap_and_binary_scope_distinguished(self):
        (self.root/"binary.dat").write_bytes(b"\x00\x01\xff")
        self.commit("binary")
        a=scan(self.root)
        self.assertTrue(a["completeEnumeratedBlobByteScan"])
        self.assertEqual(a["unscannedCounts"]["BINARY_NO_TEXT_OR_AST_SCAN"],1)
        self.assertEqual(a["status"],"REVIEW_REQUIRED")
        b=scan(self.root,caps={"blobBytes":2})
        self.assertFalse(b["completeEnumeratedBlobByteScan"])
        self.assertIn("BLOB_BYTE_CAP",b["incompleteReasons"])

    def test_symlink_never_followed_and_path_hash_not_literal(self):
        (self.root/"link").symlink_to("/nonexistent-synthetic-fixture")
        self.commit("symlink")
        a=scan(self.root)
        self.assertEqual(a["unscannedCounts"]["SYMLINK_NO_AST"],1)
        self.assertNotIn("/nonexistent-synthetic-fixture",json.dumps(a))
        self.assertNotIn('"path":',json.dumps(a))

    def test_partial_clone_depth_refused(self):
        (self.root/"second.txt").write_text("second")
        self.commit("second")
        clone=self.root/"shallow-clone"
        subprocess.run(["git","clone","-q","--depth=1",self.root.as_uri(),str(clone)],check=True)
        a=scan(clone)
        self.assertFalse(a["completeReachableTreeEnumeration"])
        self.assertIn("SHALLOW_HISTORY",a["incompleteReasons"])

    def test_invalid_cap_and_untrusted_ref(self):
        with self.assertRaises(ScanError):scan(self.root,caps={"blobBytes":0})
        with self.assertRaises(ScanError):scan(self.root,"--help")

if __name__=="__main__":
    unittest.main()
