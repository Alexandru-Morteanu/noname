"""Scan files one folder too deep are never lost quietly (tools/check_results.py, export warning).

Only files on disk in a temporary folder; nothing is scanned.
"""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from netcheck.cli import main
from netcheck.export import analyze_folder, nested_scan_files

V2 = Path(__file__).parent / "fixtures" / "validation" / "V2_smart_home.xml"


class NestedScanFilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "testset"
        (self.root / "inner" / "deeper").mkdir(parents=True)
        (self.root / ".hidden").mkdir()
        data = V2.read_bytes()
        (self.root / "top.xml").write_bytes(data)
        (self.root / "inner" / "T1.XML").write_bytes(data)
        (self.root / "inner" / "deeper" / "t 2.xml").write_bytes(data)
        (self.root / "inner" / "._T1.XML").write_bytes(b"mac metadata")
        (self.root / "inner" / "notes.txt").write_text("x")
        (self.root / ".hidden" / "x.xml").write_bytes(data)

    def tearDown(self):
        self.tmp.cleanup()

    def test_lists_only_nested_scan_files(self):
        self.assertEqual(nested_scan_files(self.root), ["inner/T1.XML", "inner/deeper/t 2.xml"])

    def test_export_still_reads_only_the_top_folder(self):
        self.assertEqual([r.name for r in analyze_folder(self.root)], ["top.xml"])

    def test_export_warns_loudly(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["export", str(self.root), "--lang", "en", "-o", str(Path(self.tmp.name) / "out")])
        self.assertEqual(code, 0)
        self.assertIn("2 scan file(s) in subfolders were NOT exported: inner/T1.XML, inner/deeper/t 2.xml", out.getvalue())

    def test_folder_with_only_a_subfolder_says_where_the_files_are(self):
        (self.root / "top.xml").unlink()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["export", str(self.root), "--lang", "en", "-o", str(Path(self.tmp.name) / "out3")])
        self.assertNotEqual(code, 0)
        self.assertIn("no files matching", err.getvalue())
        self.assertIn("inner/T1.XML", out.getvalue())

    def test_no_warning_without_subfolders(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["export", str(V2.parent), "-o", str(Path(self.tmp.name) / "out2")])
        self.assertNotIn("subfolders", out.getvalue())


if __name__ == "__main__":
    unittest.main()
