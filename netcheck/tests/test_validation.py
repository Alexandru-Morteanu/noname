import shutil
import tempfile
import unittest
from pathlib import Path

from netcheck.export import analyze_folder, analyze_path, validate, write_csvs

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


class ValidationSetTest(unittest.TestCase):
    def test_matches_answer_key_exactly(self):
        results = analyze_folder(FIXTURES)
        rep = validate(results, FIXTURES / "expected_findings.csv", FIXTURES / "expected_scores.csv")
        self.assertEqual(rep.missing, [])
        self.assertEqual(rep.extra, [])
        self.assertEqual(rep.score_mismatch, [])
        self.assertEqual(rep.matched_rows, 24)

    def test_csv_files_are_byte_identical_to_answer_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            f, s = write_csvs(analyze_folder(FIXTURES), Path(tmp))
            self.assertEqual(f.read_bytes(), (FIXTURES / "expected_findings.csv").read_bytes())
            self.assertEqual(s.read_bytes(), (FIXTURES / "expected_scores.csv").read_bytes())

    def test_deterministic(self):
        def run():
            return [(r.name, r.score_text, [(x.ip, x.port, x.code) for x in (r.analysis.findings if r.analysis else [])])
                    for r in analyze_folder(FIXTURES)]
        self.assertEqual(run(), run())

    def test_hidden_files_are_skipped(self):
        # a USB stick that went through a Mac has a "._name.xml" metadata file next to each scan
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(FIXTURES / "V1_home_basic.xml", tmp)
            Path(tmp, "._V1_home_basic.xml").write_bytes(b"\x00\x05\x16\x07Mac OS X        ")
            Path(tmp, ".hidden.xml").write_bytes(b"<nmaprun/>")
            self.assertEqual([r.name for r in analyze_folder(Path(tmp))], ["V1_home_basic.xml"])

    def test_single_file_export_matches_the_folder_export(self):
        # live check 1: the jury picks one file and it must give the rows we uploaded
        with tempfile.TemporaryDirectory() as tmp:
            all_f, all_s = write_csvs(analyze_path(FIXTURES), Path(tmp, "all"))
            for name in ("V3_small_office.xml", "V4_legacy.xml", "V7_broken.xml"):
                one_f, one_s = write_csvs(analyze_path(FIXTURES / name), Path(tmp, name))
                for one, every in ((one_f, all_f), (one_s, all_s)):
                    header, *rows = one.read_text().splitlines()
                    expected = [r for r in every.read_text().splitlines()[1:] if r.startswith(name + ",")]
                    self.assertEqual(rows, expected, msg=f"{name} {one.name}")

    def test_broken_file_does_not_stop_the_others(self):
        results = {r.name: r for r in analyze_folder(FIXTURES)}
        self.assertEqual(results["V7_broken.xml"].score_text, "ERROR")
        self.assertIsNotNone(results["V7_broken.xml"].error)
        self.assertEqual(results["V6b_after.xml"].score_text, "100")


if __name__ == "__main__":
    unittest.main()
