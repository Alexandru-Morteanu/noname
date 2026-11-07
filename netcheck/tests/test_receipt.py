"""I2-b: the proof receipt of a recheck, on our real hotspot lab scans. No network."""

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netcheck import cli, history
from netcheck.analysis.rules import analyze
from netcheck.parse.nmap_xml import load_scan

LAB = Path(__file__).parent / "fixtures" / "lab"
VALIDATION = Path(__file__).parent / "fixtures" / "validation"
TARGET = "192.168.43.43"


def record(path):
    return history.snapshot(analyze(load_scan(path)), history.file_sha256(path))


def recheck(path, ip, base):
    return history.recheck_record(analyze(load_scan(path)), history.file_sha256(path), ip, base)


class ReceiptTest(unittest.TestCase):
    def setUp(self):
        self.base = record(LAB / "lab_after.xml")
        self.rec = recheck(LAB / "lab_recheck_43.xml", TARGET, self.base)

    def test_lab_receipt_after_the_admin_page_was_closed(self):
        r = history.proof_receipt(self.base, self.rec)
        self.assertEqual(r["verdict"], "partly_fixed")  # the old SSH on 2222 is still there
        self.assertEqual([(f["port"], f["code"]) for f in r["closed"]], [(8080, "HTTP_ADMIN_CLEARTEXT")])
        self.assertEqual([(f["port"], f["code"]) for f in r["still_open"]],
                         [(2222, "OUTDATED_SERVICE"), (2222, "SSH_OPEN")])
        self.assertEqual((r["points_closed"], r["score_before"], r["score_after_estimate"]), (10, 65, 75))
        self.assertEqual(r["before"]["sha256"], history.file_sha256(LAB / "lab_after.xml"))
        self.assertEqual(r["after"]["sha256"], history.file_sha256(LAB / "lab_recheck_43.xml"))
        self.assertLess(r["before"]["scanned_at"], r["after"]["scanned_at"])
        self.assertRegex(r["after"]["scanned_at_utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_same_records_same_receipt_and_edits_show(self):
        a, b = history.proof_receipt(self.base, self.rec), history.proof_receipt(self.base, self.rec)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))
        self.assertEqual(a["fingerprint"], history.receipt_fingerprint(a))
        a["score_after_estimate"] = 100
        self.assertNotEqual(a["fingerprint"], history.receipt_fingerprint(a))

    def test_verify_against_the_scan_files(self):
        r = history.proof_receipt(self.base, self.rec)
        self.assertEqual(history.verify_receipt(r, LAB), {"fingerprint_ok": True, "before": "match", "after": "match"})
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(LAB / "lab_after.xml", tmp)
            Path(tmp, "lab_recheck_43.xml").write_bytes((LAB / "lab_recheck_43.xml").read_bytes() + b"\n")
            check = history.verify_receipt(r, tmp)
            self.assertEqual((check["before"], check["after"]), ("match", "changed"))
            os.remove(Path(tmp, "lab_after.xml"))
            self.assertEqual(history.verify_receipt(r, tmp)["before"], "missing")
        r["closed"] = []
        self.assertFalse(history.verify_receipt(r, LAB)["fingerprint_ok"])

    def test_fully_fixed_device(self):
        base = record(VALIDATION / "V6a_before.xml")
        r = history.proof_receipt(base, recheck(VALIDATION / "V6b_after.xml", "192.168.1.30", base))
        self.assertEqual(r["verdict"], "fixed")
        self.assertEqual([f["code"] for f in r["closed"]], ["TELNET_OPEN"])
        self.assertEqual((r["score_before"], r["score_after_estimate"]), (60, 80))

    def test_device_that_did_not_answer_proves_nothing(self):
        base = record(LAB / "lab_after.xml")
        r = history.proof_receipt(base, recheck(LAB / "lab_recheck_43.xml", "192.168.43.200", base))
        self.assertEqual(r["verdict"], "unreachable")
        self.assertEqual((r["closed"], r["score_after_estimate"]), ([], 65))

    def test_recheck_of_another_scan_is_refused(self):
        other = record(LAB / "lab_before.xml")
        with self.assertRaises(history.ReceiptError) as ctx:
            history.proof_receipt(other, self.rec)
        self.assertIn("nu a fost comparată", ctx.exception.text("ro"))
        with self.assertRaises(history.ReceiptError):
            history.proof_receipt(self.base, self.base)


class ReceiptCliTest(unittest.TestCase):
    def run_cli(self, argv, home):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"NETCHECK_HOME": home}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_receipt_in_romanian_with_the_saved_scans(self):
        with tempfile.TemporaryDirectory() as home:
            code, _, err = self.run_cli(["history", "receipt", "--lang", "ro"], home)
            self.assertEqual(code, cli.EXIT_ERROR)
            self.assertIn("Nu există încă nicio verificare", err)

            with mock.patch.dict(os.environ, {"NETCHECK_HOME": home}):
                base, _ = history.add_record(record(LAB / "lab_after.xml"))
                history.add_recheck(recheck(LAB / "lab_recheck_43.xml", TARGET, base))
                history.scans_dir().mkdir(parents=True)
                shutil.copy(LAB / "lab_after.xml", history.scans_dir())
            code, out, _ = self.run_cli(["history", "receipt", "--lang", "ro"], home)
            self.assertEqual(code, cli.EXIT_OK)
            for text in ("DOVADA REPARĂRII 192.168.43.43", "Reparat parțial", "fișierul de pe acest calculator corespunde",
                         "fișierul nu este pe acest calculator", "65 -> aproximativ 75", "HTTP_ADMIN_CLEARTEXT"):
                self.assertIn(text, out)

            code, out, _ = self.run_cli(["history", "receipt", "--json"], home)
            data = json.loads(out)
            self.assertEqual(data["receipt"]["verdict"], "partly_fixed")
            self.assertEqual(data["check"], {"fingerprint_ok": True, "before": "match", "after": "missing"})

            code, _, err = self.run_cli(["history", "receipt", "nope"], home)
            self.assertEqual(code, cli.EXIT_ERROR)
            self.assertIn("no recheck 'nope'", err)


if __name__ == "__main__":
    unittest.main()
