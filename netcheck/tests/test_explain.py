"""FR-07 / FR-08 / NFR-06 / NFR-09: every catalog code explained simply, in both languages."""

import re
import unittest
from pathlib import Path

from netcheck.explain.explain import LANGS, REFS, TEXTS, explain_all, explain_finding
from netcheck.core.models import Finding
from netcheck.parse.nmap_xml import load_scan
from netcheck.report import analysis_to_dict, first_fix, most_dangerous_host, render_analysis
from netcheck.analysis.rules import CATALOG, analyze

FIXTURES = Path(__file__).parent / "fixtures" / "validation"
# a sentence ends with . ! ? followed by whitespace + capital/quote, or end of text
_SENTENCE_END = re.compile(r"[.!?](?=\s+[A-ZĂÂÎȘȚ„\"(]|\s*$)")


def sentences(text: str) -> int:
    return len(_SENTENCE_END.findall(text))


def all_analyses():
    for p in sorted(FIXTURES.glob("*.xml")):
        if p.name != "V7_broken.xml":
            yield analyze(load_scan(p))


class CatalogTextTest(unittest.TestCase):
    def test_every_code_has_both_languages(self):
        self.assertEqual(set(TEXTS), set(CATALOG))
        self.assertEqual(set(REFS), set(CATALOG))
        for code, by_lang in TEXTS.items():
            self.assertEqual(set(by_lang), set(LANGS), code)
            counts = {len(by_lang[lang]["steps"]) for lang in LANGS}
            self.assertEqual(len(counts), 1, f"{code}: RO and EN have a different number of steps")
            for lang in LANGS:
                self.assertTrue(by_lang[lang]["title"], code)
                self.assertTrue(1 <= len(by_lang[lang]["steps"]) <= 5, f"{code}/{lang}: 1-5 steps")

    def test_filled_explanations_are_at_most_two_sentences(self):
        for code in CATALOG:
            f = Finding("192.168.1.1", 80, "tcp", code, CATALOG[code].severity, CATALOG[code].points, "x")
            for lang in LANGS:
                ex = explain_finding(f, None, lang)
                self.assertLessEqual(sentences(ex.text), 2, f"{code}/{lang}: {ex.text}")
                self.assertGreaterEqual(sentences(ex.text), 1, f"{code}/{lang}")

    def test_real_findings_are_filled_from_the_scan_only(self):
        for analysis in all_analyses():
            for lang in LANGS:
                for key, ex in explain_all(analysis, lang).items():
                    ip = key[0]
                    blob = " ".join([ex.text] + ex.steps)
                    self.assertNotIn("{", blob)
                    self.assertNotIn("}", blob)
                    self.assertIn(ip, ex.text)
                    self.assertLessEqual(sentences(ex.text), 2, ex.text)
                    # every IP mentioned must be the finding's own device
                    for other in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", blob):
                        self.assertIn(other, (ip, "127.0.0.1"), blob)

    def test_outdated_text_names_the_real_version(self):
        a = analyze(load_scan(FIXTURES / "V4_legacy.xml"))
        ex = explain_all(a, "en")[("192.168.1.60", 21, "OUTDATED_SERVICE")]
        self.assertIn("vsftpd 2.3.4", ex.text)

    def test_http_text_names_the_real_title(self):
        a = analyze(load_scan(FIXTURES / "V1_home_basic.xml"))
        ex = explain_all(a, "ro")[("192.168.1.1", 80, "HTTP_ADMIN_CLEARTEXT")]
        self.assertIn("Router Login", ex.text)


class ReferenceAccuracyTest(unittest.TestCase):
    """D3: the OWASP IoT 2018 and CIS v8.1 names we cite must be the official ones.

    Verified against owasp.org (IoT Top 10 2018) and csf.tools (CIS v8.1).
    These guard against silently drifting back to wrong titles (e.g. OWASP I7 is
    "Insecure Data Transfer and Storage", not "Insecure Data Transfer"; CIS 7 is
    "Continuous Vulnerability Management").
    """

    # OWASP IoT Top 10 2018 - exact official names
    OWASP_2018 = {
        "I2": "Insecure Network Services",
        "I3": "Insecure Ecosystem Interfaces",
        "I5": "Use of Insecure or Outdated Components",
        "I6": "Insufficient Privacy Protection",
        "I7": "Insecure Data Transfer and Storage",
        "I8": "Lack of Device Management",
        "I9": "Insecure Default Settings",
    }

    def test_owasp_references_use_official_2018_names(self):
        for code, refs in REFS.items():
            for ref in refs:
                if ref.startswith("OWASP IoT "):
                    tag = ref[len("OWASP IoT "):]  # e.g. "I7 Insecure Data Transfer and Storage"
                    num, name = tag.split(" ", 1)
                    self.assertIn(num, self.OWASP_2018, f"{code}: unknown OWASP item {num}")
                    self.assertEqual(name, self.OWASP_2018[num],
                                     f"{code}: OWASP {num} name is not the official 2018 title")

    def test_no_legacy_owasp_2014_wording(self):
        # the 2014 list had "Insecure Network Services" as I3 and different I-names;
        # a bare "Insecure Data Transfer" (no "and Storage") is the giveaway of a stale ref
        for code, refs in REFS.items():
            for ref in refs:
                self.assertNotRegex(ref, r"Insecure Data Transfer$", f"{code}: stale OWASP I7 wording")

    def test_cis_control_level_names_are_current(self):
        joined = " | ".join(r for refs in REFS.values() for r in refs)
        # control-level names we cite must match CIS v8.1 exactly
        if "Access Control" in joined:
            self.assertIn("Access Control Management", joined)
        if "Vulnerability Management" in joined:
            self.assertIn("Continuous Vulnerability Management", joined)
        if "Network Infrastructure" in joined:
            self.assertIn("Network Infrastructure Management", joined)
        # and the old bare forms must be gone
        self.assertNotRegex(joined, r"CIS 6 Access Control(?!\sManagement)")
        self.assertNotRegex(joined, r"CIS 7 Vulnerability Management")
        self.assertNotRegex(joined, r"CIS 12 Network Infrastructure(?!\sManagement)")


class FirstFixTest(unittest.TestCase):
    def test_first_fix_is_on_the_most_dangerous_device(self):
        for analysis in all_analyses():
            worst = most_dangerous_host(analysis)
            ff = first_fix(analysis)
            if worst is None:
                self.assertIsNone(ff)
            else:
                self.assertEqual(ff[0].ip, worst.ip)

    def test_v2_answer(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        f, _ = first_fix(a)
        self.assertEqual((f.ip, f.port, f.code), ("192.168.1.40", 554, "CAMERA_STREAM_EXPOSED"))

    def test_reports_render_in_both_languages(self):
        for analysis in all_analyses():
            self.assertIn("NETWORK SCORE", render_analysis(analysis, color=False, lang="en"))
            self.assertIn("SCORUL REȚELEI", render_analysis(analysis, color=False, lang="ro"))
            d = analysis_to_dict(analysis)
            for f in d["findings"]:
                self.assertEqual(set(f["explanation"]), set(LANGS))
                self.assertEqual(set(f["fix_steps"]), set(LANGS))


if __name__ == "__main__":
    unittest.main()
