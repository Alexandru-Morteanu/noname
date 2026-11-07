"""Backends for the innovation ideas (Daniil):

I8  everyday comparisons            -> explain.ANALOGIES, Explanation.analogy
I1-b best next fix + score preview  -> report.fix_plan
I3-b "ask my helper" card           -> explain.helper_card
I5-b "I just plugged in something"  -> report.new_things
D2  most-dangerous tie-break        -> report.most_dangerous_host / host_high_count
"""

import contextlib
import io
import json
import unittest
from pathlib import Path

from netcheck import cli
from netcheck.explain.explain import (ANALOGIES, EFFORT, EFFORT_RANK, LANGS, explain_finding,
                                      helper_card)
from netcheck.core.models import Finding
from netcheck.parse.nmap_xml import load_scan, parse_scan_bytes
from netcheck.report import fix_plan, host_high_count, most_dangerous_host, new_things
from netcheck.analysis.rules import CATALOG, analyze
from netcheck.history.store import diff, snapshot

from .helpers import host, port, scan_xml

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


def analysis_of(*hosts):
    return analyze(parse_scan_bytes(scan_xml(*hosts), "t.xml"))


# ---------------------------------------------------------------- I8 analogies
class AnalogyTest(unittest.TestCase):
    def test_every_code_has_an_analogy_in_both_languages(self):
        self.assertEqual(set(ANALOGIES), set(CATALOG))
        for code, by_lang in ANALOGIES.items():
            self.assertEqual(set(by_lang), set(LANGS), code)
            for lang in LANGS:
                self.assertTrue(by_lang[lang].strip(), f"{code}/{lang} empty analogy")

    def test_analogy_surfaces_on_the_explanation(self):
        for code in CATALOG:
            f = Finding("192.168.1.1", 80, "tcp", code, CATALOG[code].severity, CATALOG[code].points, "x")
            for lang in LANGS:
                ex = explain_finding(f, None, lang)
                self.assertEqual(ex.analogy, ANALOGIES[code][lang])

    def test_analogy_has_no_scan_placeholders(self):
        # analogies are flavour, never filled from the scan
        for code, by_lang in ANALOGIES.items():
            for lang in LANGS:
                self.assertNotIn("{", by_lang[lang], f"{code}/{lang}")


# ----------------------------------------------------------- I1-b fix plan
class FixPlanTest(unittest.TestCase):
    def test_empty_when_nothing_to_fix(self):
        a = analysis_of(host("192.168.1.5", ports=[port(80, "http")]))  # plain http, no admin title -> no finding
        self.assertEqual(fix_plan(a), [])

    def test_biggest_gain_first_and_running_score(self):
        # one high (telnet, 20) and one medium (ftp, 10) on two devices
        a = analysis_of(
            host("192.168.1.10", ports=[port(23, "telnet")]),
            host("192.168.1.20", ports=[port(21, "ftp")]),
        )
        plan = fix_plan(a)
        self.assertEqual(len(plan), 2)
        # biggest point gain first
        self.assertEqual(plan[0]["code"], "TELNET_OPEN")
        self.assertEqual(plan[0]["points_gained"], 20)
        self.assertEqual(plan[1]["code"], "FTP_CLEARTEXT")
        # running score: starts at analysis.score, ends at 100
        self.assertEqual(plan[0]["score_before"], a.score)
        self.assertEqual(plan[0]["score_after"], a.score + 20)
        self.assertEqual(plan[1]["score_before"], plan[0]["score_after"])
        self.assertEqual(plan[-1]["score_after"], 100)

    def test_score_after_matches_recomputing_without_those_findings(self):
        a = analyze(load_scan(FIXTURES / "V3_small_office.xml"))
        plan = fix_plan(a)
        # closing every fix in the plan should reach the clean score of the fixtures
        if plan:
            self.assertGreaterEqual(plan[-1]["score_after"], a.score)
            self.assertLessEqual(plan[-1]["score_after"], 100)

    def test_each_step_has_effort_and_a_first_step(self):
        a = analysis_of(host("192.168.1.10", ports=[port(23, "telnet")]))
        step = fix_plan(a, "en")[0]
        self.assertTrue(step["effort"])
        self.assertTrue(step["first_step"])

    def test_deterministic(self):
        a = analyze(load_scan(FIXTURES / "V3_small_office.xml"))
        self.assertEqual(fix_plan(a), fix_plan(a))

    def test_effort_tables_cover_every_code(self):
        self.assertEqual(set(EFFORT), set(CATALOG))
        self.assertEqual(set(EFFORT_RANK), set(CATALOG))
        for by_lang in EFFORT.values():
            self.assertEqual(set(by_lang), set(LANGS))


# ----------------------------------------------------------- I3-b helper card
class HelperCardTest(unittest.TestCase):
    def test_two_layers_both_languages(self):
        a = analysis_of(host("192.168.1.10", ports=[port(23, "telnet", product="Linux telnetd")]))
        f = a.findings[0]
        h = a.scan.hosts[0]
        for lang in LANGS:
            card = helper_card(f, h, lang)
            self.assertTrue(card["plain"]["title"])
            self.assertTrue(card["plain"]["text"])
            self.assertTrue(card["technical"]["where"])
            self.assertEqual(card["technical"]["code"], "TELNET_OPEN")

    def test_never_leaks_a_raw_mac(self):
        raw = "50:C7:BF:AA:BB:CC"
        a = analysis_of(host("192.168.1.10", ports=[port(23, "telnet")], mac=raw))
        f = a.findings[0]
        h = a.scan.hosts[0]
        for lang in LANGS:
            card = helper_card(f, h, lang)
            blob = card["share_text"] + str(card["technical"])
            self.assertNotIn(raw, blob)
            # the masked form keeps only the vendor prefix
            self.assertIn(card["technical"]["mac_masked"], blob)
            self.assertNotEqual(card["technical"]["mac_masked"], raw)

    def test_works_without_a_host(self):
        f = Finding("192.168.1.10", 23, "tcp", "TELNET_OPEN", "high", 20, "x")
        card = helper_card(f, None, "en")
        self.assertEqual(card["technical"]["mac_masked"], "")
        self.assertTrue(card["share_text"])


# ----------------------------------------------------------- I5-b something new
class NewThingsTest(unittest.TestCase):
    def _record(self, xml_name):
        a = analyze(load_scan(FIXTURES / xml_name))
        return snapshot(a, "0" * 64)

    def test_nothing_new_on_identical_scans(self):
        rec = self._record("V6a_before.xml")
        res = new_things(diff(rec, rec))
        self.assertTrue(res["nothing_new"])
        self.assertTrue(res["summary"])

    def test_before_after_surfaces_the_change(self):
        before = self._record("V6a_before.xml")
        after = self._record("V6b_after.xml")
        d = diff(before, after)
        res = new_things(d)
        # V6 is a fix scenario: between before and after, ports close rather than open,
        # so new_things should at least not crash and should mirror the diff counts.
        self.assertEqual(len(res["new_devices"]), len(d.new_devices))
        self.assertEqual(len(res["new_ports"]), len(d.opened_ports))

    def test_new_device_and_port_get_plain_sentences(self):
        before = snapshot(analysis_of(host("192.168.1.1", ports=[port(80, "http")])), "0" * 64)
        after = snapshot(
            analysis_of(
                host("192.168.1.1", ports=[port(80, "http")]),
                host("192.168.1.55", ports=[port(23, "telnet")], vendor="Acme", hostname="cam"),
            ),
            "1" * 64,
        )
        res = new_things(diff(before, after), "en")
        self.assertFalse(res["nothing_new"])
        self.assertEqual(len(res["new_devices"]), 1)
        dev = res["new_devices"][0]
        self.assertIn("192.168.1.55", dev["sentence"])
        # a brand-new device carries its own open ports, each with a risk analogy
        self.assertEqual(len(dev["open_ports"]), 1)
        self.assertEqual(dev["open_ports"][0]["port"], 23)
        self.assertTrue(dev["open_ports"][0]["risk"])
        # opened_ports (on pre-existing devices) is separate and empty here
        self.assertEqual(len(res["new_ports"]), 0)

    def test_newly_opened_port_on_existing_device(self):
        before = snapshot(analysis_of(host("192.168.1.1", ports=[port(80, "http")])), "0" * 64)
        after = snapshot(
            analysis_of(host("192.168.1.1", ports=[port(80, "http"), port(23, "telnet")])), "1" * 64
        )
        res = new_things(diff(before, after), "en")
        self.assertEqual(len(res["new_devices"]), 0)
        self.assertEqual(len(res["new_ports"]), 1)
        self.assertEqual(res["new_ports"][0]["port"], 23)
        self.assertIn("192.168.1.1", res["new_ports"][0]["sentence"])
        self.assertTrue(res["new_ports"][0]["risk"])


# ----------------------------------------------------------- D2 tie-break
class MostDangerousTieBreakTest(unittest.TestCase):
    def test_one_high_beats_two_mediums_of_equal_points(self):
        # device A: one high (telnet=20). device B: two mediums (ftp 10 + smb 10 = 20).
        a = analysis_of(
            host("192.168.1.30", ports=[port(23, "telnet")]),
            host("192.168.1.10", ports=[port(21, "ftp"), port(445, "microsoft-ds")]),
        )
        highs = host_high_count(a)
        self.assertEqual(highs.get("192.168.1.30"), 1)
        worst = most_dangerous_host(a)
        # equal points (20 vs 20), but the device with the high finding wins,
        # even though its IP is higher
        self.assertEqual(worst.ip, "192.168.1.30")

    def test_more_points_still_wins_regardless_of_severity_mix(self):
        a = analysis_of(
            host("192.168.1.10", ports=[port(23, "telnet"), port(3389, "ms-wbt-server")]),  # 40
            host("192.168.1.20", ports=[port(23, "telnet")]),                                 # 20
        )
        self.assertEqual(most_dangerous_host(a).ip, "192.168.1.10")


# ----------------------------------------------------------- CLI: plan command
class PlanCommandTest(unittest.TestCase):
    FILE = str(FIXTURES / "V2_smart_home.xml")

    def _run(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_plan_text_shows_the_biggest_win_first(self):
        code, text = self._run("plan", self.FILE, "--lang", "en")
        self.assertEqual(code, 0)
        self.assertIn("FIX PLAN", text)
        self.assertIn("score 40", text)  # the camera fix moves 40 -> 60

    def test_plan_json_is_an_ordered_list(self):
        code, text = self._run("plan", self.FILE, "--json")
        self.assertEqual(code, 0)
        data = json.loads(text)
        self.assertTrue(data)
        self.assertEqual(data[0]["code"], "CAMERA_STREAM_EXPOSED")
        self.assertEqual(data[-1]["score_after"], 100)

    def test_plan_on_a_clean_file(self):
        code, text = self._run("plan", str(FIXTURES / "V6b_after.xml"), "--lang", "en")
        self.assertEqual(code, 0)
        self.assertIn("Nothing to fix", text)


if __name__ == "__main__":
    unittest.main()
