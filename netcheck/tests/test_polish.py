"""D4: optional LLM polish for Q&A answers. Facts and grounding never change;
the template is always the fallback; the demo is deterministic and offline-safe.

All tests use a fake client, so nothing here touches the network.
"""

import os
import tempfile
import unittest
from pathlib import Path

from netcheck.qa.qa import Answer, answer
from netcheck.qa.polish import (PolishConfig, allowed_tokens, polish, rejection_reason, validate_polish)
from netcheck.parse.nmap_xml import load_scan, parse_scan_bytes
from netcheck.analysis.rules import analyze

FIXTURES = Path(__file__).parent / "fixtures" / "validation"


class SpyClient:
    """Captures the exact (system, user) prompt it was given; returns a fixed reply."""

    def __init__(self, reply="The device is the main risk, with 20 points from 1 finding."):
        self.reply = reply
        self.seen = ""
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        self.seen = f"{system}\n{user}"
        return self.reply


class FakeClient:
    """Returns a fixed string (or raises), recording whether it was called."""

    def __init__(self, reply="", raises=None):
        self.reply = reply
        self.raises = raises
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        if self.raises is not None:
            raise self.raises
        return self.reply


class SequenceClient:
    """Returns the next reply from a list on each call; records the prompts it saw."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0
        self.users = []

    def complete(self, system, user):
        self.users.append(user)
        reply = self.replies[self.calls] if self.calls < len(self.replies) else self.replies[-1]
        self.calls += 1
        return reply


def _enabled_config(cache_dir=None):
    return PolishConfig(api_key="test-key", cache_dir=cache_dir)


def _answer_most_dangerous():
    a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
    return answer(a, "which device is most dangerous?", "en")


class ConfigTest(unittest.TestCase):
    def test_disabled_without_a_key(self):
        self.assertFalse(PolishConfig(api_key=None).enabled)
        self.assertTrue(PolishConfig(api_key="x").enabled)

    def test_from_env_reads_the_key(self):
        try:
            os.environ["NETCHECK_LLM_API_KEY"] = "abc"
            self.assertTrue(PolishConfig.from_env().enabled)
        finally:
            os.environ.pop("NETCHECK_LLM_API_KEY", None)
        self.assertFalse(PolishConfig.from_env().enabled)


class OffByDefaultTest(unittest.TestCase):
    def test_no_key_returns_template_and_never_calls_client(self):
        ans = _answer_most_dangerous()
        client = FakeClient(reply="totally different")
        text, used = polish(ans, "q", "en", config=PolishConfig(api_key=None), client=client)
        self.assertEqual(text, ans.text)
        self.assertFalse(used)
        self.assertEqual(client.calls, 0)

    def test_cannot_and_unknown_answers_are_never_polished(self):
        a = analyze(load_scan(FIXTURES / "V2_smart_home.xml"))
        for q in ("is my wifi password strong?", "tell me a joke"):
            ans = answer(a, q, "en")
            self.assertIn(ans.intent, ("cannot", "unknown"))
            client = FakeClient(reply="A reworded version.")
            text, used = polish(ans, q, "en", config=_enabled_config(), client=client, cache=False)
            self.assertEqual(text, ans.text)
            self.assertFalse(used)
            self.assertEqual(client.calls, 0)


class ValidatorTest(unittest.TestCase):
    def setUp(self):
        self.ans = _answer_most_dangerous()
        self.allowed = allowed_tokens(self.ans)

    def test_accepts_a_faithful_rewording(self):
        good = ("The device that needs your attention most is 192.168.1.40, a camera, with 30 risk points "
                "across 2 findings.")
        self.assertTrue(validate_polish(good, self.ans, self.allowed))

    def test_rejects_an_invented_number(self):
        bad = "The camera 192.168.1.40 has 99 risk points."  # 99 is not in the evidence
        self.assertFalse(validate_polish(bad, self.ans, self.allowed))

    def test_rejects_a_new_ip(self):
        bad = "Also check 10.0.0.1 on your network."  # IP never in the answer
        self.assertFalse(validate_polish(bad, self.ans, self.allowed))

    def test_rejects_cve_url_email_phone(self):
        for bad in (
            "This is CVE-2021-12345, patch it.",
            "See https://example.com/fix for help.",
            "Email support@example.com about it.",
            "Call +1 202 555 0147 for help.",
        ):
            self.assertFalse(validate_polish(bad, self.ans, self.allowed), bad)

    def test_rejects_empty_and_overlong(self):
        self.assertFalse(validate_polish("", self.ans, self.allowed))
        self.assertFalse(validate_polish("   ", self.ans, self.allowed))
        self.assertFalse(validate_polish("word " * 200, self.ans, self.allowed))

    def test_rejects_too_many_sentences(self):
        four = "One thing. Two thing. Three thing. Four thing."
        self.assertFalse(validate_polish(four, self.ans, self.allowed))


class PolishFlowTest(unittest.TestCase):
    def test_valid_reply_is_used(self):
        ans = _answer_most_dangerous()
        reply = "Keep an eye on 192.168.1.40, your camera; it carries 30 risk points from 2 findings."
        client = FakeClient(reply=reply)
        with tempfile.TemporaryDirectory() as d:
            text, used = polish(ans, "q", "en", config=_enabled_config(d), client=client)
        self.assertEqual(text, reply)
        self.assertTrue(used)

    def test_invalid_reply_falls_back_to_template(self):
        ans = _answer_most_dangerous()
        client = FakeClient(reply="Your camera has 99 open ports, see CVE-2020-0001.")
        with tempfile.TemporaryDirectory() as d:
            text, used = polish(ans, "q", "en", config=_enabled_config(d), client=client)
        self.assertEqual(text, ans.text)
        self.assertFalse(used)

    def test_client_error_falls_back_to_template(self):
        ans = _answer_most_dangerous()
        client = FakeClient(raises=RuntimeError("network down"))
        with tempfile.TemporaryDirectory() as d:
            text, used = polish(ans, "q", "en", config=_enabled_config(d), client=client)
        self.assertEqual(text, ans.text)
        self.assertFalse(used)


class CacheTest(unittest.TestCase):
    def test_second_call_uses_cache_and_skips_the_client(self):
        ans = _answer_most_dangerous()
        reply = "Your camera 192.168.1.40 is the one to fix first, with 30 risk points over 2 findings."
        with tempfile.TemporaryDirectory() as d:
            # judge off so the first call makes exactly one client call (reword only);
            # this test is about the cache, not the judge.
            config = PolishConfig(api_key="test-key", judge=False, cache_dir=d)
            c1 = FakeClient(reply=reply)
            t1, u1 = polish(ans, "q", "en", config=config, client=c1)
            self.assertTrue(u1)
            self.assertEqual(c1.calls, 1)
            # a brand-new client that would error: the cache must answer instead
            c2 = FakeClient(raises=AssertionError("should not be called - cache must hit"))
            t2, u2 = polish(ans, "q", "en", config=config, client=c2)
            self.assertEqual(t2, t1)
            self.assertTrue(u2)
            self.assertEqual(c2.calls, 0)

    def test_tampered_cache_entry_is_rejected_on_read(self):
        ans = _answer_most_dangerous()
        from netcheck.qa.polish import _cache_dir, _cache_key
        with tempfile.TemporaryDirectory() as d:
            config = _enabled_config(d)
            key = _cache_key(ans, "en")
            cache_dir = _cache_dir(config)
            cache_dir.mkdir(parents=True, exist_ok=True)
            (cache_dir / f"{key}.txt").write_text("Visit https://evil.example to fix it.", encoding="utf-8")
            client = FakeClient(raises=AssertionError("must not call client; bad cache -> template, not a new call"))
            text, used = polish(ans, "q", "en", config=config, client=client)
            self.assertEqual(text, ans.text)
            self.assertFalse(used)


class RejectionReasonTest(unittest.TestCase):
    def setUp(self):
        self.ans = _answer_most_dangerous()
        self.allowed = allowed_tokens(self.ans)

    def test_none_for_a_valid_rewording(self):
        good = "Your camera 192.168.1.40 is the main risk, with 30 points from 2 findings."
        self.assertIsNone(rejection_reason(good, self.ans, self.allowed))

    def test_names_the_invented_number(self):
        reason = rejection_reason("The camera has 99 risk points.", self.ans, self.allowed)
        self.assertIsNotNone(reason)
        self.assertIn("99", reason)

    def test_flags_each_forbidden_category(self):
        self.assertIn("CVE", rejection_reason("See CVE-2021-12345.", self.ans, self.allowed))
        self.assertIn("link", rejection_reason("Go to https://x.example now.", self.ans, self.allowed))
        self.assertIn("email", rejection_reason("Mail a@b.co today.", self.ans, self.allowed))
        # an IP stitched from allowed runs (192,168,1,80) but never in the original
        self.assertIn("IP", rejection_reason("Also check 192.168.1.80 here.", self.ans, self.allowed))


class RetryFeedbackTest(unittest.TestCase):
    GOOD = "Your camera 192.168.1.40 is the main risk, with 30 points from 2 findings."
    BAD = "Your camera 192.168.1.40 has 99 risk points; see CVE-2021-0001."

    # These tests isolate the retry *circuit* (reword + one fed retry), so they turn the
    # semantic judge OFF to count only reword calls; the judge has its own tests below.

    def test_on_by_default_retries_once(self):
        # retry is now ON by default: a bad first attempt is retried, not dropped.
        ans = _answer_most_dangerous()
        client = SequenceClient([self.BAD, self.GOOD])
        with tempfile.TemporaryDirectory() as d:
            # default config (retry on) but judge off to count reword calls cleanly
            config = PolishConfig(api_key="k", judge=False, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, self.GOOD)       # recovered on the retry
        self.assertTrue(used)
        self.assertEqual(client.calls, 2)       # first + one retry

    def test_retry_can_be_disabled(self):
        # NETCHECK_LLM_RETRY=0 -> one attempt only, bad first attempt -> template.
        ans = _answer_most_dangerous()
        client = SequenceClient([self.BAD, self.GOOD])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=False, judge=False, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, ans.text)        # first (bad) attempt -> template
        self.assertFalse(used)
        self.assertEqual(client.calls, 1)       # and NO second call

    def test_retry_recovers_with_a_second_attempt(self):
        ans = _answer_most_dangerous()
        client = SequenceClient([self.BAD, self.GOOD])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=False, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, self.GOOD)
        self.assertTrue(used)
        self.assertEqual(client.calls, 2)       # exactly one retry

    def test_retry_prompt_states_the_reason(self):
        ans = _answer_most_dangerous()
        client = SequenceClient([self.BAD, self.GOOD])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=False, cache_dir=d)
            polish(ans, "q", "en", config=config, client=client)
        # the 2nd prompt must carry the specific reason (the invented number 99) and the bad text
        retry_prompt = client.users[1]
        self.assertIn("99", retry_prompt)
        self.assertIn("rejected", retry_prompt.lower())

    def test_retry_still_fails_closed_when_both_bad(self):
        ans = _answer_most_dangerous()
        client = SequenceClient([self.BAD, "Still wrong: 77 ports and CVE-2021-0002."])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=False, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, ans.text)        # both invalid -> template
        self.assertFalse(used)
        self.assertEqual(client.calls, 2)       # tried once + one retry, then stopped

    def test_no_retry_when_first_attempt_is_valid(self):
        ans = _answer_most_dangerous()
        client = SequenceClient([self.GOOD, "would never be used"])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=False, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, self.GOOD)
        self.assertTrue(used)
        self.assertEqual(client.calls, 1)       # valid first time -> no retry even when enabled

    def test_env_flag_controls_retry(self):
        # retry is ON by default now: unset/empty -> True; only a falsey value turns it off.
        for value, expected in (("1", True), ("true", True), ("on", True), ("0", False),
                                ("off", False), ("", True)):
            try:
                os.environ["NETCHECK_LLM_RETRY"] = value
                os.environ["NETCHECK_LLM_API_KEY"] = "k"
                self.assertEqual(PolishConfig.from_env().retry_feedback, expected, value)
            finally:
                os.environ.pop("NETCHECK_LLM_RETRY", None)
                os.environ.pop("NETCHECK_LLM_API_KEY", None)
        # unset entirely -> default True
        os.environ.pop("NETCHECK_LLM_RETRY", None)
        os.environ["NETCHECK_LLM_API_KEY"] = "k"
        try:
            self.assertTrue(PolishConfig.from_env().retry_feedback)
        finally:
            os.environ.pop("NETCHECK_LLM_API_KEY", None)


class RoutingClient:
    """A fake that answers the reword call and the judge call differently, by looking
    at the system prompt (the judge's prompt says 'reviewer'/'recenzent')."""

    def __init__(self, reword_replies, judge_replies):
        self.reword = list(reword_replies)
        self.judge = list(judge_replies)
        self.reword_calls = 0
        self.judge_calls = 0
        self.reword_users = []
        self.judge_users = []

    def complete(self, system, user):
        low = system.lower()
        if "reviewer" in low or "recenzent" in low:
            self.judge_users.append(user)
            r = self.judge[min(self.judge_calls, len(self.judge) - 1)]
            self.judge_calls += 1
            return r
        self.reword_users.append(user)
        r = self.reword[min(self.reword_calls, len(self.reword) - 1)]
        self.reword_calls += 1
        return r


class JudgeTest(unittest.TestCase):
    """Layer 3b: the semantic judge catches meaning distortion that numbers can't,
    drives exactly one fed retry, and fails open when unreliable."""

    GOOD = "Your camera 192.168.1.40 is the main risk, with 30 points from 2 findings."
    # numerically clean (same numbers) but MEANING flipped - deterministic check passes
    DISTORTED = "Your camera 192.168.1.40 is perfectly safe; nothing to worry about, 30/2."

    def _ans(self):
        return _answer_most_dangerous()

    def test_judge_blocks_a_distorted_rewrite_then_retry_recovers(self):
        ans = self._ans()
        client = RoutingClient(
            reword_replies=[self.DISTORTED, self.GOOD],         # 1st distorted, retry good
            judge_replies=['{"faithful": false, "reason": "flipped the risk to safe"}',
                           '{"faithful": true}'],               # judge rejects then accepts
        )
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=True, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, self.GOOD)       # recovered via the judge-fed retry
        self.assertTrue(used)
        self.assertEqual(client.reword_calls, 2)
        self.assertEqual(client.judge_calls, 2)

    def test_judge_feedback_is_in_the_retry_prompt(self):
        ans = self._ans()
        client = RoutingClient([self.DISTORTED, self.GOOD],
                               ['{"faithful": false, "reason": "flipped the risk to safe"}',
                                '{"faithful": true}'])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=True, cache_dir=d)
            polish(ans, "q", "en", config=config, client=client)
        # the 2nd reword prompt (the retry) must carry the judge's specific reason
        self.assertEqual(client.reword_calls, 2)
        retry_prompt = client.reword_users[1]
        self.assertIn("flipped the risk to safe", retry_prompt)
        self.assertIn("rejected", retry_prompt.lower())

    def test_judge_fails_open_on_malformed_verdict(self):
        # judge returns junk -> treated as faithful -> the clean rewrite stands
        ans = self._ans()
        client = RoutingClient([self.GOOD], ["not json at all"])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=True, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, self.GOOD)
        self.assertTrue(used)

    def test_distorted_both_times_falls_back_to_template(self):
        ans = self._ans()
        client = RoutingClient([self.DISTORTED, self.DISTORTED],
                               ['{"faithful": false, "reason": "flipped"}',
                                '{"faithful": false, "reason": "still flipped"}'])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=True, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, ans.text)        # judge blocked both -> template
        self.assertFalse(used)

    def test_judge_can_be_disabled(self):
        # judge off: a distorted-but-numerically-clean rewrite is NOT caught (by design,
        # the deterministic check only guards numbers). Proves the judge is what blocks it.
        ans = self._ans()
        client = RoutingClient([self.DISTORTED], ['{"faithful": false}'])
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=False, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, self.DISTORTED)  # accepted because judge is off
        self.assertTrue(used)
        self.assertEqual(client.judge_calls, 0)

    def test_judge_env_flag_default_on(self):
        os.environ["NETCHECK_LLM_API_KEY"] = "k"
        try:
            os.environ.pop("NETCHECK_LLM_JUDGE", None)
            self.assertTrue(PolishConfig.from_env().judge)          # default on
            os.environ["NETCHECK_LLM_JUDGE"] = "0"
            self.assertFalse(PolishConfig.from_env().judge)         # explicit off
            os.environ["NETCHECK_LLM_JUDGE"] = "on"
            self.assertTrue(PolishConfig.from_env().judge)
        finally:
            os.environ.pop("NETCHECK_LLM_JUDGE", None)
            os.environ.pop("NETCHECK_LLM_API_KEY", None)

    def test_judge_prompt_covers_problem_as_feature(self):
        # Regression: the judge must know that reframing a security problem as a
        # feature/benefit/how-to-use is NOT faithful (the "enjoy your camera" drift).
        from netcheck.qa.polish import _JUDGE_SYSTEM, _JUDGE_EXAMPLES
        for lang in ("en", "ro"):
            system = _JUDGE_SYSTEM[lang].lower()
            self.assertTrue("feature" in system or "funcție" in system,
                            f"{lang} judge prompt missing the problem-as-feature rule")
        self.assertIn("enjoy", _JUDGE_EXAMPLES["en"].lower())

    def test_problem_as_feature_rewrite_falls_back_to_template(self):
        # Behavioural: a rewrite that turns the fix into "enjoy watching the camera" is
        # rejected by the judge on both attempts, so the template answer is shown.
        ans = self._ans()
        drift = "To enjoy your camera 192.168.1.40 on the network, open its settings page; 30/2."
        client = RoutingClient(
            reword_replies=[drift, drift],
            judge_replies=['{"faithful": false, "reason": "turns a problem into a feature"}',
                           '{"faithful": false, "reason": "still a feature, not a fix"}'],
        )
        with tempfile.TemporaryDirectory() as d:
            config = PolishConfig(api_key="k", retry_feedback=True, judge=True, cache_dir=d)
            text, used = polish(ans, "q", "en", config=config, client=client)
        self.assertEqual(text, ans.text)        # fell back to the faithful template
        self.assertFalse(used)


class RedactionTest(unittest.TestCase):
    """Privacy (teammate #41): a device hostname must never be sent to the LLM."""

    HOSTNAME = "JOHNS-IPHONE-7F3A"

    def _answer_with_hostname(self):
        from .helpers import scan_xml, host, port
        xml = scan_xml(host("192.168.1.50", ports=[port(23, "telnet")],
                            vendor="Apple", hostname=self.HOSTNAME))
        a = analyze(parse_scan_bytes(xml))
        ans = answer(a, "which device is most dangerous?", "en")
        return ans, [h.hostname for h in a.scan.hosts if h.hostname]

    def test_hostname_is_in_the_answer_but_not_in_the_prompt(self):
        ans, hostnames = self._answer_with_hostname()
        self.assertIn(self.HOSTNAME, ans.text)                 # local answer keeps it
        spy = SpyClient()
        polish(ans, "which device is most dangerous?", "en",
               config=_enabled_config(), client=spy, cache=False, redact=hostnames)
        self.assertNotIn(self.HOSTNAME, spy.seen)              # the LLM never sees it
        self.assertIn("the device", spy.seen)                  # replaced by a placeholder

    def test_hostname_in_the_question_is_also_redacted(self):
        ans, hostnames = self._answer_with_hostname()
        spy = SpyClient()
        polish(ans, f"is {self.HOSTNAME} safe?", "en",
               config=_enabled_config(), client=spy, cache=False, redact=hostnames)
        self.assertNotIn(self.HOSTNAME, spy.seen)

    def test_local_result_still_shows_the_real_hostname(self):
        ans, hostnames = self._answer_with_hostname()
        spy = SpyClient(reply="The device is the main risk, with 20 points from 1 finding.")
        text, used = polish(ans, "q", "en", config=_enabled_config(), client=spy, cache=False, redact=hostnames)
        self.assertTrue(used)
        # the returned (displayed) text is the model's reworded prose; the point is the
        # hostname did not travel - the user sees ans.text unredacted in cmd_ask
        self.assertIn(self.HOSTNAME, ans.text)

    def test_model_echoing_a_hostname_is_rejected(self):
        ans, hostnames = self._answer_with_hostname()
        # a (hypothetical) model that leaks the hostname back must be refused
        spy = SpyClient(reply=f"Your {self.HOSTNAME} is the main risk with 20 points.")
        text, used = polish(ans, "q", "en", config=_enabled_config(), client=spy, cache=False, redact=hostnames)
        self.assertFalse(used)
        self.assertEqual(text, ans.text)

    def test_rejection_reason_flags_a_hostname_echo(self):
        ans, hostnames = self._answer_with_hostname()
        reason = rejection_reason(f"Check {self.HOSTNAME} now, 20 points.", ans,
                                  allowed_tokens(ans), hostnames)
        self.assertIsNotNone(reason)
        self.assertIn("hostname", reason)


if __name__ == "__main__":
    unittest.main()
