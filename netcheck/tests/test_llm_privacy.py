"""CLAUDE.md: the LLM never receives MACs or hostnames. Checked end to end through `ask`, with a
fake LLM client that records every request (router, multi-query, composer, polish, judge).
No network: the fake client answers locally."""

import contextlib
import importlib
import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netcheck import cli
from netcheck.parse.nmap_xml import load_scan

FIXTURES = Path(__file__).parent / "fixtures"
FILES = [FIXTURES / "validation" / "V1_home_basic.xml", FIXTURES / "validation" / "V2_smart_home.xml",
         FIXTURES / "validation" / "V3_small_office.xml", FIXTURES / "lab" / "lab_before.xml"]
QUESTIONS = ["which device is most dangerous?", "what should I fix first and what is my score?",
             "list devices", "tell me about router.lan", "is ipcam ok?", "what about 192.168.1.1?"]
LLM_MODULES = ("netcheck.qa.polish", "netcheck.qa.compose", "netcheck.qa.router", "netcheck.qa.multiquery",
               "netcheck.qa.freeform")


class LlmPrivacyTest(unittest.TestCase):
    def test_no_hostname_or_mac_reaches_the_llm(self):
        sent = []

        class Recorder:
            def __init__(self, *args, **kwargs):
                pass

            def complete(self, system, user):
                sent.append(system + "\n" + user)
                return "OK"

        with tempfile.TemporaryDirectory() as home, contextlib.ExitStack() as stack:
            for name in LLM_MODULES:
                module = importlib.import_module(name)
                if hasattr(module, "HTTPLLMClient"):
                    stack.enter_context(mock.patch.object(module, "HTTPLLMClient", Recorder))
            stack.enter_context(mock.patch.dict(os.environ, {
                "NETCHECK_HOME": home, "NETCHECK_LLM_API_KEY": "test-not-a-real-key",
                "NETCHECK_LLM_CACHE": str(Path(home, "llm-cache"))}))
            for path in FILES:
                scan = load_scan(path)
                secrets = {n for h in scan.hosts for n in h.hostnames if n} | {h.mac for h in scan.hosts if h.mac}
                for lang in ("en", "ro"):
                    for question in QUESTIONS:
                        before = len(sent)
                        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                            cli.main(["ask", question, str(path), "--polish", "--lang", lang])
                        for request in sent[before:]:
                            for secret in secrets - {"gateway"}:  # "gateway" is also a plain word in the prompts
                                pattern = r"(?<![\w.-])" + re.escape(secret) + r"(?![\w.-])"
                                self.assertIsNone(re.search(pattern, request, re.I),
                                                  msg=f"{path.name} {lang} {question!r}: {secret} sent to the LLM")
        self.assertGreater(len(sent), 50)  # the LLM layers really ran


if __name__ == "__main__":
    unittest.main()
