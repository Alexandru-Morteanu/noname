"""The stdlib .env loader (no third-party dotenv dependency).

Key guarantees:
  * KEY=value lines load; comments / blanks / junk are ignored.
  * A variable already in the real environment is NOT overwritten (setx / CI win).
  * A missing or malformed .env never raises.
  * .env is found from the current dir or any parent (repo root or netcheck/).
"""

import os
import tempfile
import unittest
from pathlib import Path

from netcheck.core.dotenv import find_dotenv, load_dotenv, parse_dotenv


class ParseTest(unittest.TestCase):
    def test_basic_and_comments_and_blanks(self):
        text = "\n".join([
            "# a comment",
            "",
            "NETCHECK_LLM_API_KEY=sk-123",
            "NETCHECK_LLM_MODEL = gpt-4o-mini ",
            "  # indented comment",
            "not a valid line without equals",
        ])
        d = parse_dotenv(text)
        self.assertEqual(d["NETCHECK_LLM_API_KEY"], "sk-123")
        self.assertEqual(d["NETCHECK_LLM_MODEL"], "gpt-4o-mini")
        self.assertNotIn("not a valid line without equals", d)

    def test_export_prefix_and_quotes(self):
        d = parse_dotenv('export NETCHECK_LLM_API_KEY="sk-xyz"\nFOO=\'bar baz\'')
        self.assertEqual(d["NETCHECK_LLM_API_KEY"], "sk-xyz")
        self.assertEqual(d["FOO"], "bar baz")

    def test_value_may_contain_equals(self):
        d = parse_dotenv("NETCHECK_LLM_ENDPOINT=https://x/v1/chat?a=b")
        self.assertEqual(d["NETCHECK_LLM_ENDPOINT"], "https://x/v1/chat?a=b")

    def test_junk_keys_are_ignored(self):
        d = parse_dotenv("has space=1\n$weird=2\nGOOD_KEY=3")
        self.assertEqual(d, {"GOOD_KEY": "3"})


class LoadTest(unittest.TestCase):
    def setUp(self):
        for k in ("NETCHECK_TEST_A", "NETCHECK_TEST_B"):
            os.environ.pop(k, None)
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in ("NETCHECK_TEST_A", "NETCHECK_TEST_B")])

    def _write(self, body):
        d = tempfile.mkdtemp()
        p = Path(d) / ".env"
        p.write_text(body, encoding="utf-8")
        return p

    def test_loads_into_environ(self):
        p = self._write("NETCHECK_TEST_A=hello")
        set_keys = load_dotenv(p)
        self.assertIn("NETCHECK_TEST_A", set_keys)
        self.assertEqual(os.environ["NETCHECK_TEST_A"], "hello")

    def test_does_not_overwrite_the_real_environment(self):
        os.environ["NETCHECK_TEST_A"] = "from-shell"
        p = self._write("NETCHECK_TEST_A=from-file")
        set_keys = load_dotenv(p)
        self.assertNotIn("NETCHECK_TEST_A", set_keys)        # it was left alone
        self.assertEqual(os.environ["NETCHECK_TEST_A"], "from-shell")

    def test_override_true_wins(self):
        os.environ["NETCHECK_TEST_A"] = "from-shell"
        p = self._write("NETCHECK_TEST_A=from-file")
        load_dotenv(p, override=True)
        self.assertEqual(os.environ["NETCHECK_TEST_A"], "from-file")

    def test_missing_file_returns_empty_and_does_not_raise(self):
        self.assertEqual(load_dotenv(Path(tempfile.gettempdir()) / "definitely-not-here.env"), [])

    def test_find_dotenv_walks_up_to_a_parent(self):
        root = Path(tempfile.mkdtemp()).resolve()  # resolve: Windows 8.3 names / macOS /var symlink
        (root / ".env").write_text("NETCHECK_TEST_B=1", encoding="utf-8")
        nested = root / "a" / "b"
        nested.mkdir(parents=True)
        found = find_dotenv(nested)
        self.assertEqual(found, root / ".env")


if __name__ == "__main__":
    unittest.main()
