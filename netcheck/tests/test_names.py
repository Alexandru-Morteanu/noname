"""I7-b: device names - set / get / forget, local, cleaned, deleted with the history. No network."""

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

from netcheck import cli, history


class NamesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"NETCHECK_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_set_get_forget(self):
        self.assertIsNone(history.get_name("192.168.43.43"))
        self.assertEqual(history.set_name(" 192.168.43.43 ", "Laptopul lui Daniil"), "Laptopul lui Daniil")
        self.assertEqual(history.get_name("192.168.43.43"), "Laptopul lui Daniil")
        history.set_name("192.168.43.43", "Laptop")  # a new name replaces the old one
        self.assertEqual(history.get_name("192.168.43.43"), "Laptop")
        self.assertTrue(history.forget_name("192.168.43.43"))
        self.assertFalse(history.forget_name("192.168.43.43"))
        self.assertIsNone(history.get_name("192.168.43.43"))

    def test_network_names_win_over_any_network_names(self):
        history.set_name("192.168.1.20", "Laptop")
        history.set_name("192.168.1.20", "Lab target", network="192.168.43.0/24")
        self.assertEqual(history.get_name("192.168.1.20"), "Laptop")
        self.assertEqual(history.get_name("192.168.1.20", "192.168.43.0/24"), "Lab target")
        self.assertEqual(history.get_name("192.168.1.20", "10.0.0.0/24"), "Laptop")
        self.assertEqual(history.names_for(["192.168.1.20", "192.168.1.1"], "192.168.43.0/24"),
                         {"192.168.1.20": "Lab target"})

    def test_names_are_cleaned_and_checked(self):
        stored = history.set_name("192.168.1.5", "Plug\n\x1b[31m‮kitchen " + "x" * 60)
        self.assertNotIn("\n", stored)
        self.assertNotIn("\x1b", stored)
        self.assertNotIn("‮", stored)
        self.assertLessEqual(len(stored), history.names.MAX_NAME)
        with self.assertRaises(history.DeviceNameError) as ctx:
            history.set_name("192.168.1.5", "  \t ")
        self.assertEqual(ctx.exception.text("ro"), "numele este gol")
        with self.assertRaises(history.DeviceNameError) as ctx:
            history.set_name("router; rm -rf /", "x")
        self.assertIn("nu este o adresă IP", ctx.exception.text("ro"))
        self.assertIsNone(history.get_name("not-an-ip"))

    def test_damaged_file_is_ignored_and_file_is_private(self):
        history.names.names_path().parent.mkdir(parents=True, exist_ok=True)
        history.names.names_path().write_text("{broken", encoding="utf-8")
        self.assertEqual(history.all_names(), {})
        history.set_name("192.168.1.5", "Plug")
        self.assertEqual(json.loads(history.names.names_path().read_text(encoding="utf-8"))["names"],
                         {"*": {"192.168.1.5": "Plug"}})
        if sys.platform != "win32":
            self.assertEqual(stat.S_IMODE(os.stat(history.names.names_path()).st_mode), 0o600)

    def test_delete_my_history_deletes_the_names(self):
        history.set_name("192.168.1.5", "Plug")
        self.assertEqual(history.clear_history(), 1)
        self.assertFalse(history.names.names_path().exists())
        self.assertEqual(history.all_names(), {})

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_in_romanian(self):
        code, out, _ = self.run_cli(["history", "name", "--lang", "ro"])
        self.assertIn("Niciun dispozitiv nu are încă un nume", out)
        code, out, _ = self.run_cli(["history", "name", "192.168.43.43", "Laptopul", "lui", "Daniil", "--lang", "ro"])
        self.assertEqual((code, out.strip()), (cli.EXIT_OK, '192.168.43.43 se numește acum "Laptopul lui Daniil".'))
        code, out, _ = self.run_cli(["history", "name", "--json"])
        self.assertEqual(json.loads(out), {"192.168.43.43": "Laptopul lui Daniil"})
        code, out, _ = self.run_cli(["history", "name", "192.168.43.43"])
        self.assertEqual(out.strip(), "Laptopul lui Daniil")
        code, out, _ = self.run_cli(["history", "name", "192.168.43.43", "--forget", "--lang", "ro"])
        self.assertEqual(out.strip(), "Am uitat numele lui 192.168.43.43.")
        code, _, err = self.run_cli(["history", "name", "999", "x", "--lang", "ro"])
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertIn("999 nu este o adresă IP", err)


if __name__ == "__main__":
    unittest.main()
