"""A link planted in the scanned folder must not make n0s1 overwrite the file it points at."""
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import n0s1 as cli  # noqa: E402
from n0s1 import safe_files, scanner  # noqa: E402

KEEP = "keep this"


class SafeFilesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.victim = os.path.join(tmp.name, "notes.txt")
        with open(self.victim, "w") as f:
            f.write(KEEP)
        self.repo = os.path.join(tmp.name, "repo")
        os.mkdir(self.repo)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.repo)

    def _plant(self, name):
        try:
            os.symlink(self.victim, name)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")

    def _assert_victim_untouched(self):
        with open(self.victim) as f:
            self.assertEqual(f.read(), KEEP)

    def _scan(self, *argv):
        with open("a.txt", "w") as f:
            f.write("hello")
        previous = scanner.DEBUG if hasattr(scanner, "DEBUG") else False
        self.addCleanup(setattr, scanner, "DEBUG", previous)
        with patch.object(sys, "argv", ["n0s1", "local_scan", "--path", ".", "--private", *argv]):
            cli.main()

    def test_reports_replace_a_planted_link(self):
        for report_format in ("n0s1", "sarif", "gitlab"):
            with self.subTest(report_format=report_format):
                if os.path.lexists("n0s1_report.json"):
                    os.remove("n0s1_report.json")
                if report_format == "sarif":    # it merges into an existing SARIF file
                    with open(self.victim, "w") as f:
                        f.write("{}")
                self._plant("n0s1_report.json")
                self._scan("--report-format", report_format)
                with open(self.victim) as f:
                    self.assertEqual(f.read(), "{}" if report_format == "sarif" else KEEP)
                self.assertFalse(os.path.islink("n0s1_report.json"))
                with open("n0s1_report.json") as f:
                    self.assertTrue(json.load(f))
                with open(self.victim, "w") as f:
                    f.write(KEEP)

    def test_a_link_to_a_missing_file_does_not_create_it(self):
        os.remove(self.victim)
        self._plant("n0s1_report.json")
        self._scan()
        self.assertFalse(os.path.exists(self.victim))
        self.assertTrue(os.path.isfile("n0s1_report.json"))

    def test_analyze(self):
        self._plant("n0s1_report.json.tmp")
        report = {"uuid": "u-1", "findings": {}}
        scanner.SecretScanner()._save_report("n0s1_report.json", report, report, {})
        self._assert_victim_untouched()
        with open("n0s1_report.json") as f:
            self.assertEqual(json.load(f)["uuid"], "u-1")

    def test_map_file(self):
        self._plant("n0s1_map.json")
        with patch.object(scanner.SecretScanner, "get_controller_mapping", return_value={"levels": 1}):
            self._scan("--map", "1")
        self._assert_victim_untouched()
        with open("n0s1_map.json") as f:
            self.assertEqual(json.load(f), {"levels": 1})

    def test_debug_log_is_not_written_through_a_link(self):
        self._plant("n0s1_debug.log")
        with patch.object(scanner, "DEBUG", True, create=True), self.assertLogs(level="WARNING") as logs:
            scanner.log_message("secret detail")
        self._assert_victim_untouched()
        self.assertIn("symbolic link", logs.output[0])

    def test_debug_log_has_one_header(self):
        for line in ("one\n", "two\n"):
            safe_files.append_text("log", line, header="header\n")
        with open("log") as f:
            self.assertEqual(f.read(), "header\none\ntwo\n")

    def test_no_temporary_file_is_left(self):
        safe_files.write_text("r.json", "{}")
        with patch.object(safe_files.os, "replace", side_effect=OSError), self.assertRaises(OSError):
            safe_files.write_text("new.json", "{}")
        self.assertEqual(os.listdir("."), ["r.json"])

    def test_a_file_that_cannot_be_replaced_is_written_in_place(self):
        safe_files.write_text("r.json", "a longer old report")
        with patch.object(safe_files.os, "replace", side_effect=OSError("busy")):   # Docker bind mount
            safe_files.write_text("r.json", "new")
        with open("r.json") as f:
            self.assertEqual(f.read(), "new")
        self.assertEqual(os.listdir("."), ["r.json"])

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_permissions(self):
        with open("plain", "w"):
            pass
        safe_files.write_text("new", "x")
        self.assertEqual(os.stat("new").st_mode, os.stat("plain").st_mode)
        os.chmod("new", 0o600)
        safe_files.write_text("new", "y")
        self.assertEqual(stat.S_IMODE(os.stat("new").st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
