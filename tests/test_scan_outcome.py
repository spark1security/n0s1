"""scan(): only a usage call without a key, mode/upload outcome, max_items, local excludes,
stopping a running scan, and who sends an approved revocation."""
import os
import sys
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import scanner  # noqa: E402
from n0s1.controllers import local_filesystem_controller as lfc  # noqa: E402

SAMPLE_MATCH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"   # GitHub PAT shape, not a real token


def _tree(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def _local(path, **kw):
    s = scanner.SecretScanner(target="local_scan", scan_path=str(path), **kw)
    return s


def _scanned_files(report):
    return sorted({os.path.basename(f.get("url", "")).split("#")[0] for f in (report.get("findings") or {}).values()})


class NoKeyTest(unittest.TestCase):
    def _scan_without_key(self, post, **kw):
        with TemporaryDirectory() as d, patch.dict(os.environ, {}, clear=False):
            os.environ.pop("N0S1_TOKEN", None)
            _tree(Path(d), {"a.txt": f"token = {SAMPLE_MATCH}\n"})
            with patch.object(scanner.spark1.Spark1, "_post_request", post):
                s = _local(d, **kw)
                report = s.scan()
        self.assertEqual((s.mode, s.uploaded, s.connection_warning), ("community", False, None))
        self.assertEqual(len(report["findings"]), 1)

    def test_without_a_key_only_usage_is_sent(self):
        # Even a 200 with a token doesn't turn a scan without a key into professional mode.
        for response in (MagicMock(status_code=401),
                         MagicMock(status_code=200, json=lambda: {"token": "x"})):
            post = MagicMock(return_value=response)
            self._scan_without_key(post)
            post.assert_called_once()
            self.assertTrue(post.call_args.args[0].endswith("/api/v1/auth"))
            self.assertEqual(post.call_args.kwargs, {
                "json": {"scan_target": "local_scan", "report_format": "n0s1"},
                "timeout": scanner.USAGE_TIMEOUT})

    def test_unreachable_backend_does_not_fail_the_scan(self):
        self._scan_without_key(MagicMock(side_effect=ConnectionError("offline")))

    def test_private_sends_nothing(self):
        post = MagicMock()
        self._scan_without_key(post, private=True)
        post.assert_not_called()

    def test_rejected_key_warns_and_keeps_the_report_local(self):
        client = MagicMock()
        client.is_connected.return_value = False
        client.base_url = "https://n0s1.example"
        with TemporaryDirectory() as d:
            _tree(Path(d), {"a.txt": f"token = {SAMPLE_MATCH}\n"})
            with patch.object(scanner.spark1, "Spark1", return_value=client):
                s = _local(d, n0s1_token="bad")
                report = s.scan()
        self.assertEqual((s.mode, s.uploaded), ("community", False))
        self.assertIn("rejected it or could not be reached", s.connection_warning)
        client.upload_report.assert_not_called()
        self.assertEqual(len(report["findings"]), 1)

    def test_failed_upload_keeps_the_findings(self):
        client = MagicMock()
        client.is_connected.return_value = True
        client.upload_report.return_value = None          # e.g. the request raised
        client.last_upload_ok = False
        with TemporaryDirectory() as d:
            _tree(Path(d), {"a.txt": f"token = {SAMPLE_MATCH}\n"})
            with patch.object(scanner.spark1, "Spark1", return_value=client):
                s = _local(d, n0s1_token="good")
                report = s.scan()
        self.assertEqual((s.mode, s.uploaded), ("professional", False))
        self.assertIsNotNone(report)
        self.assertEqual(len(report["findings"]), 1)

    def test_successful_upload_is_reported(self):
        client = MagicMock()
        client.is_connected.return_value = True
        client.upload_report.side_effect = lambda r, **kw: {**r, "uuid": "backend-uuid"}
        client.last_upload_ok = True
        with TemporaryDirectory() as d:
            _tree(Path(d), {"a.txt": f"token = {SAMPLE_MATCH}\n"})
            with patch.object(scanner.spark1, "Spark1", return_value=client):
                s = _local(d, n0s1_token="good")
                report = s.scan()
        self.assertEqual((s.mode, s.uploaded, report["uuid"]), ("professional", True, "backend-uuid"))


class LocalScanLimitsTest(unittest.TestCase):
    def setUp(self):
        os.environ.pop("N0S1_TOKEN", None)

    def test_default_excludes(self):
        with TemporaryDirectory() as d:
            _tree(Path(d), {
                "app.py": f"k = '{SAMPLE_MATCH}'\n",
                "node_modules/pkg/index.js": f"k = '{SAMPLE_MATCH}'\n",
                "dist/bundle.js": f"k = '{SAMPLE_MATCH}'\n",
                ".git/objects/ab/cdef": f"k = '{SAMPLE_MATCH}'\n",
                ".git/config": f"url = https://x:{SAMPLE_MATCH}@github.com/o/r\n",
            })
            report = _local(d).scan()
            self.assertEqual(_scanned_files(report), ["app.py", "config"])
            everything = _scanned_files(_local(d, default_excludes=False).scan())
            self.assertIn("cdef", everything)        # .git/objects
            self.assertIn("bundle.js", everything)   # dist
            extra = _local(d, exclude=["app.py"]).scan()
            self.assertEqual(_scanned_files(extra), ["config"])

    def test_max_items_caps_the_scan(self):
        with TemporaryDirectory() as d:
            _tree(Path(d), {f"f{i}.txt": f"k = '{SAMPLE_MATCH}'\n" for i in range(5)})
            report = _local(d, max_items=2).scan()
        self.assertEqual(len(report["findings"]), 2)

    def test_a_set_stop_event_stops_the_scan(self):
        with TemporaryDirectory() as d:
            _tree(Path(d), {f"f{i}.txt": "nothing here\n" for i in range(3)})
            s = _local(d)
            s.stop_event = threading.Event()
            s.stop_event.set()
            with self.assertRaises(scanner.ScanCancelled):
                s.scan()

    def test_excludes_for(self):
        self.assertIn("node_modules", lfc.excludes_for())
        self.assertEqual(lfc.excludes_for(["build/", " "], defaults=False), frozenset({"build"}))


class RevocationSenderTest(unittest.TestCase):
    @staticmethod
    def _report(*revs):
        return {"findings": {f"f{i}": {"ai_report": {"revocation": r}} for i, r in enumerate(revs)}}

    def test_backend_sends(self):
        self.assertTrue(scanner._revocation_sent_by_backend(
            self._report({"state": "approved", "sent_by": "backend"}, {"state": "executing"})))

    def test_cli_or_older_backend_needs_the_user(self):
        self.assertFalse(scanner._revocation_sent_by_backend(self._report({"state": "approved", "sent_by": "cli"})))
        self.assertFalse(scanner._revocation_sent_by_backend(self._report({"state": "approved"})))


class McpMaxItemsTest(unittest.TestCase):
    def test_scan_tools_pass_private_to_the_scanner(self):
        from n0s1.mcp_tools import tools
        calls = {
            tools.scan_jira: ["https://x"], tools.scan_confluence: ["https://x"],
            tools.scan_zendesk: ["https://x"], tools.scan_github: ["o/r"], tools.scan_gitlab: ["o/r"],
            tools.scan_slack: [], tools.scan_asana: [], tools.scan_linear: [], tools.scan_wrike: [],
        }
        for tool, args in calls.items():
            with self.subTest(tool.__name__), patch.object(tools, "_run_platform_scan") as run:
                tool(*args, private=True, ctx=MagicMock())
                tool(*args, ctx=MagicMock())
                self.assertIs(run.call_args_list[0].args[1]["private"], True)
                self.assertNotIn("private", run.call_args_list[1].args[1])

    def test_scan_tools_pass_max_items_to_the_scanner(self):
        from n0s1.mcp_tools import tools
        with patch.object(tools, "_run_platform_scan", return_value="ok") as run:
            tools.scan_confluence("https://acme.atlassian.net", api_key="k", email="e", max_items=3,
                                  ctx=MagicMock())
            tools.scan_slack(api_key="k", ctx=MagicMock())
        self.assertEqual(run.call_args_list[0].args[1]["max_items"], 3)
        self.assertNotIn("max_items", run.call_args_list[1].args[1])


if __name__ == "__main__":
    unittest.main()


class ScanOutcomeTest(unittest.TestCase):
    def test_outcome_fields(self):
        from n0s1.mcp_tools.tools import scan_outcome
        s = MagicMock(mode="professional", uploaded=False, connection_warning=None)
        self.assertEqual(scan_outcome(s)["uploaded"], False)
        self.assertIn("could not be uploaded", scan_outcome(s)["message"])
        self.assertEqual(scan_outcome(MagicMock()), {"mode": None, "uploaded": None, "message": None})


class StopEventThroughContextTest(unittest.TestCase):
    def test_a_cancelled_platform_scan_fails_with_a_message(self):
        from n0s1.mcp_tools import tools
        from n0s1.mcp_tools.context import ToolContext
        stop = threading.Event()
        stop.set()
        seen = {}

        class FakeScanner:
            def __init__(self, **kw):
                self.stop_event = None
            def scan(self):
                seen["stop_event"] = self.stop_event
                raise scanner.ScanCancelled("Scan stopped after 0 item(s).")

        with patch.object(tools._scanner, "SecretScanner", FakeScanner):
            result = tools.scan_slack(api_key="k", ctx=ToolContext(stop_event=stop))
        self.assertIs(seen["stop_event"], stop)
        self.assertEqual(result.status, "failed")
        self.assertIn("Scan stopped", result.message)
