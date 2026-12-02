import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import notify


class NotificationTests(unittest.TestCase):
    def test_counts_high_and_critical_across_hosts(self):
        summary = {"hosts": [
            {"counts": {"HIGH": 2, "CRITICAL": 0}},
            {"counts": {"HIGH": 1, "CRITICAL": 1}},
        ]}
        body = notify.notification_body(summary, "owner/private-reports")
        self.assertIn("Critical: 1", body)
        self.assertIn("High: 3", body)
        self.assertIn("https://github.com/owner/private-reports/blob/main/LATEST.md", body)

    def test_no_alert_for_lower_severities_or_empty_hosts(self):
        self.assertIsNone(notify.notification_body({"hosts": []}, "owner/repo"))
        self.assertIsNone(notify.notification_body({"hosts": [
            {"counts": {"HIGH": 0, "CRITICAL": 0, "MEDIUM": 7}},
        ]}, "owner/repo"))

    def test_invalid_count_is_rejected(self):
        with self.assertRaises(ValueError):
            notify.notification_body({"hosts": [
                {"counts": {"HIGH": True, "CRITICAL": 0}},
            ]}, "owner/repo")

    def run_main(self, summary, returncode=0):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            path.write_text(json.dumps(summary), encoding="utf-8")
            with patch.object(sys, "argv", ["notify.py", str(path), "owner/repo", "123"]), \
                 patch.object(notify.subprocess, "run", return_value=subprocess.CompletedProcess([], returncode)) as run:
                result = notify.main()
                return result, run

    def test_posts_comment_for_high(self):
        result, run = self.run_main({"hosts": [{"counts": {"HIGH": 1, "CRITICAL": 0}}]})
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.args[0],
                         ["gh", "issue", "comment", "123", "--repo", "owner/repo", "--body-file", "-"])
        self.assertIn("High: 1", run.call_args.kwargs["input"])

    def test_no_comment_without_serious_findings(self):
        result, run = self.run_main({"hosts": []})
        self.assertEqual(result, 0)
        run.assert_not_called()

    def test_failed_comment_fails_notification(self):
        result, _ = self.run_main({"hosts": [{"counts": {"HIGH": 0, "CRITICAL": 1}}]}, 1)
        self.assertEqual(result, 1)

    def test_missing_summary_fails(self):
        with patch.object(sys, "argv", ["notify.py", "/nonexistent/summary.json", "owner/repo", "1"]):
            self.assertEqual(notify.main(), 1)


if __name__ == "__main__":
    unittest.main()
