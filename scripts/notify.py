#!/usr/bin/env python3
"""Notify subscribers of the private reports issue about serious findings."""

import json
import subprocess
import sys
from pathlib import Path


def notification_body(summary, repo):
    counts = {"HIGH": 0, "CRITICAL": 0}
    for host in summary["hosts"]:
        for severity in counts:
            value = host["counts"][severity]
            if type(value) is not int or value < 0:
                raise ValueError("Invalid finding count")
            counts[severity] += value
    if not any(counts.values()):
        return None
    return (
        "High-severity security findings detected in the latest scan.\n\n"
        f"- Critical: {counts['CRITICAL']}\n"
        f"- High: {counts['HIGH']}\n\n"
        f"[View the latest private report](https://github.com/{repo}/blob/main/LATEST.md)"
    )


def main():
    if len(sys.argv) != 4:
        print("Usage: notify.py SUMMARY REPOSITORY ISSUE", file=sys.stderr)
        return 1
    summary_path, repo, issue = sys.argv[1:]
    try:
        summary = json.loads(Path(summary_path).read_text(encoding="utf-8"))
        body = notification_body(summary, repo)
    except (OSError, ValueError, KeyError, TypeError):
        print("Unable to read valid scan summary for notifications", file=sys.stderr)
        return 1
    if body is None:
        return 0
    try:
        result = subprocess.run(
            ["gh", "issue", "comment", issue, "--repo", repo, "--body-file", "-"],
            input=body,
            text=True,
            capture_output=True,
            check=False,
        )
    except OSError:
        print("Unable to send scan notification", file=sys.stderr)
        return 1
    if result.returncode:
        print("Unable to send scan notification", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
