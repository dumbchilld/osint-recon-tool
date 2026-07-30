"""
Holehe integration -- checks account existence across 100+ platforms
using each platform's own public signup/password-recovery signal.

This wraps the `holehe` CLI (https://github.com/megadose/holehe) via
subprocess and parses its CSV export. It is intentionally kept separate
from the process-import path, since holehe uses trio internally while
the rest of this app runs on asyncio/threads -- mixing the two directly
gets fragile, and subprocess isolation is simpler and safer here.

Because holehe checks far more platforms than the other checkers in
this folder, and does so via password-recovery/signup flows rather
than one clean official endpoint, results here carry lower confidence
by default and are reported as a single aggregated entry rather than
one row per platform, to avoid flooding the report.
"""

import csv
import subprocess
import sys
import tempfile
import os
import glob

NAME = "Holehe (100+ platforms)"


def check(email: str, timeout: int = 60) -> dict:
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            subprocess.run(
                [
                    "holehe", email,
                    "-C",
                    "--only-used",
                    "--no-color",
                    "-T", "10",
                ],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return {
                "platform": NAME,
                "exists": None,
                "confidence": "low",
                "detail": f"Holehe scan timed out after {timeout}s.",
            }
        except FileNotFoundError:
            return {
                "platform": NAME,
                "exists": None,
                "confidence": "low",
                "detail": "Holehe is not installed in this environment.",
            }
        except Exception as e:
            return {
                "platform": NAME,
                "exists": None,
                "confidence": "low",
                "detail": f"Holehe error: {e}",
            }

        csv_files = glob.glob(os.path.join(tmpdir, "holehe_*_results.csv"))
        if not csv_files:
            return {
                "platform": NAME,
                "exists": None,
                "confidence": "low",
                "detail": "Holehe ran but produced no output file.",
            }

        found_platforms = []
        try:
            with open(csv_files[0], newline="", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if row.get("exists", "").strip().lower() == "true":
                        found_platforms.append(row.get("domain") or row.get("name"))
        except Exception as e:
            return {
                "platform": NAME,
                "exists": None,
                "confidence": "low",
                "detail": f"Could not parse Holehe results: {e}",
            }

        if found_platforms:
            preview = ", ".join(found_platforms[:8])
            more = f" and {len(found_platforms) - 8} more" if len(found_platforms) > 8 else ""
            return {
                "platform": NAME,
                "exists": True,
                "confidence": "medium",
                "detail": f"Account signals found on: {preview}{more}.",
            }

        return {
            "platform": NAME,
            "exists": False,
            "confidence": "medium",
            "detail": "No account signals found across checked platforms (many may have been rate-limited).",
        }