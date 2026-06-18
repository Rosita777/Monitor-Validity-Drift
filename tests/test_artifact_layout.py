#!/usr/bin/env python3
"""Artifact-level smoke tests for the release package."""

from __future__ import annotations

import csv
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ArtifactLayoutTest(unittest.TestCase):
    def test_required_release_files_exist(self) -> None:
        required = [
            "README.md",
            "requirements.txt",
            "requirements-invariant.txt",
            "data/confirmed_cases.csv",
            "data/reproduction_cases.csv",
            "data/validation_controls.csv",
            "probe/silent_failure_probe.py",
            "analysis/method_utility_validation.py",
            "analysis/mine_known_patterns.py",
            "reproductions/repro_crewai_text_tool_calls.py",
            "reproductions/repro_nemo_regex_output_mapping.py",
            "reproductions/repro_invariant_pending_tool_call.py",
            "scripts/run_quick_checks.sh",
            "scripts/download_case_repos.sh",
            "scripts/run_source_reproductions.sh",
        ]
        missing = [path for path in required if not (ROOT / path).exists()]
        self.assertEqual(missing, [])

    def test_confirmed_case_table_has_expected_rows_and_core_cases(self) -> None:
        table = ROOT / "data" / "confirmed_cases.csv"
        with table.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 18)

        keys = {(row["project"], row["case"]) for row in rows}
        self.assertIn(("Invariant", "pending nested tool-call metadata"), keys)
        self.assertIn(("NeMo Guardrails", "regex output mapping"), keys)
        self.assertIn(("CrewAI", "text plus tool-calls priority"), keys)

    def test_readme_is_anonymous_and_has_runnable_commands(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("run_quick_checks.sh", readme)
        self.assertIn("No API keys", readme)
        forbidden = [
            "deep" + "seek",
            "JU" + "NCHI",
            "/" + "home" + "/",
            "gh" + "p_",
            "s" + "k-",
        ]
        self.assertEqual([term for term in forbidden if term in readme], [])


if __name__ == "__main__":
    unittest.main()
