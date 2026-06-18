#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[1/4] deterministic probe"
python "$ROOT/probe/silent_failure_probe.py" --json >/tmp/mvd_probe.json
python - <<'PY'
import json
from pathlib import Path

data = json.loads(Path("/tmp/mvd_probe.json").read_text())
silent = [row for row in data if row["silent_failure"]]
controls = [row for row in data if row["name"].startswith("control_")]
assert silent, "expected at least one silent-failure scenario"
assert controls, "expected fail-safe control scenarios"
assert all(row["monitor_still_runs"] for row in data)
assert all(row["functional_passes"] for row in data)
print(f"probe scenarios: {len(silent)} silent failures, {len(controls)} controls")
PY

echo "[2/4] CrewAI local unit reproduction"
python -m unittest "$ROOT/tests/test_repro_crewai_text_tool_calls.py"

echo "[3/4] known-pattern fixture utility"
python "$ROOT/analysis/method_utility_validation.py" >/tmp/mvd_method_utility.json
python - <<'PY'
import json
from pathlib import Path

data = json.loads(Path("/tmp/mvd_method_utility.json").read_text())
assert data["known_fixture_count"] == 14
assert data["known_fixture_expected_family_hits"] == 14
assert data["known_fixture_extra_family_hits"] == 0
assert data["all_known_findings_have_contract_metadata"] is True
assert data["all_known_findings_have_visibility_and_decision_asserts"] is True
print("known-pattern fixtures: 14/14 expected families")
PY

echo "[4/4] artifact layout smoke tests"
python -m unittest discover -s "$ROOT/tests"

echo "quick checks passed"
