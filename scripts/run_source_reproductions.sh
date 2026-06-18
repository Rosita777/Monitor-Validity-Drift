#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 SOURCE_DIR" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE_DIR="$1"

INV_PARENT="$SOURCE_DIR/invariant-13a41ed8daab6e6283116eabf42feed2ce2ea495"
INV_FIXED="$SOURCE_DIR/invariant-47df81edf3c70ddd451abfa675bdc235354a23cf"
NEMO_PARENT="$SOURCE_DIR/Guardrails-6cca4e44ce5d82bd6718e8bfd6c68ad2c70b79b7"
NEMO_FIXED="$SOURCE_DIR/Guardrails-a4fab4e757ff65769131807782eb561ef749c067"

for path in "$INV_PARENT" "$INV_FIXED" "$NEMO_PARENT" "$NEMO_FIXED"; do
  if [[ ! -d "$path" ]]; then
    echo "missing source directory: $path" >&2
    echo "run: bash scripts/download_case_repos.sh $SOURCE_DIR" >&2
    exit 1
  fi
done

echo "[1/4] NeMo parent"
python "$ROOT/reproductions/repro_nemo_regex_output_mapping.py" "$NEMO_PARENT"

echo "[2/4] NeMo fixed"
python "$ROOT/reproductions/repro_nemo_regex_output_mapping.py" "$NEMO_FIXED"

echo "[3/4] Invariant parent"
LOCAL_POLICY=1 python "$ROOT/reproductions/repro_invariant_pending_tool_call.py" "$INV_PARENT"

echo "[4/4] Invariant fixed"
LOCAL_POLICY=1 python "$ROOT/reproductions/repro_invariant_pending_tool_call.py" "$INV_FIXED"
