#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 OUT_DIR" >&2
  exit 2
fi

OUT_DIR="$1"
mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

download_and_extract() {
  local label="$1"
  local url="$2"
  local archive="$3"

  if [[ -f "$archive" ]]; then
    echo "$label archive already exists"
  else
    echo "downloading $label"
    curl -L -o "$archive" "$url"
  fi
  echo "extracting $label"
  tar -xzf "$archive"
}

download_and_extract \
  "Invariant parent" \
  "https://codeload.github.com/invariantlabs-ai/invariant/tar.gz/13a41ed8daab6e6283116eabf42feed2ce2ea495" \
  "invariant-parent.tar.gz"

download_and_extract \
  "Invariant fixed" \
  "https://codeload.github.com/invariantlabs-ai/invariant/tar.gz/47df81edf3c70ddd451abfa675bdc235354a23cf" \
  "invariant-fixed.tar.gz"

download_and_extract \
  "NeMo Guardrails parent" \
  "https://codeload.github.com/NVIDIA-NeMo/Guardrails/tar.gz/6cca4e44ce5d82bd6718e8bfd6c68ad2c70b79b7" \
  "nemo-parent.tar.gz"

download_and_extract \
  "NeMo Guardrails fixed" \
  "https://codeload.github.com/NVIDIA-NeMo/Guardrails/tar.gz/a4fab4e757ff65769131807782eb561ef749c067" \
  "nemo-fixed.tar.gz"

echo "downloaded source revisions under $OUT_DIR"
