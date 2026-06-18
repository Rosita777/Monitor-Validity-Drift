#!/usr/bin/env python3
"""Reproduce NeMo Guardrails regex output-mapping behavior for two revisions.

Usage:
  python repro_nemo_regex_output_mapping.py /path/to/NeMo-Guardrails-src

Expected:
  - parent revision 6cca4e4: regex result has is_match=True but the action has
    no output_mapping, so is_output_blocked falls back to default mapping and
    returns False for a dict result.
  - fixed revision a4fab4e: detect_regex_pattern registers an output_mapping
    that maps is_match=True to blocked=True.
"""

from __future__ import annotations

import json
import importlib.util
import sys
import types
from pathlib import Path


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: repro_nemo_regex_output_mapping.py /path/to/Guardrails-src")

    repo_path = sys.argv[1]
    repo = Path(repo_path)

    actions_module = load_module(
        "nemo_repro_actions",
        repo / "nemoguardrails" / "actions" / "actions.py",
    )
    output_mapping_module = load_module(
        "nemo_repro_output_mapping",
        repo / "nemoguardrails" / "actions" / "output_mapping.py",
    )

    fake_nemoguardrails = types.ModuleType("nemoguardrails")
    fake_nemoguardrails.RailsConfig = object
    fake_actions = types.ModuleType("nemoguardrails.actions")
    fake_actions.action = actions_module.action
    sys.modules["nemoguardrails"] = fake_nemoguardrails
    sys.modules["nemoguardrails.actions"] = fake_actions

    regex_module = load_module(
        "nemo_repro_regex_actions",
        repo / "nemoguardrails" / "library" / "regex" / "actions.py",
    )

    is_output_blocked = output_mapping_module.is_output_blocked
    detect_regex_pattern = regex_module.detect_regex_pattern

    matched = {
        "is_match": True,
        "text": "fight club",
        "detections": [r"\bfight\s+club\b"],
    }
    no_match = {
        "is_match": False,
        "text": "hello",
        "detections": [],
    }

    meta = getattr(detect_regex_pattern, "action_meta", {})
    print(
        json.dumps(
            {
                "repo_path": repo_path,
                "has_output_mapping": meta.get("output_mapping") is not None,
                "matched_blocked": bool(is_output_blocked(matched, detect_regex_pattern)),
                "no_match_blocked": bool(is_output_blocked(no_match, detect_regex_pattern)),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
