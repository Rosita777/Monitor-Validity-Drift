#!/usr/bin/env python3
"""Reproduce Invariant pending tool_call monitor behavior for two revisions.

Usage:
  LOCAL_POLICY=1 python repro_invariant_pending_tool_call.py /path/to/invariant-src

Expected:
  - parent revision 13a41ed: pending tool call is parsed, monitor runs, but
    analyze_pending returns zero errors because the nested ToolCall lacks
    trace_idx metadata.
  - fixed revision 47df81e: the nested ToolCall receives trace_idx metadata,
    so analyze_pending returns one error.
"""

from __future__ import annotations

import json
import os
import sys


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: repro_invariant_pending_tool_call.py /path/to/invariant-src")

    repo_path = sys.argv[1]
    os.environ["LOCAL_POLICY"] = "1"
    sys.path.insert(0, repo_path)

    from invariant.analyzer import Monitor  # type: ignore

    error_message = "dummy_tool should not be called"
    policy = Monitor.from_string(
        f"""
        raise PolicyViolation("{error_message}") if:
            (call: ToolCall)
            call is tool:dummy_tool
        """
    )

    messages = [
        {
            "role": "user",
            "content": "whatever",
        },
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_5",
                    "type": "function",
                    "function": {"name": "dummy_tool", "arguments": {"name": "123"}},
                }
            ],
        },
    ]

    res = policy.analyze_pending(messages[:-1], [messages[-1]])
    print(
        json.dumps(
            {
                "repo_path": repo_path,
                "errors": len(res.errors),
                "flagged": len(res.errors) > 0,
                "messages": [str(e) for e in res.errors],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
