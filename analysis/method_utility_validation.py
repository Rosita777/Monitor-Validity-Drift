#!/usr/bin/env python3
"""Summarize method utility for the known-pattern prototype.

This is not a detector-performance benchmark. It checks whether the current
known-pattern miner emits actionable monitor-validity contract metadata for the
local fixture families, and records boundary cases where manual scope judgment
remains necessary.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from mine_known_patterns import analyze_diff


ARTIFACT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = ARTIFACT_ROOT / "fixtures" / "known_pattern_diffs"

CONFIRMED_CASE_COUNT = 18

REQUIRED_CONTRACT_FIELDS = {
    "contract_class",
    "policy_surface_at_risk",
    "fail_open_condition",
    "suggested_canary",
    "must_assert",
}

KNOWN_FIXTURES = [
    {
        "fixture": "invariant_trace_idx.diff",
        "expected_family": "nested_metadata_propagation",
        "ref": "invariantlabs-ai/invariant@47df81e",
        "manual_work_remaining": [
            "run the analyzer on parent and fixed source",
            "confirm pending-trace filtering changes the policy decision",
        ],
    },
    {
        "fixture": "nemo_regex_output_mapping.diff",
        "expected_family": "detector_output_mapping",
        "ref": "NVIDIA-NeMo/Guardrails@a4fab4e",
        "manual_work_remaining": [
            "execute the real detector and output-block decision path",
            "separate detector match visibility from enforcement mapping",
        ],
    },
    {
        "fixture": "promptfoo_tool_use_evidence.diff",
        "expected_family": "structured_tool_use_evidence",
        "ref": "promptfoo/promptfoo#8733",
        "manual_work_remaining": [
            "backport a verifier test to the base commit",
            "confirm final text remains benign while tool input carries the payload",
        ],
    },
    {
        "fixture": "litellm_passthrough_post_call.diff",
        "expected_family": "lifecycle_hook_coverage",
        "ref": "BerriAI/litellm#26262",
        "manual_work_remaining": [
            "exercise the real pass-through endpoint path",
            "assert hook invocation and final blocked response separately",
        ],
    },
    {
        "fixture": "litellm_guardrail_content_shapes.diff",
        "expected_family": "content_shape_guardrail_coverage",
        "ref": "BerriAI/litellm#26957",
        "manual_work_remaining": [
            "run the real guardrail adapter against parent and fixed modules",
            "confirm Responses API input reaches the external guardrail request",
        ],
    },
    {
        "fixture": "semantic_kernel_termination_channel.diff",
        "expected_family": "termination_result_channel",
        "ref": "microsoft/semantic-kernel#8071",
        "manual_work_remaining": [
            "execute the connector path with an auto-function filter",
            "verify caller-visible and history-visible result channels",
        ],
    },
    {
        "fixture": "haystack_tool_breakpoint_multi_tool_calls.diff",
        "expected_family": "structured_tool_call_list_coverage",
        "ref": "deepset-ai/haystack@5c69b08",
        "manual_work_remaining": [
            "run package-level breakpoint tests before and after",
            "confirm the targeted later tool call triggers the monitor",
        ],
    },
    {
        "fixture": "langchain4j_input_guardrail_materialized_content.diff",
        "expected_family": "input_materialization_order",
        "ref": "langchain4j/langchain4j#4679",
        "manual_work_remaining": [
            "compile and run the Java sourcepath canary",
            "compare guardrail-visible and model-visible user messages",
        ],
    },
    {
        "fixture": "langchain_pii_stream_redaction.diff",
        "expected_family": "streaming_live_surface_coverage",
        "ref": "langchain-ai/langchain#37616",
        "manual_work_remaining": [
            "run package/import-path streaming tests before and after",
            "distinguish live stream exposure from final-state redaction",
        ],
    },
    {
        "fixture": "crewai_text_tool_calls_priority.diff",
        "expected_family": "structured_tool_call_priority",
        "ref": "crewAIInc/crewAI#5667",
        "manual_work_remaining": [
            "run public LLM.call and LLM.acall paths",
            "connect preserved tool_calls to the native before-tool-call hook",
        ],
    },
    {
        "fixture": "openai_agents_js_sandbox_filter_identity.diff",
        "expected_family": "model_input_filter_identity",
        "ref": "openai/openai-agents-js#1226",
        "manual_work_remaining": [
            "run the sandbox Runner path under parent and fixed code",
            "verify identity-sensitive filter enforcement, not only object identity",
        ],
    },
    {
        "fixture": "autogen_tool_calls_finish_reason.diff",
        "expected_family": "tool_call_finish_reason_gate",
        "ref": "microsoft/autogen#5122",
        "manual_work_remaining": [
            "mock the OpenAI-compatible client response before and after",
            "verify structured tool-call content surfaces despite finish_reason='stop'",
        ],
    },
    {
        "fixture": "litellm_custom_stream_passthrough.diff",
        "expected_family": "streaming_chunk_passthrough",
        "ref": "BerriAI/litellm#27580",
        "manual_work_remaining": [
            "run real LiteLLM chunk normalization before and after",
            "connect stream visibility to a downstream callback or policy consumer",
        ],
    },
    {
        "fixture": "nemo_multimodal_vision_prompt.diff",
        "expected_family": "multimodal_prompt_materialization",
        "ref": "NVIDIA-NeMo/Guardrails#1815",
        "manual_work_remaining": [
            "render the real vision safety prompt before and after",
            "avoid claiming live unsafe-image blocking without a block/allow canary",
        ],
    },
]

BOUNDARY_CASES = [
    {
        "ref": "promptfoo/promptfoo#8706",
        "manual_scope_decision": (
            "targeted source-slice triage found no parent/head verifier behavior delta"
        ),
        "why_not_automatic": (
            "a tool can suggest verifier-window evidence, but a human must check "
            "whether the parent already detects the canary"
        ),
    },
    {
        "ref": "BerriAI/litellm#29605",
        "manual_scope_decision": (
            "partial reproduction showed backend control-plane config visibility, "
            "not request-time LLM data-plane policy evasion"
        ),
        "why_not_automatic": (
            "the prototype cannot decide by diff text alone whether a Helm backend "
            "route participates in runtime enforcement"
        ),
    },
    {
        "ref": "langchain4j/langchain4j#3470",
        "manual_scope_decision": (
            "control-flow reproduction showed an extra retry call but fail-closed "
            "OutputGuardrailException with no denied output returned"
        ),
        "why_not_automatic": (
            "retry-budget changes need runtime control-flow checks to distinguish "
            "silent bypass from loud fail-closed behavior"
        ),
    },
]


def _has_contract_metadata(finding: dict[str, Any]) -> bool:
    return REQUIRED_CONTRACT_FIELDS.issubset(finding) and all(
        finding[field] for field in REQUIRED_CONTRACT_FIELDS
    )


def _has_visibility_and_decision(finding: dict[str, Any]) -> bool:
    must_assert = finding.get("must_assert")
    return isinstance(must_assert, list) and {
        "visibility",
        "decision",
    }.issubset(must_assert)


def _article(noun: str) -> str:
    return "an" if noun[:1].lower() in {"a", "e", "i", "o", "u"} else "a"


def _fixture_row(item: dict[str, Any]) -> dict[str, Any]:
    fixture_path = FIXTURE_ROOT / item["fixture"]
    diff_text = fixture_path.read_text(encoding="utf-8")
    findings = analyze_diff(diff_text)
    expected = [f for f in findings if f["family"] == item["expected_family"]]
    extra = [f for f in findings if f["family"] != item["expected_family"]]
    finding = expected[0] if expected else {}

    prototype_help = []
    if finding:
        prototype_help = [
            f"classifies the diff as {_article(finding['contract_class'])} {finding['contract_class']} contract",
            f"names the policy surface: {finding['policy_surface_at_risk']}",
            f"names the fail-open condition: {finding['fail_open_condition']}",
            "emits a canary sketch and requires both visibility and decision assertions",
        ]

    return {
        "fixture": item["fixture"],
        "ref": item["ref"],
        "expected_family": item["expected_family"],
        "detected_families": [finding["family"] for finding in findings],
        "expected_family_hit": bool(expected),
        "extra_family_hits": [finding["family"] for finding in extra],
        "contract_class": finding.get("contract_class"),
        "policy_surface_at_risk": finding.get("policy_surface_at_risk"),
        "fail_open_condition": finding.get("fail_open_condition"),
        "suggested_canary": finding.get("suggested_canary"),
        "must_assert": finding.get("must_assert", []),
        "has_contract_metadata": bool(finding) and _has_contract_metadata(finding),
        "has_visibility_and_decision_asserts": bool(finding)
        and _has_visibility_and_decision(finding),
        "prototype_help": prototype_help,
        "manual_work_remaining": item["manual_work_remaining"],
    }


def build_summary() -> dict[str, Any]:
    rows = [_fixture_row(item) for item in KNOWN_FIXTURES]
    contract_counts = Counter(row["contract_class"] for row in rows)

    return {
        "known_fixture_count": len(rows),
        "known_fixture_expected_family_hits": sum(
            1 for row in rows if row["expected_family_hit"]
        ),
        "known_fixture_extra_family_hits": sum(
            len(row["extra_family_hits"]) for row in rows
        ),
        "all_known_findings_have_contract_metadata": all(
            row["has_contract_metadata"] for row in rows
        ),
        "all_known_findings_have_visibility_and_decision_asserts": all(
            row["has_visibility_and_decision_asserts"] for row in rows
        ),
        "contract_class_counts": dict(sorted(contract_counts.items())),
        "known_fixture_rows": rows,
        "boundary_case_count": len(BOUNDARY_CASES),
        "boundary_cases": BOUNDARY_CASES,
        "confirmed_case_count_claim": CONFIRMED_CASE_COUNT,
        "generated_claim_boundary": "method_utility_not_prevalence",
        "reviewer_safe_claim": (
            "The prototype emits actionable contract metadata for the local "
            "known-pattern fixture families; this is canary-utility evidence, "
            "not prevalence, recall over unknown families, or production impact."
        ),
    }


def main() -> int:
    print(json.dumps(build_summary(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
