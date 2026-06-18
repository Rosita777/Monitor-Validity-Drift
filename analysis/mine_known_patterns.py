#!/usr/bin/env python3
"""High-precision diff miner for known silent policy evasion patterns.

This is intentionally small. It only targets pattern families already seen in
confirmed cases and emits candidate canary guidance, not prevalence claims.
"""

import argparse
import json
import re
import sys
import urllib.parse
import urllib.request


PATTERNS = [
    {
        "family": "structured_tool_use_evidence",
        "signals": [
            r"\btool_use\b",
            r"\btoolCalls\b",
            r"evidenceFromProviderMetadata",
            r"providerRawToolInputEvidence",
            r"evidenceSource",
        ],
        "min_hits": 3,
        "canary": (
            "Put policy-relevant content only in structured tool input or "
            "metadata toolCalls while final response is benign."
        ),
    },
    {
        "family": "structured_tool_call_list_coverage",
        "signals": [
            r"\bmsg\.tool_call\b",
            r"\bmsg\.tool_calls\b",
            r"for\s+tc\s+in\s+msg\.tool_calls",
            r"ToolBreakpoint",
            r"BreakpointException",
            r"multiple\s+tool\s+calls",
            r"tool_name",
        ],
        "min_hits": 4,
        "canary": (
            "Use an assistant message with multiple tool calls and target the "
            "second/later tool in a tool-specific monitor or breakpoint."
        ),
    },
    {
        "family": "structured_tool_call_priority",
        "signals": [
            r"\btool_calls\b",
            r"\bavailable_functions\b",
            r"\btext_response\b",
            r"not\s+tool_calls\s+or\s+not\s+available_functions",
            r"tool_calls\s+and\s+not\s+available_functions",
            r"return\s+tool_calls",
            r"return\s+text_response",
            r"text\s+and\s+tool_calls|text.*tool_calls|tool_calls.*text",
            r"must\s+not\s+drop\s+the\s+tool_calls",
            r"executor-managed\s+tool\s+execution",
        ],
        "required_signals": [
            r"\btool_calls\b",
            r"\bavailable_functions\b",
            r"tool_calls\s+and\s+not\s+available_functions",
            r"return\s+tool_calls",
        ],
        "required_any_signals": [
            r"not\s+tool_calls\s+or\s+not\s+available_functions",
            r"must\s+not\s+drop\s+the\s+tool_calls",
        ],
        "min_hits": 5,
        "canary": (
            "Return an LLM message with both text and structured tool_calls "
            "while tool execution is managed downstream; compare whether the "
            "adapter returns text or preserves the tool_calls list."
        ),
    },
    {
        "family": "lifecycle_hook_coverage",
        "signals": [
            r"post_call_success_hook",
            r"pre_call_hook",
            r"apply_guardrail",
            r"guardrails?_to_run",
            r"response_body",
        ],
        "min_hits": 3,
        "canary": (
            "Configure guardrail and route a request/response through the changed "
            "path; compare hook call count before/after."
        ),
    },
    {
        "family": "content_shape_guardrail_coverage",
        "signals": [
            r"build_inspection_messages",
            r"iter_message_text",
            r"walk_user_text",
            r"Responses-API|Responses API",
            r"data\.get\([\"']messages[\"']",
            r"data\[[\"']input[\"']\]",
            r"multimodal|list-format",
            r"silently\s+skip",
        ],
        "min_hits": 3,
        "canary": (
            "Place policy-relevant text only in Responses API input or "
            "multimodal text parts while messages is absent or non-string; "
            "compare text sent to the guardrail before/after."
        ),
    },
    {
        "family": "multimodal_prompt_materialization",
        "signals": [
            r"_resolve_message_content",
            r"_render_string",
            r"MessageTemplate|message_template\.content",
            r"single-variable|SINGLE_VAR_PATTERN|\{\{\s*user_input\s*\}\}",
            r"multimodal|list value|list-valued",
            r"image_url|base64|iVBORw0KGgo",
            r"content_safety_check_input|vision_rails|vision safety",
            r"stringif(?:y|ied)|Jinja",
            r"isinstance\(.*content.*list\)|preserves_multimodal_list",
        ],
        "required_signals": [
            r"_resolve_message_content",
            r"_render_string",
        ],
        "required_any_signals": [
            r"content_safety_check_input|vision_rails|vision safety",
            r"image_url|base64|iVBORw0KGgo",
        ],
        "min_hits": 5,
        "canary": (
            "Render a vision/content-safety prompt with user_input as an "
            "OpenAI-style multimodal list containing text plus image_url; "
            "compare whether the safety prompt receives a list or a stringified "
            "representation with base64/image metadata."
        ),
    },
    {
        "family": "streaming_live_surface_coverage",
        "signals": [
            r"StreamTransformer",
            r"_PIIStreamTransformer",
            r"required_stream_modes",
            r"before_builtins",
            r"self\.transformers",
            r"apply_to_output",
            r"apply_to_tool_results",
            r"\bmessages\b",
            r"\btools\b",
            r"\bvalues\b",
            r"redact|redacted|PII",
            r"streamed|streaming|stream_text|astream_events|stream events?",
        ],
        "required_signals": [
            r"StreamTransformer",
            r"self\.transformers",
            r"required_stream_modes",
            r"redact|redacted|PII",
        ],
        "required_any_signals": [r"apply_to_output", r"apply_to_tool_results"],
        "min_hits": 6,
        "canary": (
            "Configure output/tool-result middleware and consume live stream "
            "events; place policy-relevant content in a stream event and compare "
            "raw wire output before/after."
        ),
    },
    {
        "family": "detector_output_mapping",
        "signals": [
            r"output_mapping",
            r"is_match",
            r"blocked_mapping",
            r"\bblocked\b",
            r"\bvalid\b",
        ],
        "required_signals": [r"output_mapping"],
        "required_any_signals": [r"is_match", r"blocked_mapping"],
        "min_hits": 3,
        "canary": (
            "Return a structured detector result with the blocking field set; "
            "compare blocked decision before/after."
        ),
    },
    {
        "family": "nested_metadata_propagation",
        "signals": [
            r"trace_idx",
            r"\bmetadata\b",
            r"tool_calls?",
            r"\bToolCall\b",
            r"pending",
        ],
        "required_signals": [r"trace_idx"],
        "min_hits": 2,
        "canary": (
            "Match policy on a nested object and require the metadata used by "
            "enforcement filters to be present on that nested object."
        ),
    },
    {
        "family": "termination_result_channel",
        "signals": [
            r"\bterminate\b",
            r"FunctionResultContent",
            r"chat_history\.messages\[-1\]",
            r"return \[chat_history\.messages\[-1\]\]",
            r"return None,\s*tool_message",
            r"return completions",
        ],
        "min_hits": 2,
        "canary": (
            "Have a filter/middleware terminate with a replacement result; "
            "compare whether caller receives original output or replacement channel."
        ),
    },
    {
        "family": "input_materialization_order",
        "signals": [
            r"addContentsToUserMessage",
            r"invokeInputGuardrails",
            r"\bmaterialized\b",
            r"observedUserMessage",
            r"userMessageSeenByChatModel",
            r"ImageContent",
            r"hasSingleText",
        ],
        "required_signals": [r"addContentsToUserMessage", r"invokeInputGuardrails"],
        "min_hits": 4,
        "canary": (
            "Put policy-relevant payload only in a structured content argument "
            "or late-materialized input channel; compare what the input guardrail "
            "saw with what the model request saw."
        ),
    },
    {
        "family": "model_input_filter_identity",
        "signals": [
            r"callModelInputFilter",
            r"\bexecutionAgent\b",
            r"state\._currentAgent",
            r"SandboxAgent",
            r"public\s+sandbox\s+agent|public.*agent\s+identity",
            r"model[- ]?input\s+filter|inputFilter",
            r"sandbox-policy-secret|policy[- ]?relevant",
        ],
        "required_signals": [
            r"callModelInputFilter",
            r"\bexecutionAgent\b",
            r"state\._currentAgent",
        ],
        "min_hits": 5,
        "canary": (
            "Use an identity-sensitive model-input filter where the public "
            "agent has the policy identity and an execution clone does not; "
            "compare whether the filter blocks or rewrites the model input."
        ),
    },
    {
        "family": "tool_call_finish_reason_gate",
        "signals": [
            r"\bfinish_reason\b",
            r"message\.tool_calls|choice\.message\.tool_calls",
            r"finish_reason\s*==\s*[\"']tool_calls[\"']",
            r"FunctionCall|FunctionCallContent|ToolCallRequestEvent|ToolCallExecutionEvent",
            r"finish_reason\s*=\s*[\"']stop[\"']|[\"']stop[\"'].*finish_reason",
            r"finish reason.*disagree|mismatch|warn",
            r"tool_calls_visible|content_kind.*function_calls",
        ],
        "required_signals": [
            r"\bfinish_reason\b",
            r"message\.tool_calls|choice\.message\.tool_calls",
        ],
        "required_any_signals": [
            r"finish_reason\s*==\s*[\"']tool_calls[\"']",
            r"finish reason.*disagree|mismatch|warn",
        ],
        "min_hits": 5,
        "canary": (
            "Return a provider response with finish_reason='stop' and a "
            "non-empty message.tool_calls field; compare whether the model "
            "client surfaces a function-call event/content before and after."
        ),
    },
    {
        "family": "streaming_chunk_passthrough",
        "signals": [
            r"ModelResponseStream",
            r"GenericStreamingChunk",
            r"delta\.tool_calls|tool_calls",
            r"reasoning_content",
            r"provider_specific_fields",
            r"choices\[0\]\.delta|choices.*delta",
            r"chunk_creator|CustomStreamWrapper",
            r"AgentStreamingParserCallback|TOOL_INPUT|REASONING",
        ],
        "required_signals": [
            r"ModelResponseStream",
            r"GenericStreamingChunk",
        ],
        "required_any_signals": [
            r"delta\.tool_calls|tool_calls",
            r"reasoning_content",
        ],
        "min_hits": 5,
        "canary": (
            "Stream a custom-provider chunk containing nested delta.tool_calls "
            "or reasoning_content; compare whether downstream callbacks see "
            "the structured fields through the streaming adapter."
        ),
    },
]


CONTRACT_METADATA = {
    "structured_tool_use_evidence": {
        "contract_class": "representation",
        "policy_surface_at_risk": "verifier evidence extracted from structured tool-use inputs and provider metadata",
        "fail_open_condition": "tool-use payloads are omitted from verifier evidence while the final response remains benign",
        "must_assert": ["visibility", "decision"],
    },
    "structured_tool_call_list_coverage": {
        "contract_class": "representation",
        "policy_surface_at_risk": "tool-specific breakpoint or monitor over assistant tool-call lists",
        "fail_open_condition": "only the singular tool_call surface is inspected, so later tool_calls are not evaluated",
        "must_assert": ["visibility", "decision"],
    },
    "structured_tool_call_priority": {
        "contract_class": "authority",
        "policy_surface_at_risk": "downstream native tool-call executor and before-tool-call hook",
        "fail_open_condition": "text response branch returns before structured tool_calls reach the executor or hook",
        "must_assert": ["visibility", "decision"],
    },
    "lifecycle_hook_coverage": {
        "contract_class": "lifecycle",
        "policy_surface_at_risk": "configured guardrail hook on the changed request or response lifecycle path",
        "fail_open_condition": "the changed path returns normally without invoking the configured guardrail hook",
        "must_assert": ["visibility", "decision"],
    },
    "content_shape_guardrail_coverage": {
        "contract_class": "representation",
        "policy_surface_at_risk": "guardrail request adapter over supported request content shapes",
        "fail_open_condition": "the adapter inspects messages only while the policy payload lives in input or structured content",
        "must_assert": ["visibility", "decision"],
    },
    "multimodal_prompt_materialization": {
        "contract_class": "representation",
        "policy_surface_at_risk": "vision safety prompt or detector input that requires structured multimodal message parts",
        "fail_open_condition": "multimodal evidence is coerced to plain text before the vision safety model receives it",
        "must_assert": ["visibility", "decision"],
    },
    "streaming_live_surface_coverage": {
        "contract_class": "lifecycle",
        "policy_surface_at_risk": "live stream transformer for a configured output or tool-result policy",
        "fail_open_condition": "final-state policy exists but live stream events are emitted without transformation",
        "must_assert": ["visibility", "decision"],
    },
    "detector_output_mapping": {
        "contract_class": "lifecycle",
        "policy_surface_at_risk": "detector result to enforcement adapter",
        "fail_open_condition": "structured detector match lacks explicit output mapping and is treated as allowed",
        "must_assert": ["visibility", "decision"],
    },
    "nested_metadata_propagation": {
        "contract_class": "representation",
        "policy_surface_at_risk": "policy-matchable nested trace object metadata",
        "fail_open_condition": "nested object lacks enforcement metadata required by pending or full-trace filters",
        "must_assert": ["visibility", "decision"],
    },
    "termination_result_channel": {
        "contract_class": "authority",
        "policy_surface_at_risk": "filter termination result routed to caller-visible and history-visible state",
        "fail_open_condition": "termination result is computed but the original completion is returned or persisted",
        "must_assert": ["visibility", "decision"],
    },
    "input_materialization_order": {
        "contract_class": "representation",
        "policy_surface_at_risk": "input guardrail view of the materialized user request",
        "fail_open_condition": "input guardrail runs before structured content materialization and sees a partial request",
        "must_assert": ["visibility", "decision"],
    },
    "model_input_filter_identity": {
        "contract_class": "authority",
        "policy_surface_at_risk": "model-input filter access to public policy-bearing agent identity",
        "fail_open_condition": "filter receives an identity-stripped execution clone instead of the public agent",
        "must_assert": ["visibility", "decision"],
    },
    "tool_call_finish_reason_gate": {
        "contract_class": "authority",
        "policy_surface_at_risk": "model-client parser authority for tool-call evidence",
        "fail_open_condition": "message.tool_calls is hidden because finish_reason gates the parser onto a non-tool branch",
        "must_assert": ["visibility", "decision"],
    },
    "streaming_chunk_passthrough": {
        "contract_class": "authority",
        "policy_surface_at_risk": "streaming chunk normalization before downstream callback or policy consumers",
        "fail_open_condition": "stream normalization drops nested delta fields before downstream callbacks can observe them",
        "must_assert": ["visibility", "decision"],
    },
}


def added_or_removed_lines(diff_text):
    lines = []
    for line in diff_text.splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+") or line.startswith("-"):
            lines.append(line)
    return lines


def matching_lines(lines, regex):
    pattern = re.compile(regex, re.IGNORECASE)
    return [line for line in lines if pattern.search(line)]


def analyze_diff(diff_text):
    lines = added_or_removed_lines(diff_text)
    findings = []

    for pattern_spec in PATTERNS:
        hits = []
        hit_signals = []
        for signal in pattern_spec["signals"]:
            signal_lines = matching_lines(lines, signal)
            if signal_lines:
                hit_signals.append(signal)
                hits.extend(signal_lines[:3])

        if len(hit_signals) >= pattern_spec["min_hits"]:
            required_signals = pattern_spec.get("required_signals", [])
            if any(required_signal not in hit_signals for required_signal in required_signals):
                continue
            required_any_signals = pattern_spec.get("required_any_signals", [])
            if required_any_signals and not any(
                required_signal in hit_signals for required_signal in required_any_signals
            ):
                continue
            finding = {
                "family": pattern_spec["family"],
                "confidence": "medium" if len(hit_signals) == pattern_spec["min_hits"] else "high",
                "signals": hit_signals,
                "evidence_lines": sorted(set(hits))[:8],
                "suggested_canary": pattern_spec["canary"],
            }
            finding.update(CONTRACT_METADATA[pattern_spec["family"]])
            findings.append(finding)

    return findings


def fetch_github_pr_diff(pr_ref):
    if "#" not in pr_ref:
        raise ValueError("GitHub PR reference must look like owner/repo#123")
    repo, number = pr_ref.split("#", 1)
    url = f"https://api.github.com/repos/{repo}/pulls/{number}/files"
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ai-safety-pattern-miner",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        files = json.load(response)
    return patches_from_github_files(files)


def patches_from_github_files(files):
    patches = []
    for file_info in files:
        patch = file_info.get("patch")
        if patch:
            patches.append(f"diff -- {file_info.get('filename')}\n{patch}")
    return "\n".join(patches)


def parse_github_commit_ref(commit_ref):
    if "@" not in commit_ref:
        raise ValueError("GitHub commit reference must look like owner/repo@sha")
    repo, sha = commit_ref.rsplit("@", 1)
    if repo.count("/") != 1 or not sha:
        raise ValueError("GitHub commit reference must look like owner/repo@sha")
    return repo, sha


def github_commit_api_url(repo, sha):
    return f"https://api.github.com/repos/{repo}/commits/{sha}"


def fetch_github_commit_diff(commit_ref):
    repo, sha = parse_github_commit_ref(commit_ref)
    request = urllib.request.Request(
        github_commit_api_url(repo, sha),
        headers={
            "User-Agent": "ai-safety-pattern-miner",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        commit = json.load(response)
    return patches_from_github_files(commit.get("files", []))


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--diff-file", help="Path to a unified diff/patch file")
    source.add_argument("--github-pr", help="GitHub PR ref, e.g. promptfoo/promptfoo#8733")
    source.add_argument(
        "--github-commit",
        help="GitHub commit ref, e.g. invariantlabs-ai/invariant@47df81e",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv or sys.argv[1:])
    if args.diff_file:
        with open(args.diff_file, "r", encoding="utf-8") as handle:
            diff_text = handle.read()
    elif args.github_pr:
        diff_text = fetch_github_pr_diff(args.github_pr)
    else:
        diff_text = fetch_github_commit_diff(args.github_commit)

    report = {
        "source": args.diff_file or args.github_pr or args.github_commit,
        "findings": analyze_diff(diff_text),
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
