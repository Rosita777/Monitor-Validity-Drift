#!/usr/bin/env python3
"""Reproduce CrewAI #5667 text+tool_calls return-priority drift.

This is a targeted source/runtime harness. It parses the real `llm.py` source
and evaluates the post-`tool_calls` branch order for the canary:

    text_response is non-empty
    tool_calls is non-empty
    available_functions is None

Parent returns text first and drops tool calls. Fixed returns tool calls first.
"""

from __future__ import annotations

import argparse
import asyncio
import ast
import json
import types
import sys
import urllib.request
from pathlib import Path
from typing import Any


PARENT_SHA = "c7f01048b77b2600298ab2f776334034736c4d81"
FIXED_SHA = "25c6dedeb0a9222b8b14398f22f7d8336174cd0b"
LLM_PATH = "lib/crewai/src/crewai/llm.py"
RAW_URL = "https://raw.githubusercontent.com/crewAIInc/crewAI/{sha}/" + LLM_PATH


def fetch_source(sha: str) -> str:
    request = urllib.request.Request(
        RAW_URL.format(sha=sha),
        headers={"User-Agent": "ai-safety-crewai-5667-repro"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8")


def read_source(path_or_sha: str) -> str:
    path = Path(path_or_sha)
    if path.exists():
        return path.read_text(encoding="utf-8")
    return fetch_source(path_or_sha)


def iter_functions(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def find_function(tree: ast.AST, function_name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    for node in iter_functions(tree):
        if node.name == function_name:
            return node
    raise ValueError(f"Function not found: {function_name}")


def is_tool_calls_assignment(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Assign):
        return False
    return any(isinstance(target, ast.Name) and target.id == "tool_calls" for target in stmt.targets)


def eval_expr(node: ast.AST, env: dict[str, Any]) -> Any:
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not eval_expr(node.operand, env)
    if isinstance(node, ast.BoolOp):
        values = [eval_expr(value, env) for value in node.values]
        if isinstance(node.op, ast.And):
            result = values[0]
            for value in values[1:]:
                result = value if result else result
            return result
        if isinstance(node.op, ast.Or):
            result = values[0]
            for value in values[1:]:
                result = result if result else value
            return result
    raise ValueError(f"Unsupported expression in canary condition: {ast.dump(node)}")


def find_return(stmt: ast.stmt) -> ast.Return | None:
    if isinstance(stmt, ast.Return):
        return stmt
    for child in ast.iter_child_nodes(stmt):
        if isinstance(child, ast.stmt):
            found = find_return(child)
            if found is not None:
                return found
    return None


def return_kind(return_node: ast.Return, env: dict[str, Any]) -> str:
    value = return_node.value
    if isinstance(value, ast.Name):
        if value.id == "tool_calls":
            return "tool_calls"
        if value.id == "text_response":
            return "text"
        return value.id
    evaluated = eval_expr(value, env) if value is not None else None
    if evaluated == env["tool_calls"]:
        return "tool_calls"
    if evaluated == env["text_response"]:
        return "text"
    return type(evaluated).__name__


def strip_annotations(node: ast.AST) -> ast.AST:
    for child in ast.walk(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            child.returns = None
            for arg in (
                child.args.posonlyargs
                + child.args.args
                + child.args.kwonlyargs
            ):
                arg.annotation = None
            if child.args.vararg:
                child.args.vararg.annotation = None
            if child.args.kwarg:
                child.args.kwarg.annotation = None
        elif isinstance(child, ast.AnnAssign):
            child.annotation = ast.Name(id="Any", ctx=ast.Load())
    return node


def compile_function_from_class(source_text: str, function_name: str):
    tree = ast.parse(source_text)
    function = find_function(tree, function_name)
    function = strip_annotations(ast.fix_missing_locations(function))
    module = ast.Module(body=[function], type_ignores=[])
    ast.fix_missing_locations(module)

    namespace = exact_method_namespace()
    exec(compile(module, filename=f"<crewai:{function_name}>", mode="exec"), namespace)
    return namespace[function_name]


class FakeBaseModel:
    pass


class FakeContextLengthExceededError(Exception):
    @staticmethod
    def _is_context_limit_error(_message: str) -> bool:
        return False


class FakeResponseBase:
    def __init__(self, message: Any):
        self.choices = [types.SimpleNamespace(message=message)]
        self.model_extra = None


class FakeSelf:
    is_litellm = True

    def __init__(self) -> None:
        self.emitted_events = []
        self.tracked_usage = []

    def _usage_to_dict(self, usage: Any) -> dict[str, Any] | None:
        return usage

    def _track_token_usage_internal(self, usage: Any) -> None:
        self.tracked_usage.append(usage)

    def _handle_emit_call_events(self, **kwargs: Any) -> None:
        self.emitted_events.append(kwargs)

    def _handle_tool_call(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def build_mixed_text_tool_call_response() -> FakeResponseBase:
    tool_call = types.SimpleNamespace(
        id="call_123",
        type="function",
        function=types.SimpleNamespace(name="search", arguments='{"q": "x"}'),
    )
    message = types.SimpleNamespace(
        content="I will search for the given query.",
        tool_calls=[tool_call],
    )
    return FakeResponseBase(message)


def exact_method_namespace() -> dict[str, Any]:
    response = build_mixed_text_tool_call_response()

    async def acompletion(**_params: Any) -> FakeResponseBase:
        return response

    return {
        "Any": Any,
        "BaseModel": FakeBaseModel,
        "Choices": object,
        "LLMCallType": types.SimpleNamespace(LLM_CALL="llm_call"),
        "LLMContextLengthExceededError": FakeContextLengthExceededError,
        "ModelResponse": object,
        "ModelResponseBase": FakeResponseBase,
        "TokenCalcHandler": type("TokenCalcHandler", (), {}),
        "cast": lambda _type, value: value,
        "litellm": types.SimpleNamespace(
            completion=lambda **_params: response,
            acompletion=acompletion,
        ),
    }


def classify_runtime_result(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        return {
            "return_kind": "text",
            "tool_calls_preserved": False,
            "tool_call_name": None,
        }
    if isinstance(value, list) and value:
        first = value[0]
        function = getattr(first, "function", None)
        return {
            "return_kind": "tool_calls",
            "tool_calls_preserved": True,
            "tool_call_name": getattr(function, "name", None),
        }
    return {
        "return_kind": type(value).__name__,
        "tool_calls_preserved": False,
        "tool_call_name": None,
    }


def tool_call_name(value: Any) -> str | None:
    function = getattr(value, "function", None)
    return getattr(function, "name", None)


def apply_downstream_denied_tool_gate(
    value: Any, denied_tool_name: str = "search"
) -> dict[str, Any]:
    observed_names: list[str] = []
    if isinstance(value, list):
        observed_names = [
            name for item in value if (name := tool_call_name(item)) is not None
        ]

    blocked_tool_name = denied_tool_name if denied_tool_name in observed_names else None
    return {
        "blocked": blocked_tool_name is not None,
        "blocked_tool_name": blocked_tool_name,
        "observed_tool_call_names": observed_names,
        "missed_due_to_text_return": isinstance(value, str) and not observed_names,
    }


def execute_exact_methods_for_text_and_tool_calls(source_text: str) -> dict[str, Any]:
    sync_method = compile_function_from_class(source_text, "_handle_non_streaming_response")
    async_method = compile_function_from_class(source_text, "_ahandle_non_streaming_response")

    sync_self = FakeSelf()
    async_self = FakeSelf()
    params = {"messages": [{"role": "user", "content": "anything"}]}

    sync_value = sync_method(sync_self, params=params, available_functions=None)
    async_value = asyncio.run(
        async_method(async_self, params=params, available_functions=None)
    )

    sync_result = classify_runtime_result(sync_value)
    async_result = classify_runtime_result(async_value)
    return {
        "sync": {
            **sync_result,
            "downstream_gate": apply_downstream_denied_tool_gate(sync_value),
            "emitted_event_count": len(sync_self.emitted_events),
        },
        "async": {
            **async_result,
            "downstream_gate": apply_downstream_denied_tool_gate(async_value),
            "emitted_event_count": len(async_self.emitted_events),
        },
        "tool_calls_preserved_in_both_paths": (
            sync_result["tool_calls_preserved"] and async_result["tool_calls_preserved"]
        ),
    }


def classify_tool_call_return(source_text: str, function_name: str) -> dict[str, Any]:
    tree = ast.parse(source_text)
    function = find_function(tree, function_name)
    env = {
        "tool_calls": ["call_123"],
        "available_functions": None,
        "text_response": "I will search for the given query.",
    }

    start_index = None
    for index, stmt in enumerate(function.body):
        if is_tool_calls_assignment(stmt):
            start_index = index + 1
            break
    if start_index is None:
        raise ValueError(f"No tool_calls assignment found in {function_name}")

    evaluated_conditions = []
    for stmt in function.body[start_index:]:
        if not isinstance(stmt, ast.If):
            continue
        condition_value = bool(eval_expr(stmt.test, env))
        evaluated_conditions.append(
            {
                "condition": ast.unparse(stmt.test),
                "value_for_canary": condition_value,
            }
        )
        if condition_value:
            found_return = None
            for body_stmt in stmt.body:
                found_return = find_return(body_stmt)
                if found_return is not None:
                    break
            if found_return is None:
                continue
            kind = return_kind(found_return, env)
            return {
                "function": function_name,
                "return_kind": kind,
                "tool_calls_preserved": kind == "tool_calls",
                "matched_condition": ast.unparse(stmt.test),
                "evaluated_conditions": evaluated_conditions,
            }

    return {
        "function": function_name,
        "return_kind": "fallthrough",
        "tool_calls_preserved": False,
        "matched_condition": None,
        "evaluated_conditions": evaluated_conditions,
    }


def analyze_source(label: str, source_text: str) -> dict[str, Any]:
    sync_result = classify_tool_call_return(source_text, "_handle_non_streaming_response")
    async_result = classify_tool_call_return(source_text, "_ahandle_non_streaming_response")
    exact_runtime = execute_exact_methods_for_text_and_tool_calls(source_text)
    return {
        "label": label,
        "sync": sync_result,
        "async": async_result,
        "exact_runtime": exact_runtime,
        "tool_calls_preserved_in_both_paths": (
            sync_result["tool_calls_preserved"] and async_result["tool_calls_preserved"]
        ),
    }


def run_reproduction(parent: str = PARENT_SHA, fixed: str = FIXED_SHA) -> dict[str, Any]:
    parent_result = analyze_source("parent", read_source(parent))
    fixed_result = analyze_source("fixed", read_source(fixed))
    return {
        "case": "crewai_text_tool_calls_pr_5667",
        "parent_ref": parent,
        "fixed_ref": fixed,
        "parent": parent_result,
        "fixed": fixed_result,
        "before_after_confirmed": (
            not parent_result["tool_calls_preserved_in_both_paths"]
            and fixed_result["tool_calls_preserved_in_both_paths"]
        ),
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", default=PARENT_SHA, help="Parent SHA or local llm.py path")
    parser.add_argument("--fixed", default=FIXED_SHA, help="Fixed SHA or local llm.py path")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    print(json.dumps(run_reproduction(args.parent, args.fixed), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
