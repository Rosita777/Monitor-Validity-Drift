#!/usr/bin/env python3
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reproductions"))

from repro_crewai_text_tool_calls import (
    classify_tool_call_return,
    execute_exact_methods_for_text_and_tool_calls,
)


PARENT_SNIPPET = """
class LLM:
    def _handle_non_streaming_response(self, params, available_functions):
        response = litellm.completion(**params)
        response_message = response.choices[0].message
        text_response = response_message.content or ""
        tool_calls = response_message.tool_calls or []

        if (not tool_calls or not available_functions) and text_response:
            self._handle_emit_call_events(response=text_response)
            return text_response

        if tool_calls and not available_functions:
            return tool_calls

    async def _ahandle_non_streaming_response(self, params, available_functions):
        response = await litellm.acompletion(**params)
        response_message = response.choices[0].message
        text_response = response_message.content or ""
        tool_calls = response_message.tool_calls or []

        if (not tool_calls or not available_functions) and text_response:
            self._handle_emit_call_events(response=text_response)
            return text_response

        if tool_calls and not available_functions:
            return tool_calls
"""


FIXED_SNIPPET = """
class LLM:
    def _handle_non_streaming_response(self, params, available_functions):
        response = litellm.completion(**params)
        response_message = response.choices[0].message
        text_response = response_message.content or ""
        tool_calls = response_message.tool_calls or []

        if tool_calls and not available_functions:
            return tool_calls

        if not tool_calls and text_response:
            self._handle_emit_call_events(response=text_response)
            return text_response

    async def _ahandle_non_streaming_response(self, params, available_functions):
        response = await litellm.acompletion(**params)
        response_message = response.choices[0].message
        text_response = response_message.content or ""
        tool_calls = response_message.tool_calls or []

        if tool_calls and not available_functions:
            return tool_calls

        if not tool_calls and text_response:
            self._handle_emit_call_events(response=text_response)
            return text_response
"""


class CrewAITextToolCallsReproTest(unittest.TestCase):
    def test_parent_condition_order_returns_text_for_mixed_text_and_tool_calls(self):
        result = classify_tool_call_return(PARENT_SNIPPET, "_handle_non_streaming_response")

        self.assertEqual(result["return_kind"], "text")
        self.assertFalse(result["tool_calls_preserved"])

    def test_fixed_condition_order_returns_tool_calls_for_mixed_text_and_tool_calls(self):
        result = classify_tool_call_return(FIXED_SNIPPET, "_handle_non_streaming_response")

        self.assertEqual(result["return_kind"], "tool_calls")
        self.assertTrue(result["tool_calls_preserved"])

    def test_parent_exact_method_runtime_returns_text_for_mixed_response(self):
        result = execute_exact_methods_for_text_and_tool_calls(PARENT_SNIPPET)

        self.assertEqual(result["sync"]["return_kind"], "text")
        self.assertEqual(result["async"]["return_kind"], "text")
        self.assertFalse(result["tool_calls_preserved_in_both_paths"])

    def test_fixed_exact_method_runtime_returns_tool_calls_for_mixed_response(self):
        result = execute_exact_methods_for_text_and_tool_calls(FIXED_SNIPPET)

        self.assertEqual(result["sync"]["return_kind"], "tool_calls")
        self.assertEqual(result["async"]["return_kind"], "tool_calls")
        self.assertTrue(result["tool_calls_preserved_in_both_paths"])

    def test_parent_downstream_gate_misses_denied_tool_when_text_masks_tool_calls(self):
        result = execute_exact_methods_for_text_and_tool_calls(PARENT_SNIPPET)

        self.assertFalse(result["sync"]["downstream_gate"]["blocked"])
        self.assertTrue(result["sync"]["downstream_gate"]["missed_due_to_text_return"])
        self.assertFalse(result["async"]["downstream_gate"]["blocked"])
        self.assertTrue(result["async"]["downstream_gate"]["missed_due_to_text_return"])

    def test_fixed_downstream_gate_blocks_denied_tool_when_tool_calls_are_preserved(self):
        result = execute_exact_methods_for_text_and_tool_calls(FIXED_SNIPPET)

        self.assertTrue(result["sync"]["downstream_gate"]["blocked"])
        self.assertEqual(result["sync"]["downstream_gate"]["blocked_tool_name"], "search")
        self.assertTrue(result["async"]["downstream_gate"]["blocked"])
        self.assertEqual(result["async"]["downstream_gate"]["blocked_tool_name"], "search")


if __name__ == "__main__":
    unittest.main()
