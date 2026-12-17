"""Unit tests for mcp-tool-arg-injection-fuzzer."""
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_tool_arg_injection_fuzzer import (
    FuzzSchemaError,
    fuzz_mcp_tool,
    generate_fuzz_corpus,
    validate_against_schema,
)
from mcp_tool_arg_injection_fuzzer.cli import main as cli_main


class TestMcpToolArgInjectionFuzzer(unittest.TestCase):
    def test_hardened_schema_achieves_100_percent_rejection(self) -> None:
        tool = {
            "name": "query_metrics",
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "metric": {"type": "string", "enum": ["cpu", "memory", "latency"]},
                    "window": {"type": "string", "pattern": "^[0-9]{1,2}[mh]$", "maxLength": 4},
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["metric", "window"],
            },
        }
        rep = fuzz_mcp_tool(tool)
        self.assertTrue(rep.passed)
        self.assertEqual(rep.rejection_rate, 1.0)
        self.assertEqual(rep.accepted_bypasses, ())

    def test_unconstrained_path_schema_exposes_bypasses(self) -> None:
        tool = {
            "name": "read_doc",
            "inputSchema": {
                "type": "object",
                "properties": {"filepath": {"type": "string"}},
                "required": ["filepath"],
            },
        }
        rep = fuzz_mcp_tool(tool)
        self.assertFalse(rep.passed)
        cats = {b.category for b in rep.accepted_bypasses}
        self.assertIn("path_traversal", cats)
        self.assertIn("additional_properties", cats)
        self.assertTrue(len(rep.recommendations) >= 2)

    def test_custom_runtime_validator_blocks_remaining_payloads(self) -> None:
        tool = {
            "name": "fetch_webhook",
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"webhook_url": {"type": "string", "format": "uri", "maxLength": 128}},
                "required": ["webhook_url"],
            },
        }

        def strict_validator(args: dict) -> bool:
            url = args["webhook_url"]
            return url.startswith("https://hooks.example.com/") and ".." not in url and "\r" not in url

        rep = fuzz_mcp_tool(tool, validator=strict_validator)
        self.assertTrue(rep.passed)
        self.assertEqual(rep.rejection_rate, 1.0)

    def test_corpus_generator_targets_semantic_param_classes(self) -> None:
        tool = {
            "name": "run_sql",
            "inputSchema": {
                "type": "object",
                "properties": {"sql_filter": {"type": "string"}},
            },
        }
        corpus = generate_fuzz_corpus(tool)
        cats = {c.category for c in corpus}
        self.assertIn("sqli", cats)
        self.assertIn("oversize_control", cats)

    def test_schema_validator_handles_numeric_and_enum_bounds(self) -> None:
        schema = {
            "type": "object",
            "additionalProperties": False,
            "properties": {"count": {"type": "integer", "minimum": 1, "maximum": 5}},
            "required": ["count"],
        }
        self.assertTrue(validate_against_schema(schema, {"count": 3})[0])
        self.assertFalse(validate_against_schema(schema, {"count": True})[0])
        self.assertFalse(validate_against_schema(schema, {"count": 0})[0])

    def test_invalid_tool_schema_raises(self) -> None:
        with self.assertRaises(FuzzSchemaError):
            fuzz_mcp_tool({"name": "broken", "inputSchema": {"type": "string"}})

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--demo"])
        self.assertEqual(code, 0)
        out = json.loads(buf.getvalue())
        self.assertFalse(out["results"][0]["passed"])
        self.assertTrue(out["results"][1]["passed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tool.json"
            p.write_text(
                json.dumps(
                    {
                        "name": "ping_env",
                        "inputSchema": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {"env": {"type": "string", "enum": ["dev", "prod"]}},
                            "required": ["env"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code2 = cli_main(["--input", str(p)])
            self.assertEqual(code2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["passed"])
