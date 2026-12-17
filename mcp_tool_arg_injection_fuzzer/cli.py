"""CLI entrypoint for mcp-tool-arg-injection-fuzzer."""
import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import FuzzSchemaError, fuzz_mcp_tool


def _demo_tools() -> List[Dict[str, Any]]:
    weak_tool = {
        "name": "read_log_file",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    }
    hardened_tool = {
        "name": "get_service_status",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "service": {"type": "string", "enum": ["api", "worker", "scheduler"]},
                "env": {"type": "string", "pattern": "^[a-z]{3,10}$", "maxLength": 10},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "required": ["service", "env"],
        },
    }
    return [weak_tool, hardened_tool]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-tool-arg-injection-fuzzer",
        description="Fuzz-test MCP tool inputSchema definitions against injection payloads.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in weak vs hardened MCP tool fuzzing")
    parser.add_argument("--input", type=str, help="Path to JSON file containing an MCP tool definition")
    args = parser.parse_args(argv)

    if args.demo:
        results = []
        for tool in _demo_tools():
            rep = fuzz_mcp_tool(tool)
            results.append(rep.to_dict())
        print(json.dumps({"demo": True, "results": results}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <tool.json> or --demo")

    try:
        tool_def = json.loads(Path(args.input).read_text(encoding="utf-8"))
        rep = fuzz_mcp_tool(tool_def)
    except (OSError, json.JSONDecodeError, FuzzSchemaError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
