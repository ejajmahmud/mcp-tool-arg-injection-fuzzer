"""MCP Tool Arg Injection Fuzzer: fuzz-tests MCP tool schemas and validators."""
from .core import (
    ATTACK_CORPUS,
    FuzzConfig,
    FuzzOutcome,
    FuzzPayload,
    FuzzReport,
    FuzzSchemaError,
    fuzz_mcp_tool,
    generate_fuzz_corpus,
    validate_against_schema,
)

__version__ = "0.1.0"
__all__ = [
    "ATTACK_CORPUS",
    "FuzzConfig",
    "FuzzOutcome",
    "FuzzPayload",
    "FuzzReport",
    "FuzzSchemaError",
    "fuzz_mcp_tool",
    "generate_fuzz_corpus",
    "validate_against_schema",
]
