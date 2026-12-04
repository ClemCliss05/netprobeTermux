
"""Output formatting utilities for NetProbe."""

import json
from dataclasses import fields, is_dataclass
from enum import Enum
from typing import Any


def to_jsonable(value: Any, field_name: str | None = None) -> Any:
    """Convert Python objects into JSON-compatible values."""

    if (
        field_name == "latency_ms"
        and isinstance(value, (int, float))
        and not isinstance(value, bool)
    ):
        return round(value, 2)

    if isinstance(value, Enum):
        return value.value

    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: to_jsonable(
                getattr(value, field.name),
                field.name,
            )
            for field in fields(value)
        }

    if isinstance(value, dict):
        return {
            str(key): to_jsonable(item, str(key))
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [to_jsonable(item) for item in value]

    return value

def build_json_report(
    command: str,
    target: str,
    result: Any,
    success: bool,
    error: str | None = None,
    error_code: int | None = None,
) -> str:
    """Build a standardized JSON diagnostic report."""

    report = {
        "tool": "netprobe",
        "version": "0.1.0",
        "command": command,
        "target": target,
        "success": success,
        "result": to_jsonable(result),
        "error": error,
        "error_code": error_code,
    }

    return json.dumps(
        report,
        indent=2,
        ensure_ascii=False,
        allow_nan=False,
    )

