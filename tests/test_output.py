
"""Tests for NetProbe output formatting."""

import json
from dataclasses import dataclass
from enum import Enum

from netprobe.output import build_json_report, to_jsonable
from netprobe.scanner import PortScanResult, PortState


class SampleState(Enum):
    OPEN = "open"
    CLOSED = "closed"


@dataclass(frozen=True)
class SampleResult:
    host: str
    port: int
    state: SampleState
    addresses: tuple[str, ...]


def test_to_jsonable_dataclass():
    result = SampleResult(
        host="example.com",
        port=443,
        state=SampleState.OPEN,
        addresses=("192.0.2.1", "2001:db8::1"),
    )

    converted = to_jsonable(result)

    assert converted == {
        "host": "example.com",
        "port": 443,
        "state": "open",
        "addresses": ["192.0.2.1", "2001:db8::1"],
    }


def test_build_json_report():
    result = {"status": "verified"}

    report = build_json_report(
        command="tls",
        target="example.com",
        result=result,
        success=True,
    )

    data = json.loads(report)

    assert data["tool"] == "netprobe"
    assert data["version"] == "0.1.0"
    assert data["command"] == "tls"
    assert data["target"] == "example.com"
    assert data["success"] is True
    assert data["result"] == result
    assert data["error"] is None
    assert data["error_code"] is None


def test_build_json_report_with_error():
    report = build_json_report(
        command="mqtt",
        target="broker.example.com",
        result=None,
        success=False,
        error="Connection refused",
        error_code=111,
    )

    data = json.loads(report)

    assert data["success"] is False
    assert data["error"] == "Connection refused"
    assert data["error_code"] == 111


def test_to_jsonable_port_scan_result():
    result = PortScanResult(
        host="example.com",
        port=443,
        state=PortState.OPEN,
        latency_ms=12.56789,
        address="192.0.2.1",
        family=2,
        error_code=None,
    )

    converted = to_jsonable(result)

    assert converted["state"] == "open"
    assert converted["host"] == "example.com"
    assert converted["port"] == 443
    assert converted["latency_ms"] == 12.57
