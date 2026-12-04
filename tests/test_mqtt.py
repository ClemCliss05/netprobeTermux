
"""Tests for MQTT diagnostics."""

import ssl
import pytest
from unittest.mock import MagicMock

from netprobe.mqtt import MQTTResult, check_mqtt


def create_connection(response):
    connection = MagicMock()
    connection.__enter__.return_value = connection
    connection.recv.side_effect = response
    return connection


def test_check_mqtt_success(monkeypatch):
    connection = create_connection([
        b"\x20",  # CONNACK packet type
        b"\x02",  # Remaining length
        b"\x00",  # Acknowledgement flags
        b"\x00",  # Connection accepted
    ])

    monkeypatch.setattr(
        "netprobe.mqtt.socket.create_connection",
        lambda address, timeout: connection,
    )

    result = check_mqtt("broker.example.com")

    assert isinstance(result, MQTTResult)
    assert result.accepted is True
    assert result.return_code == 0
    assert result.return_message == "Connection accepted"

    sent_packet = connection.sendall.call_args_list[0].args[0]

    assert sent_packet == (
        b"\x10\x14"
        b"\x00\x04MQTT"
        b"\x04\x02\x00\x1e"
        b"\x00\x08netprobe"
    )

    assert connection.sendall.call_args_list[1].args[0] == b"\xE0\x00"


def test_check_mqtt_rejected(monkeypatch):
    connection = create_connection([
        b"\x20",
        b"\x02",
        b"\x00",
        b"\x05",
    ])

    monkeypatch.setattr(
        "netprobe.mqtt.socket.create_connection",
        lambda address, timeout: connection,
    )

    result = check_mqtt("broker.example.com")

    assert result.accepted is False
    assert result.return_code == 5
    assert result.return_message == "Not authorized"
    assert connection.sendall.call_count == 1


def test_check_mqtt_connection_error(monkeypatch):
    def raise_error(*args, **kwargs):
        raise OSError("Connection refused")

    monkeypatch.setattr(
        "netprobe.mqtt.socket.create_connection",
        raise_error,
    )

    result = check_mqtt("broker.example.com")

    assert result.accepted is False
    assert result.error == "Connection refused"


def test_check_mqtt_invalid_packet(monkeypatch):
    connection = create_connection([b"\x30"])

    monkeypatch.setattr(
        "netprobe.mqtt.socket.create_connection",
        lambda address, timeout: connection,
    )

    result = check_mqtt("broker.example.com")

    assert result.accepted is False
    assert "Expected an MQTT CONNACK" in result.error


def test_check_mqtt_tls(monkeypatch):
    raw_socket = create_connection([])
    tls_connection = create_connection([
        b"\x20",
        b"\x02",
        b"\x00",
        b"\x00",
    ])

    context = MagicMock()
    context.wrap_socket.return_value = tls_connection

    monkeypatch.setattr(
        "netprobe.mqtt.socket.create_connection",
        lambda address, timeout: raw_socket,
    )
    monkeypatch.setattr(
        "netprobe.mqtt.ssl.create_default_context",
        lambda cafile=None: context,
    )

    result = check_mqtt(
        "broker.example.com",
        port=8883,
        use_tls=True,
    )

    assert result.accepted is True
    assert result.use_tls is True
    context.wrap_socket.assert_called_once_with(
        raw_socket,
        server_hostname="broker.example.com",
    )


@pytest.mark.parametrize(
    "host, port, timeout, use_tls",
    [
        ("", 1883, 5.0, False),
        ("broker.example.com", 0, 5.0, False),
        ("broker.example.com", 65536, 5.0, False),
        ("broker.example.com", True, 5.0, False),
        ("broker.example.com", 1883, 0, False),
        ("broker.example.com", 1883, float("inf"), False),
        ("broker.example.com", 1883, float("nan"), False),
        ("broker.example.com", 1883, 5.0, "yes"),
    ],
)
def test_check_mqtt_invalid_parameters(
    host, port, timeout, use_tls
):
    with pytest.raises(ValueError):
        check_mqtt(host, port, timeout, use_tls)


def test_check_mqtt_tls_custom_cafile(monkeypatch):
    raw_socket = MagicMock()
    raw_socket.__enter__.return_value = raw_socket

    tls_socket = MagicMock()
    tls_socket.__enter__.return_value = tls_socket

    tls_socket.recv.side_effect = [
        b"\x20",
        b"\x02",
        b"\x00\x00",
    ]

    context = MagicMock()
    context.wrap_socket.return_value.__enter__.return_value = tls_socket

    def fake_create_context(cafile=None):
        assert cafile == "/tmp/mosquitto.org.crt"
        return context

    monkeypatch.setattr(
        "netprobe.mqtt.socket.create_connection",
        lambda *args, **kwargs: raw_socket,
    )
    monkeypatch.setattr(
        "netprobe.mqtt.ssl.create_default_context",
        fake_create_context,
    )

    result = check_mqtt(
        "test.mosquitto.org",
        port=8883,
        use_tls=True,
        cafile="/tmp/mosquitto.org.crt",
    )

    assert result.accepted is True
    assert context.wrap_socket.called


def test_check_mqtt_keeps_strict_mode_without_custom_cafile(monkeypatch):
    raw_socket = MagicMock()
    raw_socket.__enter__.return_value = raw_socket

    context = MagicMock()
    context.verify_flags = ssl.VERIFY_X509_STRICT
    context.wrap_socket.side_effect = OSError("TLS setup stopped")

    monkeypatch.setattr(
        "netprobe.mqtt.socket.create_connection",
        lambda *args, **kwargs: raw_socket,
    )
    monkeypatch.setattr(
        "netprobe.mqtt.ssl.create_default_context",
        lambda cafile=None: context,
    )

    result = check_mqtt(
        "broker.example.com",
        port=8883,
        use_tls=True,
        cafile=None,
    )

    assert result.accepted is False
    assert context.verify_flags & ssl.VERIFY_X509_STRICT
