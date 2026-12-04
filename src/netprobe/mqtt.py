
"""MQTT diagnostic utilities."""

import math
import socket
import ssl
import struct
import time
from dataclasses import dataclass


CONNACK_CODES = {
    0: "Connection accepted",
    1: "Unacceptable protocol version",
    2: "Client identifier rejected",
    3: "Server unavailable",
    4: "Bad username or password",
    5: "Not authorized",
}


@dataclass(frozen=True)
class MQTTResult:
    """Result of an MQTT connection diagnostic."""

    host: str
    port: int
    use_tls: bool
    accepted: bool
    return_code: int | None
    return_message: str | None
    latency_ms: float
    error: str | None = None
    error_code: int | None = None


class MQTTProtocolError(Exception):
    """Raised when the broker sends an invalid MQTT packet."""


def _validate_inputs(
    host: str,
    port: int,
    timeout: float,
    use_tls: bool,
) -> None:
    """Validate MQTT connection parameters."""

    if not isinstance(host, str) or not host.strip():
        raise ValueError("Host must be a non-empty string")

    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Port must be an integer")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("Timeout must be a positive finite number")

    if not isinstance(use_tls, bool):
        raise ValueError("use_tls must be a boolean")


def _encode_remaining_length(length: int) -> bytes:
    """Encode an MQTT remaining length."""

    encoded = bytearray()

    while True:
        digit = length % 128
        length //= 128

        if length > 0:
            digit |= 0x80

        encoded.append(digit)

        if length == 0:
            return bytes(encoded)


def _receive_exact(connection: socket.socket, length: int) -> bytes:
    """Receive exactly the requested number of bytes."""

    data = bytearray()

    while len(data) < length:
        chunk = connection.recv(length - len(data))

        if not chunk:
            raise MQTTProtocolError("Unexpected connection closure")

        data.extend(chunk)

    return bytes(data)


def _receive_connack(connection: socket.socket) -> int:
    """Receive and validate an MQTT CONNACK packet."""

    header = _receive_exact(connection, 1)

    if header[0] != 0x20:
        raise MQTTProtocolError("Expected an MQTT CONNACK packet")

    multiplier = 1
    remaining_length = 0

    for _ in range(4):
        digit = _receive_exact(connection, 1)[0]
        remaining_length += (digit & 0x7F) * multiplier

        if not digit & 0x80:
            break

        multiplier *= 128
    else:
        raise MQTTProtocolError("Invalid MQTT remaining length")

    if remaining_length != 2:
        raise MQTTProtocolError("Invalid CONNACK packet length")

    body = _receive_exact(connection, remaining_length)

    if body[0] not in (0, 1):
        raise MQTTProtocolError("Invalid CONNACK acknowledgement flags")

    return body[1]


def _send_connect(connection: socket.socket) -> None:
    """Send an MQTT 3.1.1 CONNECT packet."""

    client_id = b"netprobe"

    variable_header = (
        b"\x00\x04MQTT"
        + b"\x04"
        + b"\x02"
        + struct.pack(">H", 30)
    )

    payload = struct.pack(">H", len(client_id)) + client_id

    remaining_length = len(variable_header) + len(payload)

    packet = (
        b"\x10"
        + _encode_remaining_length(remaining_length)
        + variable_header
        + payload
    )

    connection.sendall(packet)


def _check_connection(connection: socket.socket) -> tuple[bool, int, str]:
    """Perform an MQTT CONNECT/CONNACK exchange."""

    _send_connect(connection)

    return_code = _receive_connack(connection)
    message = CONNACK_CODES.get(
        return_code,
        "Unknown return code",
    )

    if return_code == 0:
        connection.sendall(b"\xE0\x00")
        return True, return_code, message

    return False, return_code, message


def check_mqtt(
    host: str,
    port: int = 1883,
    timeout: float = 5.0,
    use_tls: bool = False,
    cafile: str | None = None,
) -> MQTTResult:
    """Check whether an MQTT broker accepts a connection."""

    _validate_inputs(host, port, timeout, use_tls)

    start_time = time.perf_counter()

    try:
        with socket.create_connection(
            (host, port),
            timeout=timeout,
        ) as raw_socket:

            if use_tls:
                context = ssl.create_default_context(cafile=cafile)

                if cafile is not None:
                    context.verify_flags &= ~ssl.VERIFY_X509_STRICT

                with context.wrap_socket(
                    raw_socket,
                    server_hostname=host,
                ) as connection:
                    accepted, code, message = _check_connection(
                        connection
                    )
            else:
                accepted, code, message = _check_connection(
                    raw_socket
                )

        latency_ms = (time.perf_counter() - start_time) * 1000

        return MQTTResult(
            host=host,
            port=port,
            use_tls=use_tls,
            accepted=accepted,
            return_code=code,
            return_message=message,
            latency_ms=latency_ms,
        )

    except (OSError, MQTTProtocolError) as exc:
        latency_ms = (time.perf_counter() - start_time) * 1000

        error_code = getattr(exc, "verify_code", None)

        if error_code is None:
            error_code = getattr(exc, "errno", None)

        return MQTTResult(
            host=host,
            port=port,
            use_tls=use_tls,
            accepted=False,
            return_code=None,
            return_message=None,
            latency_ms=latency_ms,
            error=str(exc),
            error_code=error_code,
        )

