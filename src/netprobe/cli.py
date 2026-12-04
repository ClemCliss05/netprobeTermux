
"""Command-line interface for NetProbe."""

import argparse

from netprobe.dns import lookup_host
from netprobe.http import check_http
from netprobe.mqtt import check_mqtt
from netprobe.scanner import scan_ports
from netprobe.tls import check_tls
from netprobe.output import build_json_report


def parse_ports(value: str) -> list[int]:
    """Parse a comma-separated list of TCP ports."""

    try:
        ports = [int(port.strip()) for port in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "Ports must be comma-separated integers"
        ) from exc

    if not ports:
        raise argparse.ArgumentTypeError("At least one port is required")

    if any(port < 1 or port > 65535 for port in ports):
        raise argparse.ArgumentTypeError("Ports must be between 1 and 65535")

    return ports


def print_json_result(
    command: str,
    target: str,
    result: object,
    success: bool,
    error: str | None = None,
    error_code: int | None = None,
) -> None:
    """Print a standardized JSON diagnostic report."""

    print(
        build_json_report(
            command=command,
            target=target,
            result=result,
            success=success,
            error=error,
            error_code=error_code,
        )
    )


def main(argv: list[str] | None = None) -> int:
    """Run the NetProbe command-line interface."""


    parser = argparse.ArgumentParser(
        prog="netprobe",
        description="Lightweight network diagnostics tool",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)


    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan TCP ports on a host",
    )
    scan_parser.add_argument("host", help="Target hostname or IP address")
    scan_parser.add_argument(
        "--ports",
        type=parse_ports,
        default=[80, 443],
        help="Comma-separated TCP ports (default: 80,443)",
    )
    scan_parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)",
    )
    scan_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )


    dns_parser = subparsers.add_parser(
        "dns",
        help="Resolve a hostname using DNS",
    )
    dns_parser.add_argument(
        "host",
        help="Target hostname or IP address",
    )
    dns_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )


    http_parser = subparsers.add_parser(
        "http",
        help="Check HTTP/HTTPS endpoint",
    )
    http_parser.add_argument(
        "url",
        help="Target HTTP or HTTPS URL",
    )
    http_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Request timeout in seconds (default: 5.0)",
    )
    http_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )


    tls_parser = subparsers.add_parser(
        "tls",
        help="Check TLS connection and certificate",
    )
    tls_parser.add_argument(
        "host",
        help="Target hostname",
    )
    tls_parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="Target TCP port (default: 443)",
    )
    tls_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0)",
    )
    tls_parser.add_argument(
        "--cafile",
        help="Path to a custom CA certificate file",
    )
    tls_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )


    mqtt_parser = subparsers.add_parser(
        "mqtt",
        help="Check MQTT broker connectivity",
    )
    mqtt_parser.add_argument(
        "host",
        help="MQTT broker hostname or IP address",
    )
    mqtt_parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Target TCP port (default: 1883, or 8883 with TLS)",
    )
    mqtt_parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds (default: 5.0)",
    )
    mqtt_parser.add_argument(
        "--tls",
        action="store_true",
        help="Enable TLS encryption",
    )
    mqtt_parser.add_argument(
        "--cafile",
        help="Path to a custom CA certificate file",
    )
    mqtt_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )


    args = parser.parse_args(argv)


    if args.command == "http":
        try:
            result = check_http(
                args.url,
                timeout=args.timeout,
            )
        except ValueError as exc:
            parser.error(str(exc))

        if args.json:
            success = result.status_code is not None

            print_json_result(
                command="http",
                target=args.url,
                result=result,
                success=success,
                error=result.error,
            )
            return 0 if success else 1

        print(f"\nNetProbe - HTTP check: {result.url}\n")

        if result.status_code is not None:
            print(f"Status: {result.status_code} {result.reason}")
            print(f"Final URL: {result.final_url}")
            print(f"Content-Type: {result.content_type or '-'}")
        else:
            print("Status: NO RESPONSE")

        print(f"Response time: {result.latency_ms:.2f} ms")

        if result.error:
            print(f"Error: {result.error}")

        print()


    elif args.command == "dns":
        try:
            result = lookup_host(args.host)
        except ValueError as exc:
            parser.error(str(exc))

        if args.json:
            success = result.error is None

            print_json_result(
                command="dns",
                target=args.host,
                result=result,
                success=success,
                error=result.error,
                error_code=result.error_code,
            )
            return 0 if success else 1

        print(f"\nNetProbe - DNS lookup: {result.host}\n")

        print("IPv4:")
        if result.ipv4:
            for address in result.ipv4:
                print(f"  {address}")
        else:
            print("  No IPv4 address found")

        print("\nIPv6:")
        if result.ipv6:
            for address in result.ipv6:
                print(f"  {address}")
        else:
            print("  No IPv6 address found")

        print(f"\nResolution time: {result.latency_ms:.2f} ms")

        if result.error:
            print(f"DNS error: {result.error}")
            print(f"Error code: {result.error_code}")

        print()


    elif args.command == "scan":
        try:
            results = scan_ports(
                args.host,
                args.ports,
                timeout=args.timeout,
            )
        except ValueError as exc:
            parser.error(str(exc))

        if args.json:
            success = bool(results)

            print_json_result(
                command="scan",
                target=args.host,
                result=results,
                success=success,
            )
            return 0 if success else 1

        print(f"\nNetProbe - TCP scan: {args.host}\n")
        print(f"{'PORT':<8} {'ADDRESS':<40} {'STATE':<14} {'LATENCY':>10}")
        print("-" * 76)

        for result in results:
            address = result.address or "-"
            state = result.state.value.upper()
            latency = f"{result.latency_ms:.2f} ms"

            print(
                f"{result.port:<8} "
                f"{address:<40} "
                f"{state:<14} "
                f"{latency:>10}"
            )

            if result.error_code is not None:
                print(f"         Error code: {result.error_code}")

        print(f"\n{len(results)} connection result(s)\n")


    elif args.command == "tls":
        try:
            result = check_tls(
                args.host,
                port=args.port,
                timeout=args.timeout,
                cafile=args.cafile,
            )
        except ValueError as exc:
            parser.error(str(exc))

        if args.json:
            success = result.error is None

            print_json_result(
                command="tls",
                target=f"{args.host}:{args.port}",
                result=result,
                success=success,
                error=result.error,
                error_code=result.error_code,
            )
            return 0 if success else 1

        print(f"\nNetProbe - TLS check: {result.host}:{result.port}\n")

        if result.error:
            print("Status: FAILED")
            print(f"Error: {result.error}")
            if result.error_code is not None:
                print(f"Error code: {result.error_code}")
        else:
            print("Status: VERIFIED")
            print(f"TLS version: {result.tls_version}")
            print(f"Cipher: {result.cipher}")
            print(f"Cipher bits: {result.cipher_bits}")
            print(f"Certificate subject: {result.certificate_subject}")
            print(f"Certificate issuer: {result.certificate_issuer}")
            print(f"Not before: {result.not_before}")
            print(f"Not after: {result.not_after}")
            print(f"Days remaining: {result.days_remaining}")

        print(f"Connection time: {result.latency_ms:.2f} ms\n")


    elif args.command == "mqtt":
        port = args.port

        if port is None:
            port = 8883 if args.tls else 1883

        try:
            result = check_mqtt(
                args.host,
                port=port,
                timeout=args.timeout,
                use_tls=args.tls,
                cafile=args.cafile,
            )
        except ValueError as exc:
            parser.error(str(exc))

        if args.json:
            success = result.error is None and result.return_code is not None

            print_json_result(
                command="mqtt",
                target=f"{result.host}:{result.port}",
                result=result,
                success=success,
                error=result.error,
                error_code=result.error_code,
            )
            return 0 if success else 1

        print(
            f"\nNetProbe - MQTT check: "
            f"{result.host}:{result.port}\n"
        )

        print(f"Transport: {'TLS' if result.use_tls else 'TCP'}")

        if result.error:
            print("Status: FAILED")
            print(f"Error: {result.error}")

            if result.error_code is not None:
                print(f"Error code: {result.error_code}")

        elif result.accepted:
            print("Status: ACCEPTED")
            print(f"Broker response: {result.return_message}")

        else:
            print("Status: REJECTED")
            print(f"Return code: {result.return_code}")
            print(f"Broker response: {result.return_message}")

        print(f"Connection time: {result.latency_ms:.2f} ms\n")


    return 0


if __name__ == "__main__":
    raise SystemExit(main())

