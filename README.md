NetProbe

A lightweight network diagnostics CLI tool written in Python.

Designed for Termux and Linux environments, NetProbe provides targeted network connectivity checks through a simple command-line interface.

Current Features

- TCP scanning — inspect port states, connection latency and resolved IP addresses.
- DNS lookup — resolve IPv4 and IPv6 addresses.
- HTTP diagnostics — inspect HTTP status codes, response headers and request latency.
- TLS inspection — inspect TLS versions, cipher suites and server certificates.
- MQTT diagnostics — test MQTT 3.1.1 broker connectivity, including TLS connections.
- Custom CA support — provide a trusted CA certificate for TLS and MQTT checks.
- Automated tests — validate core functionality and CLI behavior.
- JSON output — generate standardized machine-readable diagnostic reports for all commands.

Requirements

- Termux or Linux
- Python 3.10+
- Git

Installation on Termux

Clone the repository:

git clone REPOSITORY_URL
cd networkTermux

Run the installation script:

bash toolInstall.sh

Activate the Python environment:

source .venv/bin/activate

Usage

DNS lookup

netprobe dns example.com

HTTP diagnostics

netprobe http https://example.com

TLS inspection

netprobe tls example.com

Use a custom CA certificate:

netprobe tls test.mosquitto.org --port 8883 --cafile certs/mosquitto-test-ca.crt

MQTT diagnostics

Test a non-TLS MQTT connection:

netprobe mqtt test.mosquitto.org

Test an MQTT connection using TLS and a custom CA:

netprobe mqtt test.mosquitto.org --tls --cafile certs/mosquitto-test-ca.crt

TCP scanning

netprobe scan example.com

Use "--help" on the main command or an individual subcommand to see available options:

netprobe --help
netprobe mqtt --help

JSON Output

All diagnostic commands support the "--json" option:

- netprobe dns example.com --json
- netprobe http https://example.com --json
- netprobe tls example.com --json
- netprobe mqtt test.mosquitto.org --json
- netprobe scan example.com --json

JSON reports use a standardized structure:

{
  "tool": "netprobe",
  "version": "0.1.0",
  "command": "http",
  "target": "https://example.com",
  "success": true,
  "result": {},
  "error": null,
  "error_code": null
}

The "result" field contains command-specific diagnostic information.

The "success" field indicates whether the diagnostic completed successfully:
- DNS, HTTP and TLS checks report whether their respective checks succeeded.
- MQTT reports whether a valid MQTT broker response was received. A broker rejection is still a valid response.
- TCP scans report success when scan results are available. Individual port states are reported separately.

Latency values are expressed in milliseconds and rounded to two decimal places in JSON reports.

The CLI returns:
- Exit code 0 when the diagnostic succeeds.
- Exit code 1 when the diagnostic fails.

TLS Certificate Verification

NetProbe uses Python's SSL support to validate TLS certificates.

When a custom CA certificate is provided with "--cafile", NetProbe relaxes OpenSSL's "VERIFY_X509_STRICT" checks to support certain legacy CA certificates, including the Mosquitto public test CA.

Certificate verification and hostname checking remain enabled. However, strict X.509 profile checks are relaxed when using a custom CA.

Only use CA certificates obtained from sources you trust. This compatibility behavior is intended for controlled testing and should not be treated as a reason to weaken production trust configurations.

Test Certificates

The "certs/" directory contains public certificates used for testing.

The Mosquitto test CA is intended exclusively for connections to the public Mosquitto test broker. It is not a general-purpose or production trust authority.

See "certs/README.md" for details.

Development

Run the automated tests:

pytest -v

Check Python syntax:

python -m compileall -q src tests

Install the project in editable mode:

python -m pip install -e ".[dev]"

Project Structure

networkTermux/
├── certs/          Test CA certificates
├── logs/           Runtime logs
├── src/netprobe/   Application source code
└── tests/          Automated tests

Project Status

Under active development.
