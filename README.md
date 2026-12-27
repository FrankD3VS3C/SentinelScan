# SentinelScan

**Passive web security configuration scanner built with Python.**

SentinelScan is a command-line tool that audits HTTP security headers and cookie security attributes on authorized public web targets. It identifies missing security configurations and provides actionable recommendations.

## Features

- Passive HTTP and HTTPS security configuration auditing.
- Detection of missing security headers:
  - HTTP Strict Transport Security (HSTS)
  - Content Security Policy (CSP)
  - X-Content-Type-Options
  - Referrer-Policy
  - Permissions-Policy
- Cookie security attribute auditing:
  - HttpOnly
  - Secure
  - SameSite
- Independent analysis of multiple `Set-Cookie` headers.
- Public IP validation and DNS resolution checks.
- Pinned IP connections to mitigate DNS rebinding and SSRF risks.
- TLS certificate verification.
- Redirects disabled by default.
- Configurable response size and request timeout limits.
- Structured JSON report generation with tool metadata and UTC timestamps.
- Findings summary with total counts and severity breakdown.
- JSON report export through the CLI using `--output`.
- Unicode-preserving JSON serialization.
- Automated tests with pytest and coverage reporting.

## Requirements

- Python 3.12 or newer.
- pip.

## Installation

Clone the repository:

```bash
git clone https://github.com/FrankD3VS3C/SentinelScan.git
cd SentinelScan
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install the project with development dependencies:

```bash
python -m pip install -e ".[dev]"
```

## Usage

Display the installed version:

```bash
sentinelscan --version
```

Display command help:

```bash
sentinelscan scan --help
```

Scan an authorized public target:

```bash
sentinelscan scan https://example.com
```

Save the report as JSON:

```bash
sentinelscan scan https://example.com --output report.json
```

You can also use the shorter output option:

```bash
sentinelscan scan https://example.com -o report.json
```

## Security and scope

SentinelScan is designed for passive security configuration auditing.

- Only scan public targets you own or are explicitly authorized to assess.
- Private, local and non-public IP destinations are rejected.
- DNS results are validated and connections are pinned to validated IP addresses.
- HTTP redirects are not followed.
- TLS certificate verification is enabled.
- Response size and request timeout are limited.

SentinelScan does not attempt exploitation, authentication bypass, vulnerability exploitation or intrusive testing.

## Development

Run the test suite:

```bash
pytest
```

Run tests with coverage:

```bash
pytest --cov=sentinelscan --cov-report=term-missing
```

Run lint checks:

```bash
ruff check .
```

Check formatting:

```bash
ruff format --check .
```

## License

License information will be added when the project license is selected.