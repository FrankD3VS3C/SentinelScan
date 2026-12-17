from sentinelscan.checks.headers import audit_security_headers
from sentinelscan.client import fetch_url
from sentinelscan.models import ScanResult


def scan_target(target: str) -> ScanResult:
    """Run passive security checks against an authorized HTTP(S) target."""
    response = fetch_url(target)

    return audit_security_headers(
        target=response.url,
        headers=response.headers,
    )
