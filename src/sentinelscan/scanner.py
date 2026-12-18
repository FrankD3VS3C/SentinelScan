from sentinelscan.checks.cookies import audit_cookies
from sentinelscan.checks.headers import audit_security_headers
from sentinelscan.client import fetch_url
from sentinelscan.models import ScanResult


def scan_target(target: str) -> ScanResult:
    """Run passive security checks against an authorized HTTP(S) target."""
    response = fetch_url(target)

    header_result = audit_security_headers(
        target=response.url,
        headers=response.headers,
    )

    cookie_result = audit_cookies(
        target=response.url,
        set_cookie_headers=response.set_cookie_headers,
    )

    return ScanResult(
        target=response.url,
        findings=[
            *header_result.findings,
            *cookie_result.findings,
        ],
    )
