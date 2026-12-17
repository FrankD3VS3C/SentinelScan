from sentinelscan.checks.headers import audit_security_headers
from sentinelscan.models import Severity


def test_detects_missing_security_headers() -> None:
    result = audit_security_headers(
        target="https://example.com",
        headers={},
    )

    assert result.target == "https://example.com"
    assert len(result.findings) == 5


def test_accepts_present_security_headers() -> None:
    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=()",
    }

    result = audit_security_headers(
        target="https://example.com",
        headers=headers,
    )

    assert result.findings == []


def test_header_matching_is_case_insensitive() -> None:
    result = audit_security_headers(
        target="https://example.com",
        headers={
            "STRICT-TRANSPORT-SECURITY": "max-age=31536000",
        },
    )

    assert len(result.findings) == 4
    assert all(
        finding.check_id != "missing-strict-transport-security" for finding in result.findings
    )


def test_missing_hsts_has_high_severity() -> None:
    result = audit_security_headers(
        target="https://example.com",
        headers={},
    )

    hsts_finding = next(
        finding
        for finding in result.findings
        if finding.check_id == "missing-strict-transport-security"
    )

    assert hsts_finding.severity == Severity.HIGH
