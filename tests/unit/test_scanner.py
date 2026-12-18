import pytest

from sentinelscan.client import FetchedResponse, ScanRequestError
from sentinelscan.models import Severity
from sentinelscan.scanner import scan_target


def test_scan_target_returns_security_findings(monkeypatch):
    response = FetchedResponse(
        url="https://example.com",
        status_code=200,
        headers={},
        set_cookie_headers=(),
        body=b"",
    )

    monkeypatch.setattr(
        "sentinelscan.scanner.fetch_url",
        lambda target: response,
    )

    result = scan_target("https://example.com")

    assert result.target == "https://example.com"
    assert len(result.findings) == 5

    hsts = next(
        finding
        for finding in result.findings
        if finding.check_id == "missing-strict-transport-security"
    )
    assert hsts.severity == Severity.HIGH


def test_scan_target_propagates_request_errors(monkeypatch):
    def fail_request(target):
        raise ScanRequestError("HTTP request failed.")

    monkeypatch.setattr(
        "sentinelscan.scanner.fetch_url",
        fail_request,
    )

    with pytest.raises(ScanRequestError, match="HTTP request failed"):
        scan_target("https://example.com")


def test_scan_target_combines_header_and_cookie_findings(monkeypatch):
    response = FetchedResponse(
        url="https://example.com",
        status_code=200,
        headers={},
        set_cookie_headers=("session=abc123; Secure",),
        body=b"",
    )

    monkeypatch.setattr(
        "sentinelscan.scanner.fetch_url",
        lambda target: response,
    )

    result = scan_target("https://example.com")

    finding_ids = {finding.check_id for finding in result.findings}

    # Five missing security headers.
    assert len(result.findings) == 7

    # Cookie-specific findings.
    assert "COOKIE_HTTPONLY" in finding_ids
    assert "COOKIE_SAMESITE" in finding_ids

    # Existing header analysis remains active.
    assert "missing-strict-transport-security" in finding_ids
