from sentinelscan.models import Finding, ScanResult, Severity


def test_finding_accepts_valid_data() -> None:
    finding = Finding(
        check_id="missing-hsts",
        title="Missing HSTS header",
        description="The server does not return Strict-Transport-Security.",
        severity=Severity.HIGH,
        recommendation="Configure the Strict-Transport-Security header.",
    )

    assert finding.severity == Severity.HIGH
    assert finding.check_id == "missing-hsts"


def test_scan_result_starts_with_empty_findings() -> None:
    result = ScanResult(target="https://example.com")

    assert result.target == "https://example.com"
    assert result.findings == []


def test_scan_result_accepts_findings() -> None:
    finding = Finding(
        check_id="missing-csp",
        title="Missing CSP",
        description="Content Security Policy is not configured.",
        severity=Severity.MEDIUM,
        recommendation="Configure a Content-Security-Policy header.",
    )

    result = ScanResult(
        target="https://example.com",
        findings=[finding],
    )

    assert len(result.findings) == 1
    assert result.findings[0].check_id == "missing-csp"
