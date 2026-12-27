import json
from datetime import UTC, datetime

from sentinelscan.models import Finding, ScanResult, Severity
from sentinelscan.reports.json import generate_json_report


def test_generate_json_report_with_findings() -> None:
    result = ScanResult(
        target="https://example.com",
        findings=[
            Finding(
                check_id="COOKIE_SECURE",
                title="Cookie missing Secure",
                description="The cookie does not include the Secure attribute.",
                severity=Severity.HIGH,
                recommendation="Add the Secure attribute.",
            )
        ],
    )

    report = json.loads(generate_json_report(result))

    assert report["tool"]["name"] == "SentinelScan"
    assert report["tool"]["version"] == "0.1.0"
    assert report["target"] == "https://example.com"
    assert report["summary"]["total_findings"] == 1
    assert report["summary"]["by_severity"]["high"] == 1
    assert report["summary"]["by_severity"]["critical"] == 0
    assert len(report["findings"]) == 1
    assert report["findings"][0]["check_id"] == "COOKIE_SECURE"
    assert report["findings"][0]["severity"] == "high"


def test_generate_json_report_without_findings() -> None:
    result = ScanResult(
        target="https://example.com",
        findings=[],
    )

    report = json.loads(generate_json_report(result))

    assert report["target"] == "https://example.com"
    assert report["summary"]["total_findings"] == 0
    assert all(count == 0 for count in report["summary"]["by_severity"].values())
    assert report["findings"] == []


def test_generate_json_report_preserves_unicode() -> None:
    result = ScanResult(
        target="https://example.com",
        findings=[
            Finding(
                check_id="TEST_UNICODE",
                title="Configuración insegura",
                description="Falta protección de sesión.",
                severity=Severity.MEDIUM,
                recommendation="Añadir protección adecuada.",
            )
        ],
    )

    report = generate_json_report(result)

    assert "Configuración insegura" in report
    assert "\\u" not in report


def test_generate_json_report_has_valid_utc_timestamp() -> None:
    result = ScanResult(target="https://example.com")

    report = json.loads(generate_json_report(result))
    generated_at = datetime.fromisoformat(report["generated_at"])

    assert generated_at.tzinfo == UTC
