import json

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

    assert report["target"] == "https://example.com"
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
