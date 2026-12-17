from typer.testing import CliRunner

from sentinelscan.cli import app
from sentinelscan.models import Finding, ScanResult, Severity

runner = CliRunner()


def test_scan_command_displays_findings(monkeypatch):
    result_data = ScanResult(
        target="https://example.com",
        findings=[
            Finding(
                check_id="missing-hsts",
                title="Missing HSTS",
                description="HSTS header is missing.",
                severity=Severity.HIGH,
                recommendation="Configure HSTS.",
            )
        ],
    )

    monkeypatch.setattr(
        "sentinelscan.cli.scan_target",
        lambda target: result_data,
    )

    result = runner.invoke(app, ["scan", "https://example.com"])

    assert result.exit_code == 0
    assert "SentinelScan report" in result.output
    assert "[HIGH] Missing HSTS" in result.output
    assert "Configure HSTS." in result.output


def test_scan_command_handles_request_errors(monkeypatch):
    from sentinelscan.client import ScanRequestError

    def fail_scan(target):
        raise ScanRequestError("HTTP request failed.")

    monkeypatch.setattr("sentinelscan.cli.scan_target", fail_scan)

    result = runner.invoke(app, ["scan", "https://example.com"])

    assert result.exit_code == 1
    assert "Scan failed: HTTP request failed." in result.output


def test_version_callback_displays_version():
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert "SentinelScan 0.1.0" in result.output


def test_scan_command_reports_no_findings(monkeypatch):
    result_data = ScanResult(
        target="https://example.com",
        findings=[],
    )

    monkeypatch.setattr(
        "sentinelscan.cli.scan_target",
        lambda target: result_data,
    )

    result = runner.invoke(app, ["scan", "https://example.com"])

    assert result.exit_code == 0
    assert "No missing security headers detected." in result.output


def test_scan_command_saves_json_report(monkeypatch, tmp_path):
    result_data = ScanResult(
        target="https://example.com",
        findings=[
            Finding(
                check_id="HSTS",
                title="Missing HTTP Strict Transport Security",
                description="The HSTS header is missing.",
                severity=Severity.HIGH,
                recommendation="Configure the HSTS header.",
            )
        ],
    )
    output_file = tmp_path / "report.json"

    monkeypatch.setattr(
        "sentinelscan.cli.scan_target",
        lambda target: result_data,
    )

    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--output", str(output_file)],
    )

    assert result.exit_code == 0
    assert output_file.exists()
    assert "Report saved to:" in result.output

    saved_report = ScanResult.model_validate_json(output_file.read_text(encoding="utf-8"))

    assert saved_report == result_data


def test_scan_command_handles_output_write_error(monkeypatch, tmp_path):
    result_data = ScanResult(
        target="https://example.com",
        findings=[],
    )
    output_file = tmp_path / "missing" / "report.json"

    monkeypatch.setattr(
        "sentinelscan.cli.scan_target",
        lambda target: result_data,
    )

    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--output", str(output_file)],
    )

    assert result.exit_code == 1
    assert "Could not save report:" in result.output
