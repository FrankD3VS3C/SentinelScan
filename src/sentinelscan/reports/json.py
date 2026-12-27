import json
from collections import Counter
from datetime import UTC, datetime
from importlib.metadata import version

from sentinelscan.models import ScanResult, Severity


def generate_json_report(result: ScanResult) -> str:
    """Generate a JSON report with metadata and findings summary."""
    severity_counts = Counter(finding.severity.value for finding in result.findings)

    report = {
        "tool": {
            "name": "SentinelScan",
            "version": version("sentinelscan"),
        },
        "generated_at": datetime.now(UTC).isoformat(),
        "target": result.target,
        "summary": {
            "total_findings": len(result.findings),
            "by_severity": {
                severity.value: severity_counts.get(severity.value, 0) for severity in Severity
            },
        },
        "findings": [finding.model_dump(mode="json") for finding in result.findings],
    }

    return json.dumps(
        report,
        indent=2,
        ensure_ascii=False,
    )
