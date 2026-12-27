import json

from sentinelscan.models import ScanResult


def generate_json_report(result: ScanResult) -> str:
    """Generate a JSON report from a scan result."""
    return json.dumps(
        result.model_dump(mode="json"),
        indent=2,
        ensure_ascii=False,
    )
