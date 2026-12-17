from sentinelscan.models import Finding, ScanResult, Severity

SECURITY_HEADERS = {
    "strict-transport-security": {
        "title": "Missing HTTP Strict Transport Security",
        "description": (
            "The server does not provide an HSTS header to instruct browsers to use HTTPS."
        ),
        "severity": Severity.HIGH,
        "recommendation": (
            "Configure Strict-Transport-Security with an appropriate "
            "max-age value after confirming HTTPS works correctly."
        ),
    },
    "content-security-policy": {
        "title": "Missing Content Security Policy",
        "description": (
            "The server does not provide a Content Security Policy "
            "to help restrict the resources browsers can load."
        ),
        "severity": Severity.MEDIUM,
        "recommendation": ("Define a Content-Security-Policy appropriate for the application."),
    },
    "x-content-type-options": {
        "title": "Missing X-Content-Type-Options",
        "description": ("The server does not explicitly prevent MIME type sniffing."),
        "severity": Severity.LOW,
        "recommendation": "Configure X-Content-Type-Options: nosniff.",
    },
    "referrer-policy": {
        "title": "Missing Referrer Policy",
        "description": (
            "The server does not define a policy controlling "
            "how much referrer information is shared."
        ),
        "severity": Severity.LOW,
        "recommendation": ("Configure a Referrer-Policy appropriate for the application."),
    },
    "permissions-policy": {
        "title": "Missing Permissions Policy",
        "description": ("The server does not define restrictions for browser features."),
        "severity": Severity.INFO,
        "recommendation": (
            "Consider configuring a Permissions-Policy to restrict unnecessary browser features."
        ),
    },
}


def audit_security_headers(
    target: str,
    headers: dict[str, str],
) -> ScanResult:
    normalized_headers = {name.lower(): value.strip() for name, value in headers.items()}

    findings: list[Finding] = []

    for header_name, metadata in SECURITY_HEADERS.items():
        if header_name not in normalized_headers:
            findings.append(
                Finding(
                    check_id=f"missing-{header_name}",
                    **metadata,
                )
            )

    return ScanResult(
        target=target,
        findings=findings,
    )
