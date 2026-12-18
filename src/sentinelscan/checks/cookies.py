from collections.abc import Sequence

from sentinelscan.models import Finding, ScanResult, Severity


def audit_cookies(
    target: str,
    set_cookie_headers: Sequence[str],
) -> ScanResult:
    """Audit HTTP response cookies for missing security attributes."""
    findings: list[Finding] = []

    for cookie in set_cookie_headers:
        cookie_parts = [part.strip() for part in cookie.split(";")]
        cookie_name = cookie_parts[0].split("=", maxsplit=1)[0].strip()

        attributes = {part.split("=", maxsplit=1)[0].strip().lower() for part in cookie_parts[1:]}

        if "httponly" not in attributes:
            findings.append(
                Finding(
                    check_id="COOKIE_HTTPONLY",
                    title=f"Cookie '{cookie_name}' missing HttpOnly",
                    description="The cookie does not include the HttpOnly attribute.",
                    severity=Severity.MEDIUM,
                    recommendation="Add the HttpOnly attribute to prevent JavaScript access.",
                )
            )

        if "secure" not in attributes:
            findings.append(
                Finding(
                    check_id="COOKIE_SECURE",
                    title=f"Cookie '{cookie_name}' missing Secure",
                    description="The cookie does not include the Secure attribute.",
                    severity=Severity.HIGH,
                    recommendation=(
                        "Add the Secure attribute so the cookie is sent only over HTTPS."
                    ),
                )
            )

        if not any(attribute.startswith("samesite") for attribute in attributes):
            findings.append(
                Finding(
                    check_id="COOKIE_SAMESITE",
                    title=f"Cookie '{cookie_name}' missing SameSite",
                    description="The cookie does not define a SameSite policy.",
                    severity=Severity.MEDIUM,
                    recommendation="Set an appropriate SameSite policy, such as Lax or Strict.",
                )
            )

    return ScanResult(target=target, findings=findings)
