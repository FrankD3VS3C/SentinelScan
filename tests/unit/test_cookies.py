from sentinelscan.checks.cookies import audit_cookies
from sentinelscan.models import Severity


def test_detects_all_missing_cookie_attributes() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=("session=abc123; Path=/",),
    )

    assert len(result.findings) == 3

    finding_ids = {finding.check_id for finding in result.findings}

    assert finding_ids == {
        "COOKIE_HTTPONLY",
        "COOKIE_SECURE",
        "COOKIE_SAMESITE",
    }


def test_detects_no_issues_when_all_attributes_are_present() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=("session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax",),
    )

    assert result.findings == []


def test_detects_missing_httponly() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=("session=abc123; Secure; SameSite=Lax",),
    )

    assert [finding.check_id for finding in result.findings] == ["COOKIE_HTTPONLY"]


def test_detects_missing_secure() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=("session=abc123; HttpOnly; SameSite=Lax",),
    )

    assert [finding.check_id for finding in result.findings] == ["COOKIE_SECURE"]
    assert result.findings[0].severity == Severity.HIGH


def test_detects_missing_samesite() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=("session=abc123; HttpOnly; Secure",),
    )

    assert [finding.check_id for finding in result.findings] == ["COOKIE_SAMESITE"]


def test_cookie_attributes_are_case_insensitive() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=("session=abc123; HttpOnly; Secure; SameSite=Strict",),
    )

    assert result.findings == []


def test_returns_empty_findings_without_set_cookie_header() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=(),
    )

    assert result.findings == []


def test_audits_multiple_cookies_independently() -> None:
    result = audit_cookies(
        target="https://example.com",
        set_cookie_headers=(
            "session=abc123; HttpOnly; Secure; SameSite=Lax",
            "tracking=xyz789; Secure",
        ),
    )

    assert len(result.findings) == 2

    assert {finding.check_id for finding in result.findings} == {
        "COOKIE_HTTPONLY",
        "COOKIE_SAMESITE",
    }
