import socket

import pytest

from sentinelscan.http_security import (
    UnsafeTargetError,
    resolve_target_url,
    validate_target_url,
)


def fake_public_dns(
    hostname: str,
    port: int,
    type: int,
) -> list[tuple]:
    return [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("93.184.216.34", port),
        )
    ]


def test_accepts_public_ip_literal() -> None:
    assert validate_target_url("https://8.8.8.8") == "https://8.8.8.8"


def test_accepts_public_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", fake_public_dns)

    target = "https://example.com"

    assert validate_target_url(target) == target


@pytest.mark.parametrize(
    "target",
    [
        "http://localhost",
        "http://127.0.0.1",
        "http://192.168.1.10",
        "http://10.0.0.1",
        "http://169.254.169.254",
        "http://service.internal",
        "http://service.local",
    ],
)
def test_rejects_local_and_private_targets(target: str) -> None:
    with pytest.raises(UnsafeTargetError):
        validate_target_url(target)


@pytest.mark.parametrize(
    "target",
    [
        "ftp://example.com",
        "https://user:password@example.com",
        "https:///missing-host",
        "https://",
    ],
)
def test_rejects_invalid_or_unsupported_targets(target: str) -> None:
    with pytest.raises(UnsafeTargetError):
        validate_target_url(target)


def test_rejects_hostname_with_private_dns_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def private_dns(hostname: str, port: int, type: int) -> list[tuple]:
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", port),
            )
        ]

    monkeypatch.setattr(socket, "getaddrinfo", private_dns)

    with pytest.raises(UnsafeTargetError):
        validate_target_url("https://example.com")


def test_rejects_hostname_with_mixed_public_and_private_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def mixed_dns(hostname: str, port: int, type: int) -> list[tuple]:
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", port),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.168.1.10", port),
            ),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_dns)

    with pytest.raises(UnsafeTargetError):
        validate_target_url("https://example.com")


def test_rejects_unresolvable_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failed_dns(hostname: str, port: int, type: int) -> list[tuple]:
        raise socket.gaierror("Name resolution failed")

    monkeypatch.setattr(socket, "getaddrinfo", failed_dns)

    with pytest.raises(UnsafeTargetError):
        validate_target_url("https://example.com")


def test_accepts_public_ipv6_address() -> None:
    target = "https://[2001:4860:4860::8888]"

    assert validate_target_url(target) == target


@pytest.mark.parametrize(
    "target",
    [
        "http://[::1]",
        "http://[fc00::1]",
        "http://[fe80::1]",
        "http://[::ffff:127.0.0.1]",
    ],
)
def test_rejects_non_public_ipv6_addresses(target: str) -> None:
    with pytest.raises(UnsafeTargetError):
        validate_target_url(target)


@pytest.mark.parametrize(
    "target",
    [
        "http://service.test",
        "http://service.internal",
        "http://service.localhost",
    ],
)
def test_rejects_blocked_hostname_suffixes(target: str) -> None:
    with pytest.raises(UnsafeTargetError):
        validate_target_url(target)


@pytest.mark.parametrize(
    ("target", "expected_hostname"),
    [
        ("https://EXAMPLE.COM.", "example.com"),
        ("https://bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_normalizes_hostname_before_dns_lookup(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    expected_hostname: str,
) -> None:
    resolved_hostnames: list[str] = []

    def tracking_dns(hostname: str, port: int, type: int) -> list[tuple]:
        resolved_hostnames.append(hostname)
        return fake_public_dns(hostname, port, type)

    monkeypatch.setattr(socket, "getaddrinfo", tracking_dns)

    assert validate_target_url(target) == target
    assert resolved_hostnames == [expected_hostname]


def test_rejects_empty_dns_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [])

    with pytest.raises(UnsafeTargetError, match="no valid IP addresses"):
        validate_target_url("https://example.com")


def test_rejects_invalid_ip_from_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def invalid_dns(hostname: str, port: int, type: int) -> list[tuple]:
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("not-an-ip-address", port),
            )
        ]

    monkeypatch.setattr(socket, "getaddrinfo", invalid_dns)

    with pytest.raises(UnsafeTargetError, match="invalid IP address"):
        validate_target_url("https://example.com")


@pytest.mark.parametrize("target", ["", None, 123])
def test_rejects_missing_or_invalid_target_type(target):
    with pytest.raises(UnsafeTargetError, match="target URL is required"):
        resolve_target_url(target)


def test_rejects_invalid_port():
    with pytest.raises(UnsafeTargetError, match="Invalid target URL"):
        resolve_target_url("https://example.com:99999")


def test_rejects_hostname_with_invalid_idna(monkeypatch):
    def raise_unicode_error(hostname):
        raise UnicodeError("Invalid hostname")

    monkeypatch.setattr(
        "sentinelscan.http_security._normalize_hostname",
        raise_unicode_error,
    )

    with pytest.raises(UnsafeTargetError, match="Invalid target hostname"):
        resolve_target_url("https://example.com")
