import ipaddress
import ssl

import httpcore
import pytest

from sentinelscan.client import _PinnedNetworkBackend
from sentinelscan.http_security import ResolvedTarget, UnsafeTargetError, resolve_target_url


def make_target(
    addresses: tuple[ipaddress.IPv4Address, ...] | None = None,
) -> ResolvedTarget:
    return ResolvedTarget(
        url="https://example.com",
        hostname="example.com",
        port=443,
        addresses=addresses or (ipaddress.ip_address("93.184.216.34"),),
    )


def test_connects_to_pinned_ip_not_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _PinnedNetworkBackend(make_target())
    calls = []
    expected_stream = object()

    def fake_connect_tcp(host: str, port: int, **kwargs):
        calls.append((host, port, kwargs))
        return expected_stream

    monkeypatch.setattr(backend._backend, "connect_tcp", fake_connect_tcp)

    result = backend.connect_tcp("example.com", 443)

    assert result is expected_stream
    assert calls[0][0] == "93.184.216.34"
    assert calls[0][0] != "example.com"
    assert calls[0][1] == 443


@pytest.mark.parametrize(
    ("host", "port"),
    [
        ("attacker.example", 443),
        ("example.com", 8443),
    ],
)
def test_rejects_unvalidated_connection_destination(
    monkeypatch: pytest.MonkeyPatch,
    host: str,
    port: int,
) -> None:
    backend = _PinnedNetworkBackend(make_target())
    calls = []

    def fake_connect_tcp(*args, **kwargs):
        calls.append((args, kwargs))
        return object()

    monkeypatch.setattr(backend._backend, "connect_tcp", fake_connect_tcp)

    with pytest.raises(httpcore.ConnectError):
        backend.connect_tcp(host, port)

    assert calls == []


def test_tries_next_pinned_ip_after_connection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    addresses = (
        ipaddress.ip_address("93.184.216.34"),
        ipaddress.ip_address("1.1.1.1"),
    )
    backend = _PinnedNetworkBackend(make_target(addresses))
    calls = []
    expected_stream = object()

    def fake_connect_tcp(host: str, port: int, **kwargs):
        calls.append(host)
        if host == "93.184.216.34":
            raise httpcore.ConnectError("Connection failed")
        return expected_stream

    monkeypatch.setattr(backend._backend, "connect_tcp", fake_connect_tcp)

    result = backend.connect_tcp("example.com", 443)

    assert result is expected_stream
    assert calls == ["93.184.216.34", "1.1.1.1"]


def test_rejects_explicit_zero_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_dns_lookup(*args, **kwargs):
        pytest.fail("DNS lookup should not happen for an invalid port.")

    monkeypatch.setattr(
        "sentinelscan.http_security.socket.getaddrinfo",
        unexpected_dns_lookup,
    )

    with pytest.raises(UnsafeTargetError):
        resolve_target_url("https://example.com:0")


def test_httpcore_uses_pinned_ip_and_original_hostname_for_tls(monkeypatch):
    target = make_target()
    backend = _PinnedNetworkBackend(target)

    calls = {}

    class FakeStream:
        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            calls["ssl_context"] = ssl_context
            calls["server_hostname"] = server_hostname
            return self

        def close(self):
            pass

    fake_stream = FakeStream()

    def fake_connect_tcp(host, port, **kwargs):
        calls["tcp_host"] = host
        calls["tcp_port"] = port
        return fake_stream

    monkeypatch.setattr(backend._backend, "connect_tcp", fake_connect_tcp)

    ssl_context = ssl.create_default_context()

    connection = httpcore.HTTPConnection(
        origin=httpcore.Origin(b"https", b"example.com", 443),
        ssl_context=ssl_context,
        network_backend=backend,
    )

    request = httpcore.Request("GET", "https://example.com")

    try:
        result = connection._connect(request)
    finally:
        connection.close()

    assert result is fake_stream
    assert calls["tcp_host"] == "93.184.216.34"
    assert calls["tcp_port"] == 443
    assert calls["server_hostname"] == "example.com"
    assert calls["ssl_context"].check_hostname is True
    assert calls["ssl_context"].verify_mode == ssl.CERT_REQUIRED


def test_raises_last_error_when_all_pinned_ips_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _PinnedNetworkBackend(make_target())
    expected_error = httpcore.ConnectError("Connection failed")

    def failing_connect_tcp(host: str, port: int, **kwargs):
        raise expected_error

    monkeypatch.setattr(backend._backend, "connect_tcp", failing_connect_tcp)

    with pytest.raises(httpcore.ConnectError) as exc_info:
        backend.connect_tcp("example.com", 443)

    assert exc_info.value is expected_error


def test_rejects_unix_socket_connections() -> None:
    backend = _PinnedNetworkBackend(make_target())

    with pytest.raises(httpcore.ConnectError, match="Unix socket"):
        backend.connect_unix_socket("/tmp/example.sock")


def test_rejects_empty_validated_addresses():
    target = ResolvedTarget(
        url="https://example.com",
        hostname="example.com",
        port=443,
        addresses=(),
    )

    backend = _PinnedNetworkBackend(target)

    with pytest.raises(httpcore.ConnectError, match="No validated IP"):
        backend.connect_tcp("example.com", 443)
