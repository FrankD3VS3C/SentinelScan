import ipaddress

import httpx
import pytest

from sentinelscan.client import (
    ResponseTooLargeError,
    ScanRequestError,
    fetch_url,
)
from sentinelscan.http_security import ResolvedTarget


def use_mock_transport(
    monkeypatch: pytest.MonkeyPatch,
    handler,
) -> None:
    monkeypatch.setattr(
        "sentinelscan.client._PinnedHTTPTransport",
        lambda target: httpx.MockTransport(handler),
    )


def make_streaming_response(
    status_code: int,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> httpx.Response:
    return httpx.Response(
        status_code,
        headers=headers,
        stream=httpx.ByteStream(body),
    )


def allow_test_target(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_resolve_target_url(target: str) -> ResolvedTarget:
        return ResolvedTarget(
            url=target,
            hostname="example.com",
            port=443,
            addresses=(ipaddress.ip_address("93.184.216.34"),),
        )

    monkeypatch.setattr(
        "sentinelscan.client.resolve_target_url",
        fake_resolve_target_url,
    )


def test_fetches_http_response(monkeypatch: pytest.MonkeyPatch) -> None:
    allow_test_target(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["accept-encoding"] == "identity"

        return make_streaming_response(
            200,
            headers={"Content-Type": "text/html"},
            body=b"<html>OK</html>",
        )

    use_mock_transport(monkeypatch, handler)

    result = fetch_url(
        "https://example.com",
    )

    assert result.status_code == 200
    assert result.body == b"<html>OK</html>"
    assert result.headers["content-type"] == "text/html"


def test_does_not_follow_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allow_test_target(monkeypatch)
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return make_streaming_response(
            302,
            headers={"Location": "http://127.0.0.1"},
        )

    use_mock_transport(monkeypatch, handler)

    result = fetch_url(
        "https://example.com",
    )

    assert result.status_code == 302
    assert len(requests) == 1


def test_rejects_response_exceeding_size_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allow_test_target(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return make_streaming_response(
            200,
            body=b"1234567890",
        )

    use_mock_transport(monkeypatch, handler)

    with pytest.raises(ResponseTooLargeError):
        fetch_url(
            "https://example.com",
            max_response_bytes=5,
        )


@pytest.mark.parametrize(
    ("timeout", "max_response_bytes"),
    [
        (0, 100),
        (-1, 100),
        (10, 0),
        (10, -1),
    ],
)
def test_rejects_invalid_limits(
    timeout: float,
    max_response_bytes: int,
) -> None:
    with pytest.raises(ValueError):
        fetch_url(
            "https://example.com",
            timeout=timeout,
            max_response_bytes=max_response_bytes,
        )


def test_wraps_http_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    allow_test_target(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "Connection failed",
            request=request,
        )

    use_mock_transport(monkeypatch, handler)

    with pytest.raises(ScanRequestError):
        fetch_url(
            "https://example.com",
        )


def test_closes_transport_after_request(monkeypatch: pytest.MonkeyPatch) -> None:
    allow_test_target(monkeypatch)

    class TrackingTransport(httpx.MockTransport):
        def __init__(self, handler):
            super().__init__(handler)
            self.closed = False

        def close(self) -> None:
            self.closed = True
            super().close()

    transport = TrackingTransport(lambda request: make_streaming_response(200, body=b"OK"))

    monkeypatch.setattr(
        "sentinelscan.client._PinnedHTTPTransport",
        lambda target: transport,
    )

    result = fetch_url("https://example.com")

    assert result.status_code == 200
    assert transport.closed is True


def test_rejects_compressed_responses(monkeypatch: pytest.MonkeyPatch) -> None:
    allow_test_target(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return make_streaming_response(
            200,
            headers={"Content-Encoding": "gzip"},
            body=b"compressed-data",
        )

    use_mock_transport(monkeypatch, handler)

    with pytest.raises(ScanRequestError, match="Compressed responses"):
        fetch_url("https://example.com")


def test_wraps_stream_read_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    allow_test_target(monkeypatch)

    class FailingStream(httpx.SyncByteStream):
        def __iter__(self):
            yield b"partial response"
            raise httpx.ReadError("Connection interrupted")

        def close(self) -> None:
            pass

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=FailingStream(),
        )

    use_mock_transport(monkeypatch, handler)

    with pytest.raises(ScanRequestError, match="HTTP request failed"):
        fetch_url("https://example.com")


@pytest.mark.parametrize(
    "content_encoding",
    [
        "GZIP",
        " br ",
        "deflate",
    ],
)
def test_rejects_unsupported_content_encoding(
    monkeypatch: pytest.MonkeyPatch,
    content_encoding: str,
) -> None:
    allow_test_target(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return make_streaming_response(
            200,
            headers={"Content-Encoding": content_encoding},
            body=b"encoded-data",
        )

    use_mock_transport(monkeypatch, handler)

    with pytest.raises(ScanRequestError, match="Compressed responses"):
        fetch_url("https://example.com")


def test_preserves_multiple_set_cookie_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allow_test_target(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[
                ("Set-Cookie", "session=abc123; HttpOnly; Secure"),
                ("Set-Cookie", "tracking=xyz789; Secure"),
            ],
            stream=httpx.ByteStream(b"OK"),
        )

    use_mock_transport(monkeypatch, handler)

    result = fetch_url("https://example.com")

    assert result.set_cookie_headers == (
        "session=abc123; HttpOnly; Secure",
        "tracking=xyz789; Secure",
    )
