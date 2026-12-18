from dataclasses import dataclass

import httpcore
import httpx

from sentinelscan.http_security import ResolvedTarget, resolve_target_url

DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 256 * 1024


class ScanRequestError(RuntimeError):
    """Raised when an HTTP scan request fails."""


class ResponseTooLargeError(ScanRequestError):
    """Raised when the response exceeds the configured size limit."""


@dataclass(frozen=True)
class FetchedResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    set_cookie_headers: tuple[str, ...]
    body: bytes


class _PinnedNetworkBackend(httpcore.NetworkBackend):
    """Connect only to IP addresses validated before the HTTP request."""

    def __init__(self, target: ResolvedTarget) -> None:
        self._hostname = target.hostname
        self._port = target.port
        self._addresses = target.addresses
        self._backend = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> httpcore.NetworkStream:
        try:
            requested_host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise httpcore.ConnectError("Invalid connection hostname.") from exc

        if requested_host != self._hostname or port != self._port:
            raise httpcore.ConnectError(
                "The HTTP connection destination does not match the validated target."
            )

        last_error = None

        for address in self._addresses:
            try:
                return self._backend.connect_tcp(
                    str(address),
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc

        if last_error is not None:
            raise last_error

        raise httpcore.ConnectError("No validated IP address is available.")

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options=None,
    ) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("Unix socket connections are not allowed.")

    def sleep(self, seconds: float) -> None:
        self._backend.sleep(seconds)


class _PinnedHTTPTransport(httpx.HTTPTransport):
    """HTTPX transport using a pinned-IP HTTPcore network backend."""

    def __init__(self, target: ResolvedTarget) -> None:
        super().__init__(
            verify=True,
            trust_env=False,
            http1=True,
            http2=False,
        )

        # Replace HTTPX's default pool with one using our pinned backend.
        self._pool.close()
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(
                verify=True,
                trust_env=False,
            ),
            network_backend=_PinnedNetworkBackend(target),
            http1=True,
            http2=False,
        )


def fetch_url(
    target: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> FetchedResponse:
    """Fetch a target without following redirects or reading unbounded bodies."""
    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    if max_response_bytes <= 0:
        raise ValueError("Response size limit must be greater than zero.")

    resolved_target = resolve_target_url(target)

    selected_transport = _PinnedHTTPTransport(resolved_target)

    try:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            transport=selected_transport,
            headers={
                "User-Agent": "SentinelScan/0.1.0",
                "Accept-Encoding": "identity",
            },
        ) as client:
            with client.stream("GET", resolved_target.url) as response:
                content_encoding = response.headers.get("content-encoding", "identity")

                if content_encoding.strip().lower() != "identity":
                    raise ScanRequestError("Compressed responses are not supported.")

                body = bytearray()

                for chunk in response.iter_raw(chunk_size=8192):
                    if len(body) + len(chunk) > max_response_bytes:
                        raise ResponseTooLargeError(
                            f"Response exceeded the {max_response_bytes}-byte limit."
                        )

                    body.extend(chunk)

                return FetchedResponse(
                    url=str(response.url),
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    set_cookie_headers=tuple(response.headers.get_list("set-cookie")),
                    body=bytes(body),
                )

    except ScanRequestError:
        raise
    except httpx.HTTPError as exc:
        raise ScanRequestError("The HTTP request failed.") from exc
