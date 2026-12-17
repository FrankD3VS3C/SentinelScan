import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit


class UnsafeTargetError(ValueError):
    """Raised when a scan target is not considered safe."""


BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".test",
)


@dataclass(frozen=True)
class ResolvedTarget:
    """A validated URL and the public IP addresses resolved for it."""

    url: str
    hostname: str
    port: int
    addresses: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]


def _normalize_hostname(hostname: str) -> str:
    """Normalize a hostname for comparison with HTTP transport hosts."""
    return hostname.rstrip(".").encode("idna").decode("ascii").lower()


def _is_public_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Reject non-public addresses, including IPv4-mapped IPv6 addresses."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped.is_global

    return address.is_global


def resolve_target_url(target: str) -> ResolvedTarget:
    """Validate a target and retain its resolved public IP addresses."""
    if not isinstance(target, str) or not target:
        raise UnsafeTargetError("A target URL is required.")

    try:
        parsed = urlsplit(target)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise UnsafeTargetError("Invalid target URL.") from exc

    scheme = parsed.scheme.lower()

    if scheme not in {"http", "https"}:
        raise UnsafeTargetError("Only HTTP and HTTPS URLs are allowed.")

    if not hostname:
        raise UnsafeTargetError("The target URL must include a hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise UnsafeTargetError("URLs containing credentials are not allowed.")

    try:
        normalized_hostname = _normalize_hostname(hostname)
    except UnicodeError as exc:
        raise UnsafeTargetError("Invalid target hostname.") from exc

    if (
        not normalized_hostname
        or normalized_hostname == "localhost"
        or normalized_hostname.endswith(BLOCKED_SUFFIXES)
    ):
        raise UnsafeTargetError("Local or internal hostnames are not allowed.")

    if port is None:
        port = 443 if scheme == "https" else 80

    if not 1 <= port <= 65535:
        raise UnsafeTargetError("Invalid target port.")

    try:
        addresses = {ipaddress.ip_address(normalized_hostname)}
    except ValueError:
        try:
            resolved = socket.getaddrinfo(
                normalized_hostname,
                port,
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise UnsafeTargetError("The target hostname could not be resolved.") from exc

        try:
            addresses = {ipaddress.ip_address(info[4][0]) for info in resolved}
        except ValueError as exc:
            raise UnsafeTargetError("The target returned an invalid IP address.") from exc

    if not addresses:
        raise UnsafeTargetError("The target hostname has no valid IP addresses.")

    if any(not _is_public_address(address) for address in addresses):
        raise UnsafeTargetError("The target resolves to a non-public IP address.")

    return ResolvedTarget(
        url=target,
        hostname=normalized_hostname,
        port=port,
        addresses=tuple(sorted(addresses, key=lambda address: (address.version, int(address)))),
    )


def validate_target_url(target: str) -> str:
    """Validate an HTTP(S) target and reject non-public destinations."""
    return resolve_target_url(target).url
