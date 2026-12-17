"""Target scope guard — BRAIN.md invariant 7 (mandatory, never bypassed).

No request leaves Doppel unless the URL scheme, host, and port are valid and
authorized. Any non-localhost host additionally requires explicit authorization
(`--confirm-authorized` at the CLI). Malformed URLs, userinfo authority tricks,
disallowed schemes, and unsafe redirects are rejected conservatively.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

if TYPE_CHECKING:
    from doppel.settings import ScopeConfig

DEFAULT_ALLOWLIST: tuple[str, ...] = ("localhost", "127.0.0.1", "::1")
DEFAULT_SCHEMES: tuple[str, ...] = ("http", "https")
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class ScopeError(RuntimeError):
    """Raised when a target URL or destination is outside authorized scope."""


def _parse_allowlist_entry(raw: str) -> tuple[str, int | None]:
    """Parse 'host', '[::1]', 'host:port', or '[::1]:port' into (host, port|None)."""
    entry = raw.strip().lower()
    if not entry:
        raise ScopeError("Empty entry in scope allowlist.")
    if entry.startswith("["):
        if "]" not in entry:
            raise ScopeError(f"Malformed IPv6 allowlist entry: {raw!r}")
        host_part, rest = entry[1:].split("]", 1)
        port: int | None = None
        if rest:
            if not rest.startswith(":"):
                raise ScopeError(f"Malformed IPv6 allowlist entry: {raw!r}")
            port = _parse_port(rest[1:], raw)
        return host_part.rstrip("."), port
    if entry.count(":") == 1:
        host_part, port_part = entry.rsplit(":", 1)
        return host_part.rstrip("."), _parse_port(port_part, raw)
    # Bare IPv6 (e.g. "::1") has >=2 colons and no port.
    return entry.rstrip("."), None


def _parse_port(port_text: str, context: str) -> int:
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ScopeError(f"Invalid port in {context!r}") from exc
    if not (1 <= port <= 65535):
        raise ScopeError(f"Port out of range (1-65535) in {context!r}")
    return port


class ScopeGuard:
    """Allowlist, scheme, port, and redirect gate for outbound request targets."""

    def __init__(
        self,
        allowlist: Iterable[str] | None = None,
        *,
        allowed_ports: Iterable[int] | None = None,
        allowed_schemes: Iterable[str] | None = None,
    ) -> None:
        raw_hosts = allowlist if allowlist is not None else DEFAULT_ALLOWLIST
        hosts: set[str] = set()
        host_ports: set[tuple[str, int]] = set()
        display_entries: list[str] = []
        for item in raw_hosts:
            host, port = _parse_allowlist_entry(item)
            display_entries.append(item.strip().lower())
            if port is None:
                hosts.add(host)
            else:
                host_ports.add((host, port))
        self._hosts: frozenset[str] = frozenset(hosts)
        self._host_ports: frozenset[tuple[str, int]] = frozenset(host_ports)
        self.allowlist: frozenset[str] = frozenset(display_entries)
        self.allowed_ports: frozenset[int] = frozenset(allowed_ports or ())
        self.allowed_schemes: frozenset[str] = frozenset(
            s.lower() for s in (allowed_schemes if allowed_schemes is not None else DEFAULT_SCHEMES)
        )

    @classmethod
    def from_config(cls, config: ScopeConfig) -> ScopeGuard:
        """Build a ScopeGuard from a Pydantic ScopeConfig."""
        return cls(
            allowlist=config.allowlist,
            allowed_ports=config.allowed_ports,
            allowed_schemes=config.allowed_schemes,
        )

    @staticmethod
    def _validate_url(url: str):
        if not isinstance(url, str) or not url:
            raise ScopeError(f"Cannot determine target from empty URL: {url!r}")
        if url != url.strip() or any(ord(c) <= 0x1F or ord(c) == 0x7F for c in url):
            raise ScopeError(f"Malformed URL contains control characters or surrounding whitespace: {url!r}")
        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise ScopeError(f"Malformed URL {url!r}: {exc}") from exc
        if any(c.isspace() for c in parsed.scheme) or any(c.isspace() for c in parsed.netloc):
            raise ScopeError(f"Malformed URL contains whitespace in authority/scheme: {url!r}")
        if "\\" in parsed.scheme or "\\" in parsed.netloc:
            raise ScopeError(f"Malformed URL contains backslash in authority/scheme: {url!r}")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ScopeError(f"URL userinfo is not permitted: {url!r}")
        return parsed

    @staticmethod
    def host_of(url: str) -> str:
        try:
            return (urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""

    def check(self, url: str, *, confirm_authorized: bool = False) -> str:
        """Validate scheme, host, port, and authorization; return host or raise ScopeError."""
        parsed = self._validate_url(url)
        scheme = parsed.scheme.lower()
        if scheme not in self.allowed_schemes:
            raise ScopeError(
                f"Disallowed URL scheme {scheme!r} in {url!r}. "
                f"Allowed schemes: {sorted(self.allowed_schemes)}."
            )

        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            raise ScopeError(f"Cannot determine a host from URL: {url!r}")

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"Invalid port in URL {url!r}: {exc}") from exc

        if explicit_port is not None and not (1 <= explicit_port <= 65535):
            raise ScopeError(f"Port {explicit_port} out of range (1-65535) in URL: {url!r}")
        effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)

        if self.allowed_ports and effective_port not in self.allowed_ports:
            raise ScopeError(
                f"Port {effective_port} in {url!r} is not in allowed ports "
                f"{sorted(self.allowed_ports)}."
            )

        if host not in self._hosts and (host, effective_port) not in self._host_ports:
            raise ScopeError(
                f"Host {host!r} (port {effective_port}) is not in the scope allowlist "
                f"{sorted(self.allowlist)}. Refusing to send a request."
            )

        if host not in _LOCAL_HOSTS and not confirm_authorized:
            raise ScopeError(
                f"Host {host!r} is non-localhost. Re-run with --confirm-authorized "
                f"only if you are authorized to test it."
            )
        return host

    def check_redirect(
        self, source_url: str, location: str, *, confirm_authorized: bool = False
    ) -> str:
        """Conservatively validate a redirect Location before following it."""
        if not isinstance(location, str) or not location.strip():
            raise ScopeError("Refusing redirect with empty Location header.")
        if any(ord(c) <= 0x1F or ord(c) == 0x7F or c.isspace() for c in location) or "\\" in location:
            raise ScopeError(f"Refusing malformed redirect Location: {location!r}")

        source_parsed = self._validate_url(source_url)
        target = urljoin(source_url, location)
        target_host = self.check(target, confirm_authorized=confirm_authorized)
        target_parsed = urlsplit(target)

        source_host = (source_parsed.hostname or "").lower().rstrip(".")
        if target_host != source_host:
            raise ScopeError(
                f"Refusing cross-host redirect from {source_host!r} to {target_host!r}."
            )
        if source_parsed.scheme.lower() == "https" and target_parsed.scheme.lower() == "http":
            raise ScopeError(
                f"Refusing HTTPS-to-HTTP downgrade redirect from {source_url!r} to {target!r}."
            )
        return target
