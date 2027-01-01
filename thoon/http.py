"""Safe HTTP transport with manual 5-hop redirect handling."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .errors import RedirectError, ThoonError
from .platform import is_trusted_url

MAX_JSON_BYTES = 1 << 20  # 1 MiB
MAX_ERROR_BODY_BYTES = 4096
MAX_REDIRECTS = 5
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_SENSITIVE_HEADERS = frozenset({"authorization", "x-license-key", "x-device-id", "cookie"})

Transport = Callable[[Request, float], Any]


class _NoAutoRedirectHandler(HTTPRedirectHandler):
    """Prevents urllib from following redirects automatically."""

    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


_default_opener = build_opener(_NoAutoRedirectHandler())


def default_transport(request: Request, timeout: float) -> Any:
    return _default_opener.open(request, timeout=timeout)


def get_header(headers: Any, name: str) -> str | None:
    """Case-insensitive header lookup supporting both HTTPMessage and plain dicts."""
    if headers is None:
        return None
    val = headers.get(name)
    if isinstance(val, str):
        return val
    target = name.lower()
    items = headers.items() if hasattr(headers, "items") else ()
    for k, v in items:
        if isinstance(k, str) and k.lower() == target and isinstance(v, str):
            return v
    return None


def _origin(url: str) -> tuple[str, str, int]:
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port_val = parsed.port
    except ValueError as exc:
        raise RedirectError(f"invalid redirect URL: {exc}") from exc
    if port_val is not None:
        port = port_val
    elif scheme == "https":
        port = 443
    elif scheme == "http":
        port = 80
    else:
        port = -1
    return scheme, host, port


def _strip_headers(headers: dict[str, str], names: frozenset[str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in names}


def open_following_redirects(
    transport: Transport,
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    data: bytes | None,
    timeout: float,
    max_redirects: int = MAX_REDIRECTS,
) -> Any:
    """Execute an HTTP request, manually following redirects safely up to ``max_redirects``."""
    current_method = method.upper()
    current_url = url
    current_headers = dict(headers)
    current_data = data
    initial_origin = _origin(url)
    stayed_same_origin = True

    for hop in range(max_redirects + 1):
        req = Request(
            current_url,
            data=current_data,
            headers=current_headers,
            method=current_method,
        )
        try:
            response = transport(req, timeout)
            status = int(getattr(response, "status", getattr(response, "code", 200)))
            if status not in _REDIRECT_CODES:
                return response
            location = get_header(getattr(response, "headers", None), "Location")
            response.close()
        except HTTPError as err:
            status = err.code
            if status not in _REDIRECT_CODES:
                raise
            location = get_header(err.headers, "Location")
            err.close()

        if not location or not location.strip():
            raise RedirectError("redirect response missing Location header")
        if hop >= max_redirects:
            raise RedirectError(f"exceeded maximum of {max_redirects} redirects")

        next_url = urljoin(current_url, location.strip())
        src = _origin(current_url)
        dst = _origin(next_url)

        if dst[0] not in ("http", "https"):
            raise RedirectError(f"refused redirect to unsupported scheme: {dst[0]!r}")
        if src[0] == "https" and dst[0] != "https":
            raise RedirectError("refused insecure HTTPS -> HTTP redirect")
        if not is_trusted_url(next_url):
            raise RedirectError(f"refused untrusted redirect URL: {next_url!r}")

        if dst != initial_origin:
            stayed_same_origin = False
        if not stayed_same_origin:
            current_headers = _strip_headers(current_headers, _SENSITIVE_HEADERS)

        # On 303 (non-GET/HEAD) or 301/302 from POST, switch to GET and drop body/content headers.
        if (status == 303 and current_method not in ("GET", "HEAD")) or (
            current_method == "POST" and status in (301, 302)
        ):
            current_method = "GET"
            current_data = None
            current_headers = _strip_headers(
                current_headers, frozenset({"content-type", "content-length"})
            )

        current_url = next_url

    raise RedirectError(f"exceeded maximum of {max_redirects} redirects")


def read_limited(stream: Any, max_bytes: int = MAX_JSON_BYTES) -> bytes:
    """Read at most ``max_bytes`` from a response stream, raising ``ThoonError`` if exceeded."""
    chunks: list[bytes] = []
    total = 0
    while total <= max_bytes:
        remaining = max_bytes + 1 - total
        chunk: bytes = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise ThoonError(f"thoon: response body exceeded {max_bytes} bytes")
    return b"".join(chunks)


def read_error_snippet(stream: Any, max_bytes: int = MAX_ERROR_BODY_BYTES) -> str:
    """Read at most ``max_bytes`` from an error stream without raising on larger bodies."""
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        chunk: bytes = stream.read(max_bytes - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")
