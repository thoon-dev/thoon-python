"""Safe HTTP transport with manual 5-hop redirect handling."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .errors import RedirectError

MAX_JSON_BYTES = 1 << 20  # 1 MiB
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


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if parsed.port is not None:
        port = parsed.port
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

    for hop in range(max_redirects + 1):
        req = Request(
            current_url,
            data=current_data,
            headers=current_headers,
            method=current_method,
        )
        try:
            response = transport(req, timeout)
            status = getattr(response, "status", getattr(response, "code", 200))
            if status not in _REDIRECT_CODES:
                return response
            location = response.headers.get("Location") if response.headers is not None else None
            response.close()
        except HTTPError as err:
            if err.code not in _REDIRECT_CODES:
                raise
            location = err.headers.get("Location") if err.headers is not None else None
            err.close()

        if not location:
            raise RedirectError("redirect response missing Location header")
        if hop >= max_redirects:
            raise RedirectError(f"exceeded maximum of {max_redirects} redirects")

        next_url = urljoin(current_url, location)
        src = _origin(current_url)
        dst = _origin(next_url)

        if dst[0] not in ("http", "https"):
            raise RedirectError(f"refused redirect to unsupported scheme: {dst[0]!r}")
        if src[0] == "https" and dst[0] != "https":
            raise RedirectError("refused insecure HTTPS -> HTTP redirect")

        if src != dst:
            current_headers = _strip_headers(current_headers, _SENSITIVE_HEADERS)

        # On 301/302/303 from POST, switch to GET and drop body/content headers.
        if current_method == "POST" and status in (301, 302, 303):
            current_method = "GET"
            current_data = None
            current_headers = _strip_headers(
                current_headers, frozenset({"content-type", "content-length"})
            )

        current_url = next_url

    raise RedirectError(f"exceeded maximum of {max_redirects} redirects")


def read_limited(stream: Any, max_bytes: int = MAX_JSON_BYTES) -> bytes:
    """Read at most ``max_bytes`` from a response stream."""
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
        raise ValueError(f"response body exceeded {max_bytes} bytes")
    return b"".join(chunks)
