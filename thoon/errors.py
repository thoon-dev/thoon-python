"""Error hierarchy for the Thoon Python SDK."""

from __future__ import annotations


class ThoonError(RuntimeError):
    """Base error raised by the Thoon Python SDK."""


class HttpStatusError(ThoonError):
    """Raised when Thoon returns an unexpected HTTP status."""

    def __init__(
        self,
        status: int,
        body: str,
        *,
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(f"thoon: http {status}: {body}")
        self.status = status
        self.body = body
        self.retry_after_seconds = retry_after_seconds


class ChecksumMismatchError(ThoonError):
    """Raised when downloaded bytes do not match the expected SHA-256 digest."""

    def __init__(self, expected: str, actual: str) -> None:
        super().__init__(f"thoon: sha256 mismatch: expected {expected}, got {actual}")
        self.expected = expected
        self.actual = actual


class MissingChecksumError(ThoonError):
    """Raised when an asset lacks a valid 64-character SHA-256 hex digest."""

    def __init__(self, reason: str = "asset is missing a valid sha256 checksum") -> None:
        super().__init__(f"thoon: {reason}")


class UntrustedUrlError(ThoonError):
    """Raised when a URL violates the Safe URL policy."""

    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"thoon: untrusted url {url!r}: {reason}")
        self.url = url


class RedirectError(ThoonError):
    """Raised when an HTTP redirect is unsafe or exceeds the hop limit."""
