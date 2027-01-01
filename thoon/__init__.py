"""Zero-dependency Thoon SDK for Python 3.10+ (stdlib only)."""

from __future__ import annotations

from .client import ThoonClient
from .errors import (
    ChecksumMismatchError,
    HttpStatusError,
    MissingChecksumError,
    RedirectError,
    ThoonError,
    UntrustedUrlError,
)
from .http import Transport
from .models import (
    DEFAULT_BASE_URL,
    Asset,
    ChangelogEntry,
    ChangelogPage,
    CrashReport,
    FeedUrls,
    Release,
    Skew,
    SkewStatus,
    ThoonOptions,
    UpdateResult,
    UpdateSource,
    UpdateStatus,
)
from .platform import (
    detect_arch,
    detect_platform,
    is_trusted_url,
    normalize_arch,
    normalize_platform,
    normalize_sha256,
    select_asset,
    verify_sha256,
)

__all__ = [
    "DEFAULT_BASE_URL",
    "Asset",
    "ChangelogEntry",
    "ChangelogPage",
    "ChecksumMismatchError",
    "CrashReport",
    "FeedUrls",
    "HttpStatusError",
    "MissingChecksumError",
    "RedirectError",
    "Release",
    "Skew",
    "SkewStatus",
    "ThoonClient",
    "ThoonError",
    "ThoonOptions",
    "Transport",
    "UntrustedUrlError",
    "UpdateResult",
    "UpdateSource",
    "UpdateStatus",
    "detect_arch",
    "detect_platform",
    "is_trusted_url",
    "normalize_arch",
    "normalize_platform",
    "normalize_sha256",
    "select_asset",
    "verify_sha256",
]
