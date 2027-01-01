"""Platform/arch normalization, asset selection, URL safety, and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import hmac
import platform as _platform
from collections.abc import Sequence
from urllib.parse import urlsplit

from .errors import ChecksumMismatchError, MissingChecksumError, UntrustedUrlError
from .models import Asset

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_HEX_CHARS = frozenset("0123456789abcdef")


def normalize_platform(value: str) -> str:
    lower = value.strip().lower()
    if lower in ("macos", "osx", "mac", "darwin"):
        return "darwin"
    if lower in ("win32", "win64", "win", "windows"):
        return "windows"
    if lower in ("linux", "ios", "android"):
        return lower
    return lower


def normalize_arch(value: str) -> str:
    lower = value.strip().lower()
    if lower in ("arm64", "arm64e", "aarch64"):
        return "aarch64"
    if lower in ("amd64", "x64", "x86-64", "x86_64"):
        return "x86_64"
    if lower in ("ia32", "i386", "i686", "386", "x86"):
        return "x86"
    if lower in ("arm", "armv7l", "armv7"):
        return "armv7"
    if lower == "universal":
        return "universal"
    return lower


def detect_platform() -> str:
    sys_name = _platform.system().lower()
    if sys_name == "darwin":
        return "darwin"
    if sys_name == "windows":
        return "windows"
    if sys_name == "linux":
        return "linux"
    return "any"


def detect_arch() -> str:
    machine = _platform.machine().lower()
    if machine in ("arm64", "arm64e", "aarch64"):
        return "aarch64"
    if machine in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if machine in ("x86", "i386", "i686", "ia32", "386"):
        return "x86"
    if machine.startswith("arm"):
        return "armv7"
    return "universal"


def is_trusted_url(url: str) -> bool:
    """Return True if URL is https (without embedded credentials) or loopback http."""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if scheme == "https":
        return True
    return scheme == "http" and host in _LOOPBACK_HOSTS


def validate_trusted_url(url: str) -> str:
    """Validate URL against the Safe URL policy and return the stripped URL."""
    cleaned = url.strip()
    if not is_trusted_url(cleaned):
        raise UntrustedUrlError(cleaned, "only https URLs (without credentials) or loopback http URLs are allowed")
    return cleaned


def normalize_sha256(expected_hex: str) -> str:
    """Strip an optional case-insensitive ``sha256:`` prefix and validate 64 hex chars."""
    value = expected_hex.strip().lower().removeprefix("sha256:")
    if len(value) != 64 or not all(ch in _HEX_CHARS for ch in value):
        raise MissingChecksumError("expected a 64-character SHA-256 hex digest")
    return value


def verify_sha256(data: bytes, expected_hex: str) -> None:
    """Verify ``data`` matches ``expected_hex`` (constant-time digest comparison)."""
    expected = normalize_sha256(expected_hex)
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ChecksumMismatchError(expected=expected, actual=actual)


def select_asset(assets: Sequence[Asset], platform: str, arch: str) -> Asset | None:
    """Pick the best full asset for ``platform``/``arch`` (exact -> universal -> any)."""
    target_platform = normalize_platform(platform)
    target_arch = normalize_arch(arch)

    def _pick(component: str) -> Asset | None:
        for asset in assets:
            ap = normalize_platform(asset.platform)
            aa = normalize_arch(asset.arch)
            if (
                asset.kind == "full"
                and asset.component == component
                and (ap == target_platform or ap == "any")
                and aa == target_arch
            ):
                return asset
        for asset in assets:
            ap = normalize_platform(asset.platform)
            aa = normalize_arch(asset.arch)
            if (
                asset.kind == "full"
                and asset.component == component
                and (ap == target_platform or ap == "any")
                and aa == "universal"
            ):
                return asset
        return None

    return _pick("main") or _pick("cli") or (assets[0] if len(assets) == 1 and assets[0].kind == "full" else None)
