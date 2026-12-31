"""Minimal zero-dependency Thoon SDK for Python 3.10+ (stdlib only)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import platform as _platform
import re
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

DEFAULT_BASE_URL = "https://api.thoon.dev"


class ThoonError(RuntimeError):
    """Base error raised by the Thoon Python SDK."""


class HttpStatusError(ThoonError):
    """Raised when Thoon returns a non-success HTTP status."""

    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"thoon: http {status}: {body}")
        self.status = status
        self.body = body


class ChecksumMismatchError(ThoonError):
    """Raised when downloaded bytes do not match the expected SHA-256 digest."""

    def __init__(self, expected: str, actual: str) -> None:
        super().__init__(f"thoon: sha256 mismatch: expected {expected}, got {actual}")
        self.expected = expected
        self.actual = actual


@dataclass(frozen=True)
class ThoonOptions:
    org: str
    project: str
    current_version: str
    channel: str = "stable"
    platform: str | None = None
    arch: str | None = None
    device_id: str | None = None
    license_key: str | None = None
    base_url: str = DEFAULT_BASE_URL
    feed_base_url: str | None = None


@dataclass(frozen=True)
class Asset:
    platform: str
    arch: str
    kind: str
    component: str
    file_name: str
    sha256: str
    url: str


@dataclass(frozen=True)
class Release:
    version: str
    notes: str
    assets: tuple[Asset, ...]


@dataclass(frozen=True)
class Skew:
    min_version: str
    status: str | None = None


@dataclass(frozen=True)
class UpdateResult:
    status: str  # "available" | "current" | "manual_update_required"
    release: Release | None = None
    asset: Asset | None = None
    skew: Skew | None = None


@dataclass(frozen=True)
class CrashReport:
    error_type: str
    message: str
    signature: str


def normalize_platform(value: str) -> str:
    lower = value.strip().lower()
    if lower in ("macos", "osx", "mac", "darwin"):
        return "darwin"
    if lower in ("win32", "win64", "win", "windows"):
        return "windows"
    if lower == "linux":
        return "linux"
    return lower


def normalize_arch(value: str) -> str:
    lower = value.strip().lower()
    if lower in ("arm64", "aarch64"):
        return "aarch64"
    if lower in ("x64", "amd64", "x86_64"):
        return "x86_64"
    if lower in ("ia32", "i386", "i686", "386", "x86"):
        return "x86"
    if lower in ("armv7", "armv7l", "arm"):
        return "armv7"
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
    if machine in ("arm64", "aarch64"):
        return "aarch64"
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("x86", "i386", "i686"):
        return "x86"
    if machine.startswith("arm"):
        return "armv7"
    return "universal"


def verify_sha256(data: bytes, expected_hex: str) -> None:
    actual = hashlib.sha256(data).hexdigest()
    expected = expected_hex.strip().lower()
    if expected.startswith("sha256:"):
        expected = expected[len("sha256:") :]
    if not expected or actual != expected:
        raise ChecksumMismatchError(expected=expected, actual=actual)


def select_asset(assets: tuple[Asset, ...] | list[Asset], platform: str, arch: str) -> Asset | None:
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

    return _pick("main") or _pick("cli")


class _SameOriginRedirects(HTTPRedirectHandler):
    """Keeps the device ID and license key from another server that Thoon redirects to."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected and urlsplit(req.full_url)[:2] != urlsplit(newurl)[:2]:
            # urllib keeps header names capitalized
            redirected.remove_header("X-device-id")
            redirected.remove_header("X-license-key")
        return redirected


_open = build_opener(_SameOriginRedirects).open

_SEMVER = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?")


def _version_key(version: str) -> tuple[Any, ...] | None:
    match = _SEMVER.fullmatch(version.strip())
    if not match:
        return None
    *numbers, prerelease = match.groups()
    # Numbers sort before words, and a prerelease before its release
    parts = tuple(
        (0, int(part), "") if part.isdecimal() else (1, 0, part)
        for part in (prerelease or "").split(".")
    )
    return tuple(int(n or 0) for n in numbers), not prerelease, parts


def _is_newer(version: str, current: str) -> bool:
    new, old = _version_key(version), _version_key(current)
    if new is None or old is None:
        return version != current
    return new > old


def _read_skew(headers: Any) -> Skew | None:
    min_version = headers.get("X-Thoon-Min-Version") if headers is not None else None
    if not min_version:
        return None
    status = headers.get("X-Thoon-Skew-Status")
    return Skew(min_version=min_version, status=status)


def _parse_generic_release(payload: dict[str, Any]) -> Release:
    raw_assets = payload.get("assets") or []
    assets = tuple(
        Asset(
            platform=str(item.get("platform") or "any"),
            arch=str(item.get("arch") or "universal"),
            kind=str(item.get("kind") or "full"),
            component=str(item.get("component") or "main"),
            file_name=str(item.get("fileName") or ""),
            sha256=str(item.get("sha256") or ""),
            url=str(item["url"]),
        )
        for item in raw_assets
        if isinstance(item, dict) and item.get("url")
    )
    return Release(
        version=str(payload["version"]),
        notes=str(payload.get("notes") or ""),
        assets=assets,
    )


def _infer_platform_from_filename(file_name: str) -> str:
    lower = file_name.lower()
    tokens = set(re.split(r"[^a-z0-9]+", lower))
    if tokens & {"darwin", "macos", "osx", "apple"}:
        return "darwin"
    if tokens & {"windows", "win32", "win64", "win", "msvc"} or lower.endswith((".exe", ".msi")):
        return "windows"
    if tokens & {"linux", "gnu", "musl", "appimage", "deb", "rpm"}:
        return "linux"
    return "any"


def _infer_arch_from_filename(file_name: str) -> str:
    lower = file_name.lower()
    if "x86_64" in lower or "x86-64" in lower:
        return "x86_64"
    tokens = set(re.split(r"[^a-z0-9]+", lower))
    if tokens & {"aarch64", "arm64"}:
        return "aarch64"
    if tokens & {"amd64", "x64"}:
        return "x86_64"
    if tokens & {"armv7", "armv7l", "armhf"}:
        return "armv7"
    if tokens & {"x86", "i386", "i686", "ia32", "386"}:
        return "x86"
    return "universal"


def _parse_github_release(payload: dict[str, Any]) -> Release:
    raw_assets = payload.get("assets") or []
    parsed_assets: list[Asset] = []
    for item in raw_assets:
        if not isinstance(item, dict) or not item.get("browser_download_url"):
            continue
        file_name = str(item.get("name") or "")
        raw_platform = item.get("platform")
        raw_arch = item.get("arch")
        asset_platform = (
            normalize_platform(str(raw_platform))
            if raw_platform
            else _infer_platform_from_filename(file_name)
        )
        asset_arch = (
            normalize_arch(str(raw_arch))
            if raw_arch
            else _infer_arch_from_filename(file_name)
        )
        parsed_assets.append(
            Asset(
                platform=asset_platform,
                arch=asset_arch,
                kind="full",
                component="main",
                file_name=file_name,
                sha256=str(item.get("digest") or item.get("sha256") or ""),
                url=str(item["browser_download_url"]),
            )
        )
    tag = str(payload.get("tag_name") or payload.get("version") or "").lstrip("v")
    return Release(
        version=tag,
        notes=str(payload.get("body") or payload.get("notes") or ""),
        assets=tuple(parsed_assets),
    )


class ThoonClient:
    def __init__(self, options: ThoonOptions, *, timeout: float = 10.0) -> None:
        if not options.org.strip() or not options.project.strip():
            raise ValueError("org and project are required")
        self.options = options
        self.timeout = timeout
        self._base_url = options.base_url.rstrip("/")
        self._feed_base_url = (
            options.feed_base_url.rstrip("/") if options.feed_base_url else None
        )
        self.channel = (options.channel or "").strip() or "stable"
        self.platform = (
            normalize_platform(options.platform) if options.platform else detect_platform()
        )
        self.arch = normalize_arch(options.arch) if options.arch else detect_arch()

    def _feed_base(self, channel: str | None = None) -> str:
        raw_ch = channel.strip() if channel is not None else ""
        ch = quote(raw_ch or self.channel, safe="")
        if self._feed_base_url:
            return f"{self._feed_base_url}/ch/{ch}"
        org = quote(self.options.org, safe="")
        project = quote(self.options.project, safe="")
        return f"{self._base_url}/u/{org}/{project}/ch/{ch}"

    def _headers(self, *, include_license: bool) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.options.device_id:
            headers["X-Device-Id"] = self.options.device_id
        if include_license and self.options.license_key:
            headers["X-License-Key"] = self.options.license_key
        return headers

    def generic_manifest_url(
        self, channel: str | None = None, *, include_query: bool = False
    ) -> str:
        base = f"{self._feed_base(channel)}/generic.json"
        if not include_query:
            return base
        query = urlencode(
            {
                "platform": self.platform,
                "arch": self.arch,
                "currentVersion": self.options.current_version,
            }
        )
        return f"{base}?{query}"

    def github_releases_url(
        self, channel: str | None = None, *, include_query: bool = False
    ) -> str:
        base = f"{self._feed_base(channel)}/github-releases.json"
        if not include_query:
            return base
        query = urlencode(
            {
                "platform": self.platform,
                "arch": self.arch,
                "currentVersion": self.options.current_version,
            }
        )
        return f"{base}?{query}"

    def check_update(
        self, *, source: str = "generic", channel: str | None = None
    ) -> UpdateResult:
        if source == "generic":
            url = self.generic_manifest_url(channel=channel, include_query=True)
        elif source == "github_releases":
            url = self.github_releases_url(channel=channel, include_query=True)
        else:
            raise ValueError(f"unsupported update source: {source!r}")

        req = Request(url, headers=self._headers(include_license=True), method="GET")
        try:
            with _open(req, timeout=self.timeout) as res:
                skew = _read_skew(res.headers)
                if res.status == 204:
                    return UpdateResult(status="current", skew=skew)
                raw = res.read().decode("utf-8")
        except HTTPError as err:
            skew = _read_skew(err.headers)
            body = err.read().decode("utf-8", errors="replace")
            if err.code == 426:
                return UpdateResult(status="manual_update_required", skew=skew)
            raise HttpStatusError(err.code, body) from err

        payload = json.loads(raw)
        if source == "github_releases":
            release = _parse_github_release(payload)
            # This feed has the live release even when the app already runs it
            if not _is_newer(release.version, self.options.current_version):
                return UpdateResult(status="current", skew=skew)
        else:
            release = _parse_generic_release(payload)
        asset = select_asset(release.assets, self.platform, self.arch)
        return UpdateResult(status="available", release=release, asset=asset, skew=skew)

    def download_verified(self, asset: Asset, *, timeout: float = 60.0) -> bytes:
        if not asset.sha256 or not asset.sha256.strip():
            raise ChecksumMismatchError(expected="", actual="")
        req = Request(asset.url, method="GET")
        try:
            with _open(req, timeout=timeout) as res:
                data = res.read()
        except HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            raise HttpStatusError(err.code, body) from err
        verify_sha256(data, asset.sha256)
        return data

    def report_boot_ok(self) -> None:
        self._post_report(
            "boot-ok",
            {
                "version": self.options.current_version,
                "channel": self.channel,
                "platform": self.platform,
                "arch": self.arch,
            },
        )

    def report_crash(self, report: CrashReport) -> None:
        self._post_report(
            None,
            {
                "version": self.options.current_version,
                "channel": self.channel,
                "platform": self.platform,
                "arch": self.arch,
                "errorType": report.error_type,
                "message": report.message,
                "signature": report.signature,
            },
        )

    def _post_report(self, suffix: str | None, payload: dict[str, str]) -> None:
        project = quote(self.options.project, safe="")
        org = quote(self.options.org, safe="")
        path = f"/c/{project}?org={org}" if suffix is None else f"/c/{project}/{suffix}?org={org}"
        headers = {
            "Content-Type": "application/json",
            **self._headers(include_license=False),
        }
        data = json.dumps(payload).encode("utf-8")
        req = Request(f"{self._base_url}{path}", data=data, headers=headers, method="POST")
        try:
            with _open(req, timeout=self.timeout) as res:
                if not (200 <= res.status < 300):
                    raise HttpStatusError(res.status, res.read().decode("utf-8", errors="replace"))
        except HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            raise HttpStatusError(err.code, body) from err


__all__ = [
    "Asset",
    "ChecksumMismatchError",
    "CrashReport",
    "DEFAULT_BASE_URL",
    "HttpStatusError",
    "Release",
    "Skew",
    "ThoonClient",
    "ThoonError",
    "ThoonOptions",
    "UpdateResult",
    "detect_arch",
    "detect_platform",
    "normalize_arch",
    "normalize_platform",
    "select_asset",
    "verify_sha256",
]
