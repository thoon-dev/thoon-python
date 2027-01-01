"""Main Thoon SDK client."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode

from .errors import (
    ChecksumMismatchError,
    HttpStatusError,
    ThoonError,
)
from .http import (
    MAX_JSON_BYTES,
    Transport,
    default_transport,
    get_header,
    open_following_redirects,
    read_error_snippet,
    read_limited,
)
from .models import (
    Asset,
    ChangelogEntry,
    ChangelogPage,
    CrashReport,
    FeedUrls,
    Release,
    Skew,
    ThoonOptions,
    UpdateResult,
    UpdateSource,
)
from .platform import (
    detect_arch,
    detect_platform,
    is_trusted_url,
    normalize_arch,
    normalize_platform,
    normalize_sha256,
    select_asset,
    validate_trusted_url,
)

_SEMVER = re.compile(r"[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?")
_DOWNLOAD_CHUNK_BYTES = 65536
_MAX_ETAG_CACHE = 64

_PII_BEARER = re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_PII_MAC_HOME = re.compile(r"/Users/[^/\s:]+/")
_PII_LINUX_HOME = re.compile(r"/home/[^/\s:]+/")
_PII_WIN_HOME = re.compile(r"[A-Za-z]:\\Users\\[^\\\s:]+\\")
_PII_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _scrub_pii(text: str, max_bytes: int) -> str:
    cleaned = _PII_BEARER.sub("Bearer [REDACTED]", text)
    cleaned = _PII_MAC_HOME.sub("/Users/[REDACTED]/", cleaned)
    cleaned = _PII_LINUX_HOME.sub("/home/[REDACTED]/", cleaned)
    cleaned = _PII_WIN_HOME.sub(r"C:\\Users\\[REDACTED]\\", cleaned)
    cleaned = _PII_EMAIL.sub("[REDACTED_EMAIL]", cleaned)
    encoded = cleaned.encode("utf-8")
    if len(encoded) > max_bytes:
        cleaned = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return cleaned


def _first_token_header(headers: Any, name: str) -> str | None:
    raw = get_header(headers, name)
    if not raw:
        return None
    for part in raw.split(","):
        trimmed = part.strip()
        if trimmed:
            return trimmed
    return None


def _parse_retry_after(headers: Any, *, now: datetime | None = None) -> float | None:
    raw = get_header(headers, "Retry-After")
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    first = trimmed.split(",", 1)[0].strip()
    try:
        seconds = float(first)
    except ValueError:
        seconds = float("nan")
    if math.isfinite(seconds):
        return max(0.0, seconds)
    try:
        dt = parsedate_to_datetime(trimmed)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ref = now if now is not None else datetime.now(timezone.utc)
    return max(0.0, (dt - ref).total_seconds())


def _version_key(version: str) -> tuple[Any, ...] | None:
    match = _SEMVER.fullmatch(version.strip())
    if not match:
        return None
    *numbers, prerelease = match.groups()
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
    if headers is None:
        return None
    min_version = _first_token_header(headers, "X-Thoon-Min-Version")
    status = _first_token_header(headers, "X-Thoon-Skew-Status")
    raw_offered = _first_token_header(headers, "X-Thoon-Offered")
    offered: bool | None = None
    if raw_offered == "1":
        offered = True
    elif raw_offered == "0":
        offered = False
    if not min_version and not status and offered is None:
        return None
    return Skew(min_version=min_version, status=status, offered=offered)


def _parse_json_object(raw: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ThoonError(f"thoon: malformed json response: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ThoonError("thoon: expected json object response")
    return parsed


def _parse_426_details(body: str) -> tuple[str | None, str | None, str | None]:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None, None, None
    if not isinstance(parsed, dict):
        return None, None, None
    err_obj = parsed.get("error")
    details = err_obj.get("details") if isinstance(err_obj, dict) else parsed.get("details")
    if not isinstance(details, dict):
        return None, None, None
    min_v = details.get("minimumVersion")
    lat_v = details.get("latestVersion")
    notes = details.get("notes")
    return (
        min_v if isinstance(min_v, str) else None,
        lat_v if isinstance(lat_v, str) else None,
        notes if isinstance(notes, str) else None,
    )


def _parse_generic_release(payload: dict[str, Any]) -> Release:
    raw_assets = payload.get("assets")
    assets: list[Asset] = []
    if isinstance(raw_assets, list):
        for item in raw_assets:
            if not isinstance(item, dict):
                continue
            url = item.get("url")
            if not isinstance(url, str) or not is_trusted_url(url):
                continue
            raw_size = item.get("sizeBytes")
            assets.append(
                Asset(
                    id=str(item["id"]) if item.get("id") is not None else None,
                    platform=str(item.get("platform") or "any"),
                    arch=str(item.get("arch") or "universal"),
                    kind=str(item.get("kind") or "full"),
                    component=str(item.get("component") or "main"),
                    variant=str(item["variant"]) if item.get("variant") is not None else None,
                    file_name=str(item.get("fileName") or ""),
                    size_bytes=raw_size if isinstance(raw_size, int) else None,
                    sha256=str(item.get("sha256") or ""),
                    url=url,
                )
            )
    version = payload.get("version")
    if not isinstance(version, str) or not version.strip():
        raise ThoonError("thoon: release payload missing version")
    return Release(
        version=version,
        notes=str(payload.get("notes") or ""),
        assets=tuple(assets),
        release_id=str(payload["releaseId"]) if payload.get("releaseId") is not None else None,
        channel=str(payload["channel"]) if payload.get("channel") is not None else None,
        published_at=str(payload["publishedAt"]) if payload.get("publishedAt") is not None else None,
        critical=bool(payload.get("critical", False)),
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
    raw_assets = payload.get("assets")
    parsed_assets: list[Asset] = []
    if isinstance(raw_assets, list):
        for item in raw_assets:
            if not isinstance(item, dict):
                continue
            url = item.get("browser_download_url")
            if not isinstance(url, str) or not is_trusted_url(url):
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
                    url=url,
                )
            )
    raw_tag = str(payload.get("tag_name") or payload.get("version") or "")
    tag = raw_tag.removeprefix("v").removeprefix("V")
    return Release(
        version=tag,
        notes=str(payload.get("body") or payload.get("notes") or ""),
        assets=tuple(parsed_assets),
    )


def _encode_query(params: dict[str, str]) -> str:
    return urlencode(params, safe="", quote_via=quote)


def _http_error(status: int, body: str, headers: Any) -> HttpStatusError:
    retry_after = _parse_retry_after(headers) if status in (429, 503) else None
    return HttpStatusError(status, body, retry_after_seconds=retry_after)


class ThoonClient:
    """Zero-dependency client for Thoon update feeds, verified downloads, and telemetry."""

    def __init__(
        self,
        options: ThoonOptions,
        *,
        timeout: float = 10.0,
        telemetry_timeout: float = 5.0,
        download_timeout: float = 60.0,
        transport: Transport | None = None,
    ) -> None:
        org = options.org.strip()
        project = options.project.strip()
        current_version = options.current_version.strip()
        if not org or not project:
            raise ValueError("org and project are required")
        if not current_version:
            raise ValueError("current_version is required")

        base_url = validate_trusted_url(options.base_url.rstrip("/"))
        feed_base_url = (
            validate_trusted_url(options.feed_base_url.rstrip("/"))
            if options.feed_base_url
            else None
        )

        self.options = options
        self.org = org
        self.project = project
        self.current_version = current_version
        self.channel = (options.channel or "").strip() or "stable"
        self.platform = (
            normalize_platform(options.platform) if options.platform else detect_platform()
        )
        self.arch = normalize_arch(options.arch) if options.arch else detect_arch()
        self.timeout = timeout
        self.telemetry_timeout = telemetry_timeout
        self.download_timeout = download_timeout
        self._base_url = base_url
        self._feed_base_url = feed_base_url
        self._transport: Transport = transport if transport is not None else default_transport
        self._lock = threading.Lock()
        self._etags: OrderedDict[str, str] = OrderedDict()
        self._telemetry_disabled = False

    def __enter__(self) -> ThoonClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        """Close hook for context-manager usage."""

    def _get_etag(self, key: str) -> str | None:
        with self._lock:
            val = self._etags.get(key)
            if val is not None:
                self._etags.move_to_end(key)
            return val

    def _set_etag(self, key: str, value: str | None) -> None:
        if not value:
            return
        trimmed = value.strip()
        if not trimmed:
            return
        with self._lock:
            self._etags[key] = trimmed
            self._etags.move_to_end(key)
            while len(self._etags) > _MAX_ETAG_CACHE:
                self._etags.popitem(last=False)

    def _is_telemetry_disabled(self) -> bool:
        with self._lock:
            return self._telemetry_disabled

    def _disable_telemetry(self) -> None:
        with self._lock:
            self._telemetry_disabled = True

    def urls(self, channel: str | None = None) -> FeedUrls:
        """Return all canonical feed URLs for ``channel`` (defaults to client channel)."""
        raw_ch = channel.strip() if channel is not None else ""
        ch = quote(raw_ch or self.channel, safe="")
        if self._feed_base_url:
            base = f"{self._feed_base_url}/ch/{ch}"
        else:
            org = quote(self.org, safe="")
            project = quote(self.project, safe="")
            base = f"{self._base_url}/u/{org}/{project}/ch/{ch}"
        return FeedUrls(
            base=base,
            generic=f"{base}/generic.json",
            github_releases=f"{base}/github-releases.json",
            changelog=f"{base}/changelog.json",
            appcast=f"{base}/appcast.xml",
            appcast_windows=f"{base}/appcast-windows.xml",
            autoupdater=f"{base}/autoupdater.xml",
            update4j=f"{base}/update4j.xml",
            releases_win=f"{base}/releases.win.json",
            releases_osx=f"{base}/releases.osx.json",
            releases_linux=f"{base}/releases.linux.json",
        )

    def _headers(self, *, include_license: bool, etag: str | None = None) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.options.device_id:
            headers["X-Device-Id"] = self.options.device_id
        if include_license and self.options.license_key:
            headers["X-License-Key"] = self.options.license_key
        if include_license:
            headers["X-Thoon-Client-Version"] = self.current_version
        if etag and etag.strip():
            headers["If-None-Match"] = etag.strip()
        return headers

    def check_update(
        self,
        *,
        source: UpdateSource = "generic",
        channel: str | None = None,
        etag: str | None = None,
        variant: str | None = None,
        component: str | None = None,
        os_version: str | None = None,
    ) -> UpdateResult:
        feed_urls = self.urls(channel)
        if source == "generic":
            base = feed_urls.generic
        elif source == "github_releases":
            base = feed_urls.github_releases
        else:
            raise ValueError(f"unsupported update source: {source!r}")

        params: dict[str, str] = {
            "platform": self.platform,
            "arch": self.arch,
            "currentVersion": self.current_version,
        }
        if variant:
            params["variant"] = variant
        if component:
            params["component"] = component
        if os_version:
            params["osVersion"] = os_version
        url = f"{base}?{_encode_query(params)}"

        if_none_match = etag.strip() if etag is not None and etag.strip() else (
            None if etag is not None else self._get_etag(url)
        )
        try:
            with open_following_redirects(
                self._transport,
                method="GET",
                url=url,
                headers=self._headers(include_license=True, etag=if_none_match),
                data=None,
                timeout=self.timeout,
            ) as res:
                skew = _read_skew(res.headers)
                raw_etag = get_header(res.headers, "ETag")
                resp_etag = raw_etag.strip() if raw_etag and raw_etag.strip() else None
                status = getattr(res, "status", getattr(res, "code", 200))
                if status == 204:
                    return UpdateResult(status="current", skew=skew, etag=resp_etag)
                if status == 304:
                    return UpdateResult(
                        status="not_modified",
                        skew=skew,
                        etag=resp_etag or if_none_match,
                    )
                if status == 426:
                    raw_426 = read_limited(res, MAX_JSON_BYTES).decode("utf-8", errors="replace")
                    min_v, lat_v, notes = _parse_426_details(raw_426)
                    return UpdateResult(
                        status="manual_update_required",
                        skew=skew,
                        minimum_version=min_v,
                        latest_version=lat_v,
                        notes=notes,
                    )
                if not (200 <= status < 300):
                    body = read_error_snippet(res)
                    raise _http_error(status, body, res.headers)
                raw = read_limited(res, MAX_JSON_BYTES).decode("utf-8")
        except HTTPError as err:
            skew = _read_skew(err.headers)
            raw_etag = get_header(err.headers, "ETag")
            resp_etag = raw_etag.strip() if raw_etag and raw_etag.strip() else None
            if err.code == 304:
                err.close()
                return UpdateResult(
                    status="not_modified",
                    skew=skew,
                    etag=resp_etag or if_none_match,
                )
            if err.code == 426:
                body = read_limited(err, MAX_JSON_BYTES).decode("utf-8", errors="replace")
                err.close()
                min_v, lat_v, notes = _parse_426_details(body)
                return UpdateResult(
                    status="manual_update_required",
                    skew=skew,
                    minimum_version=min_v,
                    latest_version=lat_v,
                    notes=notes,
                )
            body = read_error_snippet(err)
            err.close()
            raise _http_error(err.code, body, err.headers) from err

        if resp_etag:
            self._set_etag(url, resp_etag)

        payload = _parse_json_object(raw)
        if source == "github_releases":
            release = _parse_github_release(payload)
            if not _is_newer(release.version, self.current_version):
                return UpdateResult(status="current", skew=skew, etag=resp_etag)
        else:
            release = _parse_generic_release(payload)
        asset = select_asset(release.assets, self.platform, self.arch)
        return UpdateResult(
            status="available",
            release=release,
            asset=asset,
            skew=skew,
            etag=resp_etag,
        )

    def get_changelog(
        self,
        *,
        since: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        channel: str | None = None,
        etag: str | None = None,
    ) -> ChangelogPage:
        """Fetch paginated changelog entries for ``channel``."""
        resolved_channel = (channel or "").strip() or self.channel
        base = self.urls(resolved_channel).changelog
        params: dict[str, str] = {}
        if since is not None:
            params["since"] = since
        if limit is not None:
            params["limit"] = str(limit)
        if cursor is not None:
            params["cursor"] = cursor
        url = f"{base}?{_encode_query(params)}" if params else base

        if_none_match = etag.strip() if etag is not None and etag.strip() else (
            None if etag is not None else self._get_etag(url)
        )
        try:
            with open_following_redirects(
                self._transport,
                method="GET",
                url=url,
                headers=self._headers(include_license=True, etag=if_none_match),
                data=None,
                timeout=self.timeout,
            ) as res:
                raw_etag = get_header(res.headers, "ETag")
                resp_etag = raw_etag.strip() if raw_etag and raw_etag.strip() else None
                status = getattr(res, "status", getattr(res, "code", 200))
                if status == 304:
                    return ChangelogPage(
                        channel=resolved_channel,
                        releases=(),
                        next_cursor=None,
                        etag=resp_etag or if_none_match,
                        not_modified=True,
                    )
                if not (200 <= status < 300):
                    body = read_error_snippet(res)
                    raise _http_error(status, body, res.headers)
                raw = read_limited(res, MAX_JSON_BYTES).decode("utf-8")
        except HTTPError as err:
            raw_etag = get_header(err.headers, "ETag")
            resp_etag = raw_etag.strip() if raw_etag and raw_etag.strip() else None
            if err.code == 304:
                err.close()
                return ChangelogPage(
                    channel=resolved_channel,
                    releases=(),
                    next_cursor=None,
                    etag=resp_etag or if_none_match,
                    not_modified=True,
                )
            body = read_error_snippet(err)
            err.close()
            raise _http_error(err.code, body, err.headers) from err

        if resp_etag:
            self._set_etag(url, resp_etag)

        payload = _parse_json_object(raw)
        raw_releases = payload.get("releases")
        entries: list[ChangelogEntry] = []
        if isinstance(raw_releases, list):
            for item in raw_releases:
                if not isinstance(item, dict):
                    continue
                entry_url = item.get("url")
                safe_url = (
                    entry_url
                    if isinstance(entry_url, str) and is_trusted_url(entry_url)
                    else None
                )
                entries.append(
                    ChangelogEntry(
                        id=str(item.get("id") or ""),
                        version=str(item.get("version") or ""),
                        channel=str(item["channel"]) if item.get("channel") is not None else None,
                        notes=str(item["notes"]) if item.get("notes") is not None else None,
                        published_at=(
                            str(item["publishedAt"])
                            if item.get("publishedAt") is not None
                            else None
                        ),
                        critical=bool(item.get("critical", False)),
                        url=safe_url,
                    )
                )
        next_cursor = payload.get("nextCursor")
        return ChangelogPage(
            channel=str(payload.get("channel") or resolved_channel),
            releases=tuple(entries),
            next_cursor=next_cursor if isinstance(next_cursor, str) else None,
            etag=resp_etag,
        )

    def download_verified(
        self,
        asset: Asset,
        *,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> bytes:
        """Download an asset into memory and verify its SHA-256 digest."""
        expected = normalize_sha256(asset.sha256)
        safe_url = validate_trusted_url(asset.url)
        effective_timeout = self.download_timeout if timeout is None else timeout
        hasher = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0

        try:
            with open_following_redirects(
                self._transport,
                method="GET",
                url=safe_url,
                headers={},
                data=None,
                timeout=effective_timeout,
            ) as res:
                status = getattr(res, "status", getattr(res, "code", 200))
                if not (200 <= status < 300):
                    body = read_error_snippet(res)
                    raise _http_error(status, body, res.headers)
                while True:
                    chunk: bytes = res.read(_DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    total += len(chunk)
                    if max_bytes is not None and total > max_bytes:
                        raise ThoonError(f"thoon: download exceeded max_bytes ({max_bytes})")
                    hasher.update(chunk)
                    chunks.append(chunk)
        except HTTPError as err:
            body = read_error_snippet(err)
            err.close()
            raise _http_error(err.code, body, err.headers) from err

        actual = hasher.hexdigest()
        if not hmac.compare_digest(actual, expected):
            raise ChecksumMismatchError(expected=expected, actual=actual)
        return b"".join(chunks)

    def download_verified_to_path(
        self,
        asset: Asset,
        dest_path: str | os.PathLike[str],
        *,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> Path:
        """Stream an asset to a temp file, verify SHA-256, then atomically replace ``dest_path``."""
        expected = normalize_sha256(asset.sha256)
        safe_url = validate_trusted_url(asset.url)
        effective_timeout = self.download_timeout if timeout is None else timeout
        target = Path(dest_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        hasher = hashlib.sha256()
        total = 0

        fd, tmp_name = tempfile.mkstemp(prefix=".thoon-", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out:
                try:
                    with open_following_redirects(
                        self._transport,
                        method="GET",
                        url=safe_url,
                        headers={},
                        data=None,
                        timeout=effective_timeout,
                    ) as res:
                        status = getattr(res, "status", getattr(res, "code", 200))
                        if not (200 <= status < 300):
                            body = read_error_snippet(res)
                            raise _http_error(status, body, res.headers)
                        while True:
                            chunk: bytes = res.read(_DOWNLOAD_CHUNK_BYTES)
                            if not chunk:
                                break
                            total += len(chunk)
                            if max_bytes is not None and total > max_bytes:
                                raise ThoonError(f"thoon: download exceeded max_bytes ({max_bytes})")
                            hasher.update(chunk)
                            out.write(chunk)
                except HTTPError as err:
                    body = read_error_snippet(err)
                    err.close()
                    raise _http_error(err.code, body, err.headers) from err

            actual = hasher.hexdigest()
            if not hmac.compare_digest(actual, expected):
                raise ChecksumMismatchError(expected=expected, actual=actual)
            os.replace(tmp_path, target)
            return target
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def report_start(
        self,
        *,
        campaign: str | None = None,
        rollback_from_version: str | None = None,
        reboot_reason: str | None = None,
    ) -> None:
        """Send a best-effort ``boot-ok`` telemetry event."""
        if self._is_telemetry_disabled():
            return
        payload: dict[str, Any] = {
            "version": self.current_version,
            "channel": self.channel,
            "platform": self.platform,
            "arch": self.arch,
        }
        if campaign is not None:
            payload["campaign"] = campaign
        if rollback_from_version is not None:
            payload["rollbackFromVersion"] = rollback_from_version
        if reboot_reason is not None:
            payload["rebootReason"] = reboot_reason
        self._post_report("boot-ok", payload)

    def report_crash(self, report: CrashReport) -> None:
        """Send a best-effort crash report to Crash Guard."""
        if self._is_telemetry_disabled():
            return
        payload: dict[str, Any] = {
            "version": self.current_version,
            "channel": self.channel,
            "platform": self.platform,
            "arch": self.arch,
            "errorType": _scrub_pii(report.error_type, 256),
            "message": _scrub_pii(report.message, 2048),
        }
        if report.signature is not None:
            payload["signature"] = _scrub_pii(report.signature, 256)
        if report.stack is not None:
            payload["stack"] = _scrub_pii(report.stack, 16384)
        if report.format is not None:
            payload["format"] = report.format
        if report.metadata is not None:
            payload["metadata"] = report.metadata
        self._post_report(None, payload)

    def _post_report(self, suffix: str | None, payload: dict[str, Any]) -> None:
        project = quote(self.project, safe="")
        org = quote(self.org, safe="")
        path = f"/c/{project}?org={org}" if suffix is None else f"/c/{project}/{suffix}?org={org}"
        headers = {
            "Content-Type": "application/json",
            **self._headers(include_license=False),
        }
        data = json.dumps(payload).encode("utf-8")
        try:
            with open_following_redirects(
                self._transport,
                method="POST",
                url=f"{self._base_url}{path}",
                headers=headers,
                data=data,
                timeout=self.telemetry_timeout,
            ) as res:
                status = getattr(res, "status", getattr(res, "code", 200))
                if status == 204:
                    self._disable_telemetry()
                    return
                if not (200 <= status < 300):
                    body = read_error_snippet(res)
                    raise _http_error(status, body, res.headers)
                body = read_limited(res, MAX_JSON_BYTES).decode("utf-8", errors="replace")
                if status == 202 and body:
                    try:
                        parsed = json.loads(body)
                    except json.JSONDecodeError:
                        return
                    if (
                        isinstance(parsed, dict)
                        and parsed.get("accepted") is False
                        and parsed.get("reason") == "zero_telemetry"
                    ):
                        self._disable_telemetry()
        except HTTPError as err:
            body = read_error_snippet(err)
            err.close()
            raise _http_error(err.code, body, err.headers) from err
