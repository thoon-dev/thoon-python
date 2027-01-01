"""Typed immutable data models for the Thoon Python SDK."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

DEFAULT_BASE_URL = "https://api.thoon.dev"

UpdateStatus = Literal[
    "available",
    "current",
    "not_modified",
    "manual_update_required",
]
UpdateSource = Literal["generic", "github_releases"]
SkewStatus = Literal[
    "current",
    "behind",
    "manual_update_required",
    "unsupported",
]


@dataclass(frozen=True, slots=True)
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


@dataclass(frozen=True, slots=True)
class Asset:
    platform: str
    arch: str
    kind: str
    component: str
    file_name: str
    sha256: str
    url: str
    id: str | None = None
    variant: str | None = None
    size_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class Release:
    version: str
    notes: str
    assets: tuple[Asset, ...]
    release_id: str | None = None
    channel: str | None = None
    published_at: str | None = None
    critical: bool = False


@dataclass(frozen=True, slots=True)
class Skew:
    min_version: str | None = None
    status: str | None = None
    offered: bool | None = None


@dataclass(frozen=True, slots=True)
class UpdateResult:
    status: UpdateStatus
    release: Release | None = None
    asset: Asset | None = None
    skew: Skew | None = None
    etag: str | None = None
    minimum_version: str | None = None
    latest_version: str | None = None
    notes: str | None = None


@dataclass(frozen=True, slots=True)
class CrashReport:
    error_type: str
    message: str
    signature: str | None = None
    stack: str | None = None
    format: str | None = None
    metadata: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class ChangelogEntry:
    id: str
    version: str
    channel: str | None = None
    notes: str | None = None
    published_at: str | None = None
    critical: bool = False
    url: str | None = None


@dataclass(frozen=True, slots=True)
class ChangelogPage:
    channel: str
    releases: tuple[ChangelogEntry, ...]
    next_cursor: str | None = None
    etag: str | None = None
    not_modified: bool = False


@dataclass(frozen=True, slots=True)
class FeedUrls:
    base: str
    generic: str
    github_releases: str
    changelog: str
    appcast: str
    appcast_windows: str
    autoupdater: str
    update4j: str
    releases_win: str
    releases_osx: str
    releases_linux: str
