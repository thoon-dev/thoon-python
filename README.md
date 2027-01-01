# Thoon SDK for Python

Update checks, verified streaming downloads, changelogs, and Crash Guard reports for Python desktop apps, CLIs, and embedded tools distributed with [Thoon](https://thoon.dev). Zero external runtime dependencies (standard library only). Requires Python 3.10+.

> [!WARNING]
> Experimental, before v1. The API can still change. The package is not on PyPI yet.

```bash
pip install git+https://github.com/thoon-dev/thoon-python
```

```python
from thoon import CrashReport, ThoonClient, ThoonOptions

with ThoonClient(
    ThoonOptions(
        org="acme",
        project="mytool",
        current_version="1.2.0",
    )
) as client:
    update = client.check_update()
    if update.status == "available" and update.asset:
        # Streams to a temp file, verifies SHA-256, then atomically replaces the target.
        client.download_verified_to_path(update.asset, "mytool-update.tar.gz")
    elif update.status == "manual_update_required":
        print("Manual update required:", update.minimum_version, update.notes)

    changelog = client.get_changelog(limit=10)
    client.report_start()
    client.report_crash(CrashReport(error_type="RuntimeError", message="boom"))
```

## API Highlights

- `check_update(source="generic" | "github_releases", channel=None, etag=None, variant=None, component=None, os_version=None)` — supports `ETag` / `If-None-Match` (`status="not_modified"`), `X-Thoon-Offered`, and structured `426` (`minimum_version`, `latest_version`, `notes`).
- `download_verified(asset)` and `download_verified_to_path(asset, dest_path)` — pre-validates SHA-256 (optional `sha256:` prefix) and Safe URL policy, strips sensitive headers on cross-origin redirects, refuses non-HTTP(S) and HTTPS→HTTP redirects (max 5 hops), and verifies incrementally.
- `get_changelog(since=None, limit=None, cursor=None, channel=None, etag=None)` — paginated changelog with `ETag` / `304` support.
- `urls(channel=None)` — single percent-encoded URL builder for all canonical Thoon feed endpoints.
- `report_start(campaign=None, rollback_from_version=None, reboot_reason=None)` and `report_crash(CrashReport(...))` — optional `signature`; disables further telemetry when the server reports `zero_telemetry`.
- Injectable `transport` parameter in `ThoonClient(...)` for testing without monkey-patching.

## Test

```bash
python -m unittest discover -s tests -v
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Go](https://github.com/thoon-dev/thoon-go) · [Rust](https://github.com/thoon-dev/thoon-rs) · [Swift](https://github.com/thoon-dev/thoon-swift) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [Java and Kotlin](https://github.com/thoon-dev/thoon-java) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Thoon](https://thoon.dev) · [Docs](https://docs.thoon.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
