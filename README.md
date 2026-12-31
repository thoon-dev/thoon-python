# Thoon SDK for Python

Update checks, verified downloads and Crash Guard reports for Python apps that are published with [Thoon](https://thoon-docs.thoon.workers.dev). Standard library only. Needs Python 3.10 or later.

> [!WARNING]
> Experimental, before v1. The API can still change. The package is not on PyPI yet.

```bash
pip install git+https://github.com/thoon-dev/thoon-python
```

```python
from thoon import ThoonClient, ThoonOptions

client = ThoonClient(ThoonOptions(
    org="acme",
    project="mytool",
    current_version="1.2.0",
    base_url="https://thoon-api.thoon.workers.dev",
))

update = client.check_update()
if update.status == "available" and update.asset:
    # Raises ChecksumMismatchError if the SHA-256 differs
    data = client.download_verified(update.asset)

client.report_boot_ok()
```

`base_url` defaults to `https://api.thoon.dev`, which is not live yet. Until it is, set it to `https://thoon-api.thoon.workers.dev`.

Report a crash with `client.report_crash(CrashReport(error_type=..., message=..., signature=...))`.

## Test

```bash
python -m unittest discover -s tests
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Go](https://github.com/thoon-dev/thoon-go) · [Rust](https://github.com/thoon-dev/thoon-rs) · [Swift](https://github.com/thoon-dev/thoon-swift) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [Java and Kotlin](https://github.com/thoon-dev/thoon-java) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Docs](https://thoon-docs.thoon.workers.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
