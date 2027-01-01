# Changelog

## 0.1.0

- Initial experimental release of the zero-dependency Thoon Python SDK.
- Update checks (`generic.json` and `github-releases.json`), bounded thread-safe ETag/304 caching, structured 426 handling, 429 `Retry-After` parsing, and comma-folded skew headers.
- Streaming SHA-256 verified downloads with atomic file replacement and safe 5-hop redirect handling.
- Crash Guard telemetry (`report_start`, `report_crash`) with PII scrubbing and zero-telemetry auto-disable.
