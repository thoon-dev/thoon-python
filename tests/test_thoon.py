from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from thoon import (
    Asset,
    ChecksumMismatchError,
    CrashReport,
    HttpStatusError,
    MissingChecksumError,
    RedirectError,
    ThoonClient,
    ThoonError,
    ThoonOptions,
    UntrustedUrlError,
    is_trusted_url,
    normalize_arch,
    normalize_platform,
    select_asset,
    verify_sha256,
)


class _FakeResponse(io.BytesIO):
    def __init__(
        self,
        body: bytes = b"",
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(body)
        self.status = status
        self.headers = headers or {}

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class _MockServer:
    def __init__(self) -> None:
        self.payload = b"python-release-bytes"
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        self.generic_status = 200
        self.redirect_to = ""
        self.etag = '"rel-1"'
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _record(self, body: bytes = b"") -> None:
                outer.requests.append(
                    (self.command, self.path, dict(self.headers.items()), body)
                )

            def do_GET(self) -> None:
                self._record()
                if outer.redirect_to:
                    self.send_response(302)
                    self.send_header("Location", outer.redirect_to + self.path)
                    self.end_headers()
                    return
                if self.path.startswith("/u/acme/app/ch/stable/generic.json"):
                    if self.headers.get("If-None-Match") == outer.etag:
                        self.send_response(304)
                        self.send_header("ETag", outer.etag)
                        self.send_header("X-Thoon-Offered", "1")
                        self.end_headers()
                        return
                    if outer.generic_status == 204:
                        self.send_response(204)
                        self.send_header("X-Thoon-Offered", "0")
                        self.end_headers()
                        return
                    if outer.generic_status == 426:
                        self.send_response(426)
                        self.send_header("X-Thoon-Min-Version", "2.0.0")
                        self.send_header("X-Thoon-Skew-Status", "manual_update_required")
                        self.send_header("X-Thoon-Offered", "0")
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(
                            json.dumps(
                                {
                                    "error": {
                                        "code": "MANUAL_UPDATE_REQUIRED",
                                        "message": "Upgrade manually",
                                        "details": {
                                            "minimumVersion": "2.0.0",
                                            "latestVersion": "2.3.0",
                                            "notes": "Reinstall required",
                                        },
                                    }
                                }
                            ).encode("utf-8")
                        )
                        return
                    if outer.generic_status == 500:
                        self.send_response(500)
                        self.end_headers()
                        self.wfile.write(b"server boom")
                        return
                    if outer.generic_status == 999:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b"{not-valid-json")
                        return
                    body = json.dumps(
                        {
                            "version": "1.5.0",
                            "releaseId": "rel_1",
                            "channel": "stable",
                            "notes": "Speed boost",
                            "critical": True,
                            "assets": [
                                {
                                    "id": "ast_1",
                                    "platform": "darwin",
                                    "arch": "aarch64",
                                    "kind": "full",
                                    "component": "main",
                                    "fileName": "app.tar.gz",
                                    "sha256": outer.digest,
                                    "url": f"{outer.base_url}/r/ast_1",
                                }
                            ],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", outer.etag)
                    self.send_header("X-Thoon-Min-Version", "1.2.0")
                    self.send_header("X-Thoon-Skew-Status", "behind")
                    self.send_header("X-Thoon-Offered", "1")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/u/acme/app/ch/stable/github-releases.json"):
                    body = json.dumps(
                        {
                            "tag_name": "Vv1.6.0",
                            "body": "GitHub notes",
                            "assets": [
                                {
                                    "name": "app-linux-x86_64.tar.gz",
                                    "browser_download_url": f"{outer.base_url}/r/ast_wrong",
                                    "digest": f"sha256:{'0' * 64}",
                                },
                                {
                                    "name": "app-darwin-arm64.tar.gz",
                                    "browser_download_url": f"{outer.base_url}/r/ast_1",
                                    "digest": f"sha256:{outer.digest}",
                                },
                            ],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/u/acme/app/ch/stable/changelog.json"):
                    body = json.dumps(
                        {
                            "channel": "stable",
                            "releases": [
                                {
                                    "id": "rel_1",
                                    "version": "1.5.0",
                                    "notes": "Speed boost",
                                    "publishedAt": "2026-01-01T00:00:00.000Z",
                                    "critical": False,
                                    "url": "https://thoon.dev/releases/1.5.0",
                                },
                                {
                                    "id": "rel_2",
                                    "version": "1.4.0",
                                    "notes": "Bad link dropped",
                                    "url": "javascript:alert(1)",
                                },
                            ],
                            "nextCursor": "cur_next",
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("ETag", '"cl:abc"')
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/r/ast_1":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(outer.payload)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                self._record(body)
                self.send_response(202)
                self.end_headers()
                self.wfile.write(b'{"accepted":true}')

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host, port = self.server.server_address
        self.base_url = f"http://{host}:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class ThoonClientTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mock = _MockServer()
        self.mock.start()
        self.client = ThoonClient(
            ThoonOptions(
                org="  acme  ",
                project="  app  ",
                channel="stable",
                current_version="  1.4.0  ",
                platform="macos",
                arch="arm64",
                device_id="dev-123",
                license_key="lic-secret",
                base_url=self.mock.base_url,
            )
        )

    def tearDown(self) -> None:
        self.mock.stop()

    def test_validation_and_normalization(self) -> None:
        with self.assertRaises(ValueError):
            ThoonClient(ThoonOptions(org="", project="app", current_version="1.0.0"))
        with self.assertRaises(ValueError):
            ThoonClient(ThoonOptions(org="acme", project="app", current_version="   "))
        with self.assertRaises(UntrustedUrlError):
            ThoonClient(
                ThoonOptions(
                    org="acme",
                    project="app",
                    current_version="1.0.0",
                    base_url="http://insecure.example.com",
                )
            )
        self.assertEqual(self.client.org, "acme")
        self.assertEqual(self.client.project, "app")
        self.assertEqual(self.client.current_version, "1.4.0")
        self.assertEqual(normalize_platform("osx"), "darwin")
        self.assertEqual(normalize_platform("win32"), "windows")
        self.assertEqual(normalize_arch("arm64e"), "aarch64")
        self.assertEqual(normalize_arch("x64"), "x86_64")
        self.assertEqual(normalize_arch("x86-64"), "x86_64")
        self.assertTrue(is_trusted_url("https://api.thoon.dev/r/1"))
        self.assertTrue(is_trusted_url("http://127.0.0.1:8080/r/1"))
        self.assertFalse(is_trusted_url("https://user:pass@api.thoon.dev/r/1"))
        self.assertFalse(is_trusted_url("http://example.com/r/1"))

    def test_urls_with_default_and_custom_feed_base(self) -> None:
        urls = self.client.urls()
        self.assertEqual(
            urls.generic,
            f"{self.mock.base_url}/u/acme/app/ch/stable/generic.json",
        )
        self.assertEqual(
            urls.github_releases,
            f"{self.mock.base_url}/u/acme/app/ch/stable/github-releases.json",
        )
        self.assertEqual(
            urls.changelog,
            f"{self.mock.base_url}/u/acme/app/ch/stable/changelog.json",
        )
        custom = ThoonClient(
            ThoonOptions(
                org="acme",
                project="app",
                channel="beta",
                current_version="1.0.0",
                feed_base_url="https://cdn.example.com/",
            )
        )
        self.assertEqual(
            custom.urls().generic,
            "https://cdn.example.com/ch/beta/generic.json",
        )
        self.assertEqual(
            custom.urls("nightly").appcast,
            "https://cdn.example.com/ch/nightly/appcast.xml",
        )
        empty_channel = ThoonClient(
            ThoonOptions(
                org="acme",
                project="app",
                channel="   ",
                current_version="1.0.0",
                platform="win32",
                arch="x64",
            )
        )
        self.assertEqual(empty_channel.channel, "stable")
        self.assertEqual(empty_channel.platform, "windows")
        self.assertEqual(empty_channel.arch, "x86_64")

    def test_generic_check_etag_304_download_and_reports(self) -> None:
        with self.client:
            res = self.client.check_update()
            self.assertEqual(res.status, "available")
            self.assertIsNotNone(res.release)
            assert res.release is not None
            self.assertEqual(res.release.version, "1.5.0")
            self.assertTrue(res.release.critical)
            self.assertEqual(res.etag, '"rel-1"')
            assert res.skew is not None
            self.assertEqual(res.skew.min_version, "1.2.0")
            self.assertEqual(res.skew.status, "behind")
            self.assertIs(res.skew.offered, True)
            assert res.asset is not None

            # Cached ETag produces 304 not_modified
            res_304 = self.client.check_update()
            self.assertEqual(res_304.status, "not_modified")
            self.assertEqual(res_304.etag, '"rel-1"')

            # Streaming download to path with atomic replace
            with tempfile.TemporaryDirectory() as tmpdir:
                dest = Path(tmpdir) / "app.tar.gz"
                out_path = self.client.download_verified_to_path(res.asset, dest)
                self.assertEqual(out_path.read_bytes(), self.mock.payload)

            download_headers = {k.lower(): v for k, v in self.mock.requests[2][2].items()}
            self.assertNotIn("x-license-key", download_headers)
            self.assertNotIn("x-device-id", download_headers)

            self.client.report_start(
                campaign="launch",
                rollback_from_version="1.3.0",
                reboot_reason="ota_rollback",
            )
            self.client.report_crash(
                CrashReport(error_type="RuntimeError", message="boom")
            )

        self.assertEqual(self.mock.requests[3][1], "/c/app/boot-ok?org=acme")
        start_payload = json.loads(self.mock.requests[3][3].decode("utf-8"))
        self.assertEqual(start_payload["campaign"], "launch")
        self.assertEqual(start_payload["rollbackFromVersion"], "1.3.0")
        self.assertEqual(start_payload["rebootReason"], "ota_rollback")

        self.assertEqual(self.mock.requests[4][1], "/c/app?org=acme")
        crash_payload = json.loads(self.mock.requests[4][3].decode("utf-8"))
        self.assertEqual(crash_payload["errorType"], "RuntimeError")
        self.assertNotIn("signature", crash_payload)

    def test_github_releases_and_removeprefix(self) -> None:
        res = self.client.check_update(source="github_releases")
        self.assertEqual(res.status, "available")
        assert res.release is not None
        # Only a single leading v/V should be stripped
        self.assertEqual(res.release.version, "v1.6.0")
        assert res.asset is not None
        data = self.client.download_verified(res.asset)
        self.assertEqual(data, self.mock.payload)

    def test_changelog_since_cursor_and_url_filtering(self) -> None:
        page = self.client.get_changelog(since="1.0.0+build.7", limit=10, cursor="cur_1")
        self.assertEqual(page.channel, "stable")
        self.assertEqual(page.next_cursor, "cur_next")
        self.assertEqual(page.etag, '"cl:abc"')
        self.assertEqual(len(page.releases), 2)
        self.assertEqual(page.releases[0].url, "https://thoon.dev/releases/1.5.0")
        self.assertIsNone(page.releases[1].url)
        self.assertIn("since=1.0.0%2Bbuild.7", self.mock.requests[0][1])
        self.assertIn("limit=10", self.mock.requests[0][1])
        self.assertIn("cursor=cur_1", self.mock.requests[0][1])

    def test_redirect_strips_sensitive_headers_and_refuses_downgrade(self) -> None:
        other = _MockServer()
        other.start()
        self.addCleanup(other.stop)
        self.mock.redirect_to = other.base_url
        self.assertEqual(self.client.check_update().status, "available")
        first = {name.lower() for name in self.mock.requests[0][2]}
        second = {name.lower() for name in other.requests[0][2]}
        self.assertLessEqual({"x-device-id", "x-license-key"}, first)
        self.assertTrue(second.isdisjoint({"x-device-id", "x-license-key", "authorization", "cookie"}))

        # HTTPS -> HTTP downgrade refused via injectable transport
        def downgrade_transport(req: Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(
                status=302,
                headers={"Location": "http://evil.example.com/generic.json"},
            )

        client = ThoonClient(
            ThoonOptions(
                org="acme",
                project="app",
                current_version="1.0.0",
                base_url="https://api.thoon.dev",
                license_key="secret",
            ),
            transport=downgrade_transport,
        )
        with self.assertRaises(RedirectError):
            client.check_update()

        # Non-HTTP scheme refused
        def file_transport(req: Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(status=302, headers={"Location": "file:///etc/passwd"})

        client2 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=file_transport,
        )
        with self.assertRaises(RedirectError):
            client2.check_update()

        # Too many hops refused
        def loop_transport(req: Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(status=302, headers={"Location": req.full_url})

        client3 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=loop_transport,
        )
        with self.assertRaises(RedirectError):
            client3.check_update()

    def test_204_426_500_and_malformed_json(self) -> None:
        self.mock.generic_status = 204
        self.assertEqual(self.client.check_update().status, "current")

        self.mock.generic_status = 426
        res_upgrade = self.client.check_update()
        self.assertEqual(res_upgrade.status, "manual_update_required")
        self.assertEqual(res_upgrade.minimum_version, "2.0.0")
        self.assertEqual(res_upgrade.latest_version, "2.3.0")
        self.assertEqual(res_upgrade.notes, "Reinstall required")
        assert res_upgrade.skew is not None
        self.assertEqual(res_upgrade.skew.min_version, "2.0.0")

        self.mock.generic_status = 500
        with self.assertRaises(HttpStatusError) as ctx:
            self.client.check_update()
        self.assertEqual(ctx.exception.status, 500)

        self.mock.generic_status = 999
        with self.assertRaises(ThoonError):
            self.client.check_update()

    def test_checksum_mismatch_cleans_up_temp_file(self) -> None:
        with self.assertRaises(ChecksumMismatchError):
            verify_sha256(b"tampered", "0" * 64)
        with self.assertRaises(MissingChecksumError):
            verify_sha256(b"tampered", "   ")
        bad_asset = Asset(
            platform="darwin",
            arch="aarch64",
            kind="full",
            component="main",
            file_name="app.tar.gz",
            sha256=f"sha256:{'0' * 64}",
            url=f"{self.mock.base_url}/r/ast_1",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            dest = Path(tmpdir) / "app.tar.gz"
            with self.assertRaises(ChecksumMismatchError):
                self.client.download_verified_to_path(bad_asset, dest)
            self.assertFalse(dest.exists())
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

        missing_digest = replace(bad_asset, sha256="   ")
        with self.assertRaises(MissingChecksumError):
            self.client.download_verified(missing_digest)

    def test_select_asset_universal_and_cli_fallback(self) -> None:
        universal = Asset(
            platform="darwin",
            arch="universal",
            kind="full",
            component="cli",
            file_name="cli-mac.tar.gz",
            sha256="a" * 64,
            url="https://api.thoon.dev/r/1",
        )
        picked = select_asset([universal], platform="macos", arch="arm64")
        self.assertEqual(picked, universal)

    def test_zero_telemetry_disables_subsequent_reports(self) -> None:
        calls = 0

        def zero_transport(req: Request, timeout: float) -> _FakeResponse:
            nonlocal calls
            calls += 1
            return _FakeResponse(
                body=b'{"accepted":false,"reason":"zero_telemetry"}',
                status=202,
            )

        client = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=zero_transport,
        )
        client.report_start()
        client.report_start()
        client.report_crash(CrashReport(error_type="E", message="m"))
        self.assertEqual(calls, 1)

    def test_zero_telemetry_204_disables_subsequent_reports(self) -> None:
        calls = 0

        def zero_204(req: Request, timeout: float) -> _FakeResponse:
            nonlocal calls
            calls += 1
            return _FakeResponse(body=b"", status=204)

        client = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=zero_204,
        )
        client.report_crash(CrashReport(error_type="E", message="m"))
        client.report_start()
        self.assertEqual(calls, 1)

    def test_post_redirects_301_302_303_vs_307_308(self) -> None:
        from email.message import Message
        from urllib.error import HTTPError

        for code in (301, 302, 303):
            seen: list[tuple[str, bytes | None, dict[str, str]]] = []

            def transport_switch(
                req: Request,
                timeout: float,
                status_code: int = code,
                log: list[tuple[str, bytes | None, dict[str, str]]] = seen,
            ) -> _FakeResponse:
                log.append((req.get_method(), req.data, dict(req.header_items())))
                if len(log) == 1:
                    hdrs = Message()
                    hdrs["Location"] = "https://api.thoon.dev/final"
                    raise HTTPError(req.full_url, status_code, "Redirect", hdrs, io.BytesIO(b""))
                return _FakeResponse(body=b'{"accepted":true}', status=202)

            client = ThoonClient(
                ThoonOptions(org="acme", project="app", current_version="1.0.0"),
                transport=transport_switch,
            )
            client.report_start()
            self.assertEqual(len(seen), 2)
            self.assertEqual(seen[0][0], "POST")
            self.assertIsNotNone(seen[0][1])
            self.assertEqual(seen[1][0], "GET")
            self.assertIsNone(seen[1][1])
            lower_headers = {k.lower() for k in seen[1][2]}
            self.assertNotIn("content-type", lower_headers)

        for code in (307, 308):
            seen2: list[tuple[str, bytes | None]] = []

            def transport_keep(
                req: Request,
                timeout: float,
                status_code: int = code,
                log: list[tuple[str, bytes | None]] = seen2,
            ) -> _FakeResponse:
                log.append((req.get_method(), req.data))
                if len(log) == 1:
                    hdrs = Message()
                    hdrs["Location"] = "https://api.thoon.dev/final"
                    raise HTTPError(req.full_url, status_code, "Redirect", hdrs, io.BytesIO(b""))
                return _FakeResponse(body=b'{"accepted":true}', status=202)

            client = ThoonClient(
                ThoonOptions(org="acme", project="app", current_version="1.0.0"),
                transport=transport_keep,
            )
            client.report_start()
            self.assertEqual(len(seen2), 2)
            self.assertEqual(seen2[0][0], "POST")
            self.assertEqual(seen2[1][0], "POST")
            self.assertEqual(seen2[0][1], seen2[1][1])

    def test_redirect_hop_limit_and_edge_locations(self) -> None:
        # Exactly 5 redirects succeed
        def five_hops(req: Request, timeout: float) -> _FakeResponse:
            if req.full_url.endswith("/hop/5"):
                return _FakeResponse(status=204)
            if "/hop/" in req.full_url:
                n = int(req.full_url.rsplit("/", 1)[1])
                return _FakeResponse(status=302, headers={"Location": f"/hop/{n + 1}"})
            return _FakeResponse(status=302, headers={"Location": "/hop/1"})

        c5 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=five_hops,
        )
        self.assertEqual(c5.check_update().status, "current")

        # 6th redirect fails
        def six_hops(req: Request, timeout: float) -> _FakeResponse:
            if "/hop/" in req.full_url:
                n = int(req.full_url.rsplit("/", 1)[1])
                if n < 6:
                    return _FakeResponse(status=302, headers={"Location": f"/hop/{n + 1}"})
                return _FakeResponse(status=204)
            return _FakeResponse(status=302, headers={"Location": "/hop/1"})

        c6 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=six_hops,
        )
        with self.assertRaises(RedirectError):
            c6.check_update()

        # Missing Location, malformed port, userinfo, and loopback -> remote HTTP
        bad_locations = [
            {},
            {"Location": "https://api.thoon.dev:badport/x"},
            {"Location": "https://user:pass@api.thoon.dev/x"},
            {"Location": "http://evil.example.com/x"},
        ]
        for hdrs in bad_locations:
            def bad_t(req: Request, timeout: float, h: dict[str, str] = hdrs) -> _FakeResponse:
                return _FakeResponse(status=302, headers=h)

            c_bad = ThoonClient(
                ThoonOptions(
                    org="acme",
                    project="app",
                    current_version="1.0.0",
                    base_url="http://127.0.0.1:8080",
                ),
                transport=bad_t,
            )
            with self.assertRaises(RedirectError):
                c_bad.check_update()

    def test_comma_folded_skew_lowercase_headers_and_429_retry_after(self) -> None:
        def skew_t(req: Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(
                status=204,
                headers={
                    "x-thoon-min-version": "1.2.0, 1.2.0",
                    "x-thoon-skew-status": "behind, behind",
                    "x-thoon-offered": "1, 1",
                },
            )

        c = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=skew_t,
        )
        res = c.check_update()
        assert res.skew is not None
        self.assertEqual(res.skew.min_version, "1.2.0")
        self.assertEqual(res.skew.status, "behind")
        self.assertIs(res.skew.offered, True)

        # 429 with delta-seconds
        def t429_sec(req: Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(status=429, headers={"retry-after": "33"}, body=b"slow down")

        c429 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=t429_sec,
        )
        with self.assertRaises(HttpStatusError) as ctx:
            c429.check_update()
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.retry_after_seconds, 33.0)

        # 429 with HTTP-date
        from datetime import datetime, timedelta, timezone
        from email.utils import format_datetime

        future = datetime.now(timezone.utc) + timedelta(seconds=120)
        http_date = format_datetime(future, usegmt=True)

        def t429_date(req: Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(status=429, headers={"Retry-After": http_date}, body=b"wait")

        c429d = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=t429_date,
        )
        with self.assertRaises(HttpStatusError) as ctx2:
            c429d.check_update()
        self.assertIsNotNone(ctx2.exception.retry_after_seconds)
        assert ctx2.exception.retry_after_seconds is not None
        self.assertGreater(ctx2.exception.retry_after_seconds, 100.0)

    def test_oversized_200_and_500_responses(self) -> None:
        big = b"x" * ((1 << 20) + 128)

        c200 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=lambda req, t: _FakeResponse(status=200, body=big),
        )
        with self.assertRaises(ThoonError):
            c200.check_update()

        c500 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=lambda req, t: _FakeResponse(status=500, body=big),
        )
        with self.assertRaises(HttpStatusError) as ctx:
            c500.check_update()
        self.assertEqual(ctx.exception.status, 500)
        self.assertLessEqual(len(ctx.exception.body), 4096)

    def test_changelog_304_and_slash_encoding(self) -> None:
        seen_urls: list[str] = []

        def cl_t(req: Request, timeout: float) -> _FakeResponse:
            seen_urls.append(req.full_url)
            if req.get_header("If-none-match") == '"cl-1"':
                return _FakeResponse(status=304, headers={"ETag": '"cl-1"'})
            return _FakeResponse(
                status=200,
                headers={"ETag": '"cl-1"'},
                body=b'{"channel":"stable","releases":[],"nextCursor":null}',
            )

        c = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=cl_t,
        )
        p1 = c.get_changelog(cursor="a/b c%d")
        self.assertFalse(p1.not_modified)
        self.assertIn("cursor=a%2Fb%20c%25d", seen_urls[0])
        p2 = c.get_changelog(cursor="a/b c%d")
        self.assertTrue(p2.not_modified)
        self.assertEqual(p2.etag, '"cl-1"')

    def test_download_max_bytes_and_5xx_cleanup(self) -> None:
        asset = Asset(
            platform="darwin",
            arch="aarch64",
            kind="full",
            component="main",
            file_name="app.bin",
            sha256="a" * 64,
            url="https://api.thoon.dev/r/1",
        )
        c_big = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=lambda req, t: _FakeResponse(status=200, body=b"0123456789"),
        )
        with self.assertRaises(ThoonError):
            c_big.download_verified(asset, max_bytes=5)

        c_500 = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=lambda req, t: _FakeResponse(status=502, body=b"bad gateway"),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            dest = Path(tmpdir) / "app.bin"
            with self.assertRaises(HttpStatusError) as ctx:
                c_500.download_verified_to_path(asset, dest)
            self.assertEqual(ctx.exception.status, 502)
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

    def test_multithreaded_client_and_crash_pii_scrubbing(self) -> None:
        captured: list[dict[str, object]] = []
        lock = threading.Lock()

        def mt_transport(req: Request, timeout: float) -> _FakeResponse:
            if req.get_method() == "POST":
                assert req.data is not None
                with lock:
                    captured.append(json.loads(req.data.decode("utf-8")))
                return _FakeResponse(status=202, body=b'{"accepted":true}')
            return _FakeResponse(status=204, headers={"ETag": f'"{req.full_url}"'})

        c = ThoonClient(
            ThoonOptions(org="acme", project="app", current_version="1.0.0"),
            transport=mt_transport,
        )
        errors: list[Exception] = []

        def worker(i: int) -> None:
            try:
                c.check_update(variant=f"v{i}")
            except ThoonError as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

        c.report_crash(
            CrashReport(
                error_type="ValueError",
                message="User alice@example.com failed with Bearer tok_999 at /Users/alice/app.py",
                stack=r"File /home/bob/main.py and C:\Users\carol\app.py",
            )
        )
        self.assertEqual(len(captured), 1)
        msg = str(captured[0]["message"])
        stk = str(captured[0]["stack"])
        self.assertNotIn("alice@example.com", msg)
        self.assertNotIn("tok_999", msg)
        self.assertNotIn("/Users/alice/", msg)
        self.assertNotIn("/home/bob/", stk)
        self.assertNotIn("carol", stk)
        self.assertIn("[REDACTED_EMAIL]", msg)
        self.assertIn("Bearer [REDACTED]", msg)


if __name__ == "__main__":
    unittest.main()
