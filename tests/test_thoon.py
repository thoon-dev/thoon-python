from __future__ import annotations

from dataclasses import replace
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from thoon import (  # noqa: E402
    Asset,
    ChecksumMismatchError,
    CrashReport,
    ThoonClient,
    ThoonOptions,
    verify_sha256,
)


class _MockServer:
    def __init__(self) -> None:
        self.payload = b"python-release-bytes"
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        self.generic_status = 200
        self.redirect_to = ""
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _record(self, body: bytes = b"") -> None:
                outer.requests.append(
                    (self.command, self.path, dict(self.headers.items()), body)
                )

            def do_GET(self) -> None:  # noqa: N802
                self._record()
                if outer.redirect_to:
                    self.send_response(302)
                    self.send_header("Location", outer.redirect_to + self.path)
                    self.end_headers()
                    return
                if self.path.startswith("/u/acme/app/ch/stable/generic.json"):
                    if outer.generic_status == 204:
                        self.send_response(204)
                        self.end_headers()
                        return
                    if outer.generic_status == 426:
                        self.send_response(426)
                        self.send_header("X-Thoon-Min-Version", "2.0.0")
                        self.end_headers()
                        self.wfile.write(b'{"error":"upgrade"}')
                        return
                    body = json.dumps(
                        {
                            "version": "1.5.0",
                            "notes": "Speed boost",
                            "assets": [
                                {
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
                    self.send_header("X-Thoon-Min-Version", "1.2.0")
                    self.send_header("X-Thoon-Skew-Status", "behind")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/u/acme/app/ch/stable/github-releases.json"):
                    body = json.dumps(
                        {
                            "tag_name": "v1.6.0",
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
                elif self.path == "/r/ast_1":
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(outer.payload)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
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
                org="acme",
                project="app",
                channel="stable",
                current_version="1.4.0",
                platform="macos",
                arch="arm64",
                device_id="dev-123",
                license_key="lic-secret",
                base_url=self.mock.base_url,
            )
        )

    def tearDown(self) -> None:
        self.mock.stop()

    def test_validates_org_and_project(self) -> None:
        with self.assertRaises(ValueError):
            ThoonClient(ThoonOptions(org="", project="app", current_version="1.0.0"))

    def test_urls_with_default_and_custom_feed_base(self) -> None:
        self.assertEqual(
            self.client.github_releases_url(),
            f"{self.mock.base_url}/u/acme/app/ch/stable/github-releases.json",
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
            custom.generic_manifest_url(),
            "https://cdn.example.com/ch/beta/generic.json",
        )
        self.assertEqual(
            custom.github_releases_url(),
            "https://cdn.example.com/ch/beta/github-releases.json",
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
        self.assertEqual(
            empty_channel.generic_manifest_url(),
            "https://api.thoon.dev/u/acme/app/ch/stable/generic.json",
        )

    def test_generic_check_download_verify_and_reports(self) -> None:
        res = self.client.check_update()
        self.assertEqual(res.status, "available")
        self.assertIsNotNone(res.release)
        self.assertEqual(res.release.version, "1.5.0")
        self.assertIsNotNone(res.skew)
        self.assertEqual(res.skew.min_version, "1.2.0")
        self.assertEqual(res.skew.status, "behind")
        self.assertIsNotNone(res.asset)

        data = self.client.download_verified(res.asset)
        self.assertEqual(data, self.mock.payload)
        download_headers = {k.lower(): v for k, v in self.mock.requests[1][2].items()}
        self.assertNotIn("x-license-key", download_headers)
        self.assertNotIn("x-device-id", download_headers)

        self.client.report_boot_ok()
        self.client.report_crash(
            CrashReport(
                error_type="RuntimeError",
                message="boom",
                signature="python:main.py:10",
            )
        )

        self.assertEqual(self.mock.requests[2][1], "/c/app/boot-ok?org=acme")
        self.assertEqual(self.mock.requests[3][1], "/c/app?org=acme")
        crash_payload = json.loads(self.mock.requests[3][3].decode("utf-8"))
        self.assertEqual(crash_payload["errorType"], "RuntimeError")
        self.assertEqual(crash_payload["signature"], "python:main.py:10")
        self.assertEqual(self.mock.requests[2][2].get("X-Device-Id"), "dev-123")

    def test_github_releases_check_and_sha256_prefix(self) -> None:
        res = self.client.check_update(source="github_releases")
        self.assertEqual(res.status, "available")
        self.assertEqual(res.release.version, "1.6.0")
        self.assertEqual(res.release.notes, "GitHub notes")
        self.assertIsNotNone(res.asset)
        self.assertEqual(res.asset.file_name, "app-darwin-arm64.tar.gz")
        self.assertIn("platform=darwin", self.mock.requests[0][1])
        self.assertIn("arch=aarch64", self.mock.requests[0][1])
        self.assertIn("currentVersion=1.4.0", self.mock.requests[0][1])
        data = self.client.download_verified(res.asset)
        self.assertEqual(data, self.mock.payload)

    def test_github_releases_offers_only_newer_versions(self) -> None:
        for installed, status in (
            ("1.6.0", "current"),
            ("v1.6.0+build.2", "current"),
            ("1.10.0", "current"),
            ("1.6.0-beta.2", "available"),
        ):
            with self.subTest(installed=installed):
                options = replace(self.client.options, current_version=installed)
                result = ThoonClient(options).check_update(source="github_releases")
                self.assertEqual(result.status, status)

    def test_a_redirect_to_another_server_gets_no_device_or_license(self) -> None:
        other = _MockServer()
        other.start()
        self.addCleanup(other.stop)
        self.mock.redirect_to = other.base_url
        self.assertEqual(self.client.check_update().status, "available")
        first = {name.lower() for name in self.mock.requests[0][2]}
        second = {name.lower() for name in other.requests[0][2]}
        self.assertLessEqual({"x-device-id", "x-license-key"}, first)
        self.assertTrue(second.isdisjoint({"x-device-id", "x-license-key"}))

    def test_204_and_426_statuses(self) -> None:
        self.mock.generic_status = 204
        res_current = self.client.check_update()
        self.assertEqual(res_current.status, "current")

        self.mock.generic_status = 426
        res_upgrade = self.client.check_update()
        self.assertEqual(res_upgrade.status, "manual_update_required")
        self.assertEqual(res_upgrade.skew.min_version, "2.0.0")

    def test_checksum_mismatch_raises(self) -> None:
        with self.assertRaises(ChecksumMismatchError):
            verify_sha256(b"tampered", "0" * 64)
        with self.assertRaises(ChecksumMismatchError):
            verify_sha256(b"tampered", "   ")
        bad_asset = Asset(
            platform="darwin",
            arch="aarch64",
            kind="full",
            component="main",
            file_name="app.tar.gz",
            sha256="0" * 64,
            url=f"{self.mock.base_url}/r/ast_1",
        )
        with self.assertRaises(ChecksumMismatchError):
            self.client.download_verified(bad_asset)
        missing_digest_asset = Asset(
            platform="darwin",
            arch="aarch64",
            kind="full",
            component="main",
            file_name="app.tar.gz",
            sha256="   ",
            url=f"{self.mock.base_url}/r/ast_1",
        )
        with self.assertRaises(ChecksumMismatchError):
            self.client.download_verified(missing_digest_asset)


if __name__ == "__main__":
    unittest.main()
