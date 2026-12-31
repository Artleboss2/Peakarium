# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import http.client
import json
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

from peakarium.cli import build_parser
from peakarium.desk import make_server
from tests.arsc_fixture import TYPE_STRING, TypeChunk, build_arsc
from tests.test_build import (
    custom_manifest,
    make_apk,
    make_app,
    make_converter,
    make_macho,
)


class DeskServer:
    """A desk server on an ephemeral loopback port, cleaned up by the test."""

    def __init__(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.app = make_app(self.root)
        self.converter, self.converter_log = make_converter(
            self.root, payload=make_macho()
        )
        self.output_dir = self.root / "dist"
        self.apk = make_apk(
            self.root,
            manifest=custom_manifest(label=0x7F010001),
            resources=build_arsc(
                ["Jeu Probe"],
                [TypeChunk(type_id=1, entries={1: (TYPE_STRING, 0)})],
            ),
            other_abis=(),
        )
        self.server = make_server(
            app=self.app,
            converter=self.converter,
            output_dir=self.output_dir,
            entry_library="libmain.so",
            port=0,
            max_upload_bytes=64 * 1024,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temp.cleanup()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = response.read()
            return response.status, dict(response.getheaders()), payload
        finally:
            connection.close()

    def get_json(self, path: str) -> tuple[int, dict]:
        status, _, body = self.request("GET", path)
        return status, json.loads(body.decode("utf-8"))

    def upload_headers(self, length: int, *, filename: str = "probe.apk") -> dict[str, str]:
        return {
            "Content-Type": "application/octet-stream",
            "Origin": f"http://127.0.0.1:{self.port}",
            "X-Peakarium-Filename": filename,
            "Content-Length": str(length),
        }

    def upload(self, apk: bytes, filename: str = "probe.apk") -> dict:
        status, _, body = self.request(
            "POST",
            "/api/build",
            body=apk,
            headers=self.upload_headers(len(apk), filename=filename),
        )
        if status != 202:
            raise AssertionError(f"expected HTTP 202, got {status}: {body!r}")
        return json.loads(body.decode("utf-8"))

    def wait(self, job_id: str, timeout: float = 10.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status, job = self.get_json(f"/api/jobs/{job_id}")
            if status != 200:
                raise AssertionError(f"expected HTTP 200, got {status}")
            if job["state"] != "running":
                return job
            time.sleep(0.05)
        raise AssertionError("job did not finish in time")


class DeskTests(unittest.TestCase):
    def setUp(self) -> None:
        self.desk = DeskServer()
        self.addCleanup(self.desk.close)

    def test_index_serves_the_french_upload_page(self) -> None:
        status, headers, body = self.desk.request("GET", "/")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn('id="apkFile"', text)
        self.assertIn("Choisir l’APK", text)
        self.assertIn("Créer l’IPA", text)
        self.assertIn("Déposez votre APK ici", text)
        self.assertIn("Sideloadly", text)
        self.assertIn("runtime n’est pas encore branché", text)
        self.assertIn("[hidden] { display: none !important; }", text)
        self.assertEqual(headers["Content-Type"], "text/html; charset=utf-8")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])

    def test_config_reports_ready_paths(self) -> None:
        status, config = self.desk.get_json("/api/config")
        self.assertEqual(status, 200)
        self.assertTrue(config["appReady"])
        self.assertTrue(config["converterReady"])
        self.assertEqual(config["app"], str(self.desk.app))
        self.assertEqual(config["outputDir"], str(self.desk.output_dir))
        self.assertEqual(config["graphics"], "angle-metal")
        self.assertEqual(config["entryLibrary"], "libmain.so")

    def test_upload_builds_ipa_and_serves_download(self) -> None:
        gate = "http://127.0.0.1:" + str(self.desk.port)
        status, _, body = self.desk.request(
            "POST",
            "/api/build",
            body=self.desk.apk.read_bytes(),
            headers={
                "Content-Type": "application/octet-stream",
                "Origin": gate,
                "X-Peakarium-Filename": "Mon%20jeu.apk",
                "Content-Length": str(self.desk.apk.stat().st_size),
            },
        )
        self.assertEqual(status, 202, body)
        job_id = json.loads(body.decode("utf-8"))["jobId"]
        job = self.desk.wait(job_id)
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(job["filename"], "Mon jeu.apk")
        self.assertEqual(job["message"], "IPA prêt.")
        self.assertEqual(job["downloadUrl"], f"/api/jobs/{job_id}/download")
        report = job["report"]
        self.assertEqual(report["package"], "com.example.probe")
        self.assertEqual(report["fileName"], "Peakarium-com.example.probe.ipa")
        self.assertEqual(report["libraryCount"], 1)
        self.assertEqual(report["assetCount"], 1)
        self.assertGreater(report["outputSize"], 0)
        output = self.desk.output_dir / report["fileName"]
        self.assertTrue(output.is_file())
        self.assertTrue(self.desk.converter_log.is_file())

        status, headers, body = self.desk.request("GET", job["downloadUrl"])
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertEqual(
            headers["Content-Disposition"],
            'attachment; filename="Peakarium-com.example.probe.ipa"',
        )
        self.assertEqual(headers["Content-Length"], str(len(body)))
        self.assertEqual(body, output.read_bytes())
        with tempfile.TemporaryDirectory() as extract:
            ipa = Path(extract) / "download.ipa"
            ipa.write_bytes(body)
            with zipfile.ZipFile(ipa) as archive:
                self.assertIsNone(archive.testzip())
                manifest = json.loads(
                    archive.read("Payload/Peakarium.app/peakarium.json")
                )
                self.assertEqual(manifest["label"], "Jeu Probe")
                self.assertEqual(manifest["entryLibrary"], "libmain.so")
                self.assertIn(
                    "Payload/Peakarium.app/Frameworks/libmain.dylib",
                    archive.namelist(),
                )

    def test_same_package_jobs_keep_separate_outputs(self) -> None:
        first_id = self.desk.upload(self.desk.apk.read_bytes())["jobId"]
        first = self.desk.wait(first_id)
        second_id = self.desk.upload(self.desk.apk.read_bytes())["jobId"]
        second = self.desk.wait(second_id)
        self.assertEqual(first["state"], "done")
        self.assertEqual(second["state"], "done")
        self.assertEqual(first["report"]["fileName"], "Peakarium-com.example.probe.ipa")
        self.assertEqual(
            second["report"]["fileName"], "Peakarium-com.example.probe-2.ipa"
        )
        self.assertNotEqual(first["downloadUrl"], second["downloadUrl"])
        for job in (first, second):
            status, _, body = self.desk.request("GET", job["downloadUrl"])
            self.assertEqual(status, 200)
            self.assertEqual(body, (self.desk.output_dir / job["report"]["fileName"]).read_bytes())

    def test_host_origin_and_content_type_are_checked(self) -> None:
        status, _, _ = self.desk.request("GET", "/", headers={"Host": "evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = self.desk.request(
            "GET", "/api/config", headers={"Host": "evil.example"}
        )
        self.assertEqual(status, 403)
        apk = self.desk.apk.read_bytes()
        headers = self.desk.upload_headers(len(apk))
        headers["Origin"] = "http://evil.example"
        status, _, _ = self.desk.request("POST", "/api/build", body=apk, headers=headers)
        self.assertEqual(status, 403)
        headers = self.desk.upload_headers(len(apk))
        headers["Content-Type"] = "text/plain"
        status, _, _ = self.desk.request("POST", "/api/build", body=apk, headers=headers)
        self.assertEqual(status, 415)

    def test_upload_filename_is_stripped_to_basename(self) -> None:
        job_id = self.desk.upload(self.desk.apk.read_bytes(), "..%2F..%2Fevil.apk")[
            "jobId"
        ]
        job = self.desk.wait(job_id)
        self.assertEqual(job["state"], "done", job)
        self.assertEqual(job["filename"], "evil.apk")
        self.assertTrue((self.desk.output_dir / job["report"]["fileName"]).is_file())

    def test_converter_refusal_reports_a_job_error(self) -> None:
        failed_apk = make_apk(
            self.desk.root,
            name="refused.apk",
            arm64={"libmain.so": b"BAD"},
            other_abis=(),
        )
        job_id = self.desk.upload(failed_apk.read_bytes(), "refused.apk")["jobId"]
        job = self.desk.wait(job_id)
        self.assertEqual(job["state"], "error")
        self.assertIn("libmain.so", job["message"])
        self.assertIn("converter refused", job["message"])
        self.assertNotIn("downloadUrl", job)
        self.assertFalse(
            (self.desk.output_dir / "Peakarium-com.example.probe.ipa").exists()
        )

    def test_invalid_apk_reports_a_job_error(self) -> None:
        job_id = self.desk.upload(b"not a zip", "bad.apk")["jobId"]
        job = self.desk.wait(job_id)
        self.assertEqual(job["state"], "error")
        self.assertIn("bad.apk", job["message"])
        self.assertIn("ZIP", job["message"])
        self.assertNotIn("downloadUrl", job)
        status, _, _ = self.desk.request("GET", f"/api/jobs/{job_id}/download")
        self.assertEqual(status, 404)
        self.assertFalse(
            (self.desk.output_dir / "Peakarium-com.example.probe.ipa").exists()
        )

    def test_empty_body_and_oversize_uploads_are_refused(self) -> None:
        status, _, _ = self.desk.request(
            "POST",
            "/api/build",
            body=b"",
            headers=self.desk.upload_headers(0),
        )
        self.assertEqual(status, 400)
        big = b"x" * (64 * 1024 + 1)
        status, _, body = self.desk.request(
            "POST",
            "/api/build",
            body=big,
            headers=self.desk.upload_headers(len(big), filename="big.apk"),
        )
        self.assertEqual(status, 413)
        self.assertIn("trop volumineux", body.decode("utf-8"))

    def test_unknown_jobs_and_routes_return_404(self) -> None:
        for path in ("/api/jobs/unknown", "/api/jobs/unknown/download", "/nope"):
            status, _, _ = self.desk.request("GET", path)
            self.assertEqual(status, 404, path)
        status, _, _ = self.desk.request("POST", "/api/other", body=b"x")
        self.assertEqual(status, 404)

    def test_server_refuses_non_loopback_host(self) -> None:
        with self.assertRaises(ValueError):
            make_server(
                app=self.desk.app,
                converter=self.desk.converter,
                output_dir=self.desk.output_dir,
                host="0.0.0.0",
                port=0,
            )

    def test_cli_desk_defaults(self) -> None:
        args = build_parser().parse_args(
            ["desk", "--no-open", "--entry-library", "libmain.so"]
        )
        self.assertEqual(args.command, "desk")
        self.assertEqual(args.port, 8765)
        self.assertEqual(args.graphics, "angle-metal")
        self.assertEqual(args.entry_library, "libmain.so")
        self.assertEqual(args.output_dir.name, "xtool")
        self.assertEqual(args.app.name, "Peakarium.app")


class DeskConfigMissingTests(unittest.TestCase):
    def test_missing_app_and_converter_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            server = make_server(
                app=root / "missing.app",
                converter=root / "missing-converter",
                output_dir=root / "out",
                port=0,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                port = server.server_address[1]
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request("GET", "/api/config")
                response = connection.getresponse()
                config = json.loads(response.read())
                connection.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
        self.assertFalse(config["appReady"])
        self.assertFalse(config["converterReady"])


if __name__ == "__main__":
    unittest.main()
