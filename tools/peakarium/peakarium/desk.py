# SPDX-License-Identifier: GPL-2.0-or-later
"""Local upload page that turns one APK into one unsigned IPA.

The page listens on 127.0.0.1 only. Nothing is sent to a network service:
uploaded APKs, converted IPAs and job state stay on this computer.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import time
import uuid
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .apk import ApkError, inspect_apk
from .build import (
    GRAPHICS_BACKENDS,
    BuildError,
    build_apk,
    default_output_path,
)
from .desk_page import DESK_HTML

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_PORT = 8765
MAX_UPLOAD_BYTES = 8 * 1024**3
_COPY_CHUNK = 1024 * 1024



class DeskConfig:
    """Paths shown to the page and used by the build job."""

    def __init__(
        self,
        *,
        app: Path,
        converter: Path,
        output_dir: Path,
        graphics: str = "angle-metal",
        entry_library: str | None = None,
        max_upload_bytes: int = MAX_UPLOAD_BYTES,
    ) -> None:
        self.app = Path(app)
        self.converter = Path(converter)
        self.output_dir = Path(output_dir)
        self.graphics = graphics
        self.entry_library = entry_library
        self.max_upload_bytes = max_upload_bytes

    def public(self) -> dict[str, Any]:
        return {
            "app": str(self.app),
            "appReady": self.app.is_dir() and (self.app / "Info.plist").is_file(),
            "converter": str(self.converter),
            "converterReady": self.converter.is_file()
            and os.access(self.converter, os.X_OK),
            "outputDir": str(self.output_dir),
            "graphics": self.graphics,
            "entryLibrary": self.entry_library,
            "maxUploadBytes": self.max_upload_bytes,
        }


class DeskState:
    """Known jobs; each job owns one upload and one background build thread."""

    def __init__(self, config: DeskConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def _update(self, job_id: str, **fields: Any) -> None:
        with self._lock:
            self._jobs[job_id].update(fields)

    def start_job(self, upload: Path, filename: str) -> str:
        job_id = uuid.uuid4().hex
        job = {
            "id": job_id,
            "filename": filename,
            "state": "running",
            "message": "Inspection de l’APK…",
            "createdAt": time.time(),
            "finishedAt": None,
            "_upload": upload,
            "_output": None,
        }
        with self._lock:
            self._jobs[job_id] = job
        threading.Thread(
            target=self._run_job, args=(job_id,), daemon=True
        ).start()
        return job_id

    def _reserve_output(self, job_id: str, package: str) -> Path:
        """Pick an output path not already used by a job or an existing file."""
        try:
            base_name = default_output_path(package).name
        except BuildError as error:
            with self._lock:
                filename = self._jobs[job_id]["filename"]
            raise BuildError(f"{filename}: {error}") from error
        stem = base_name[:-4] if base_name.endswith(".ipa") else base_name
        suffix = base_name[-4:] if base_name.endswith(".ipa") else ""
        with self._lock:
            used = {
                Path(other["_output"]).name
                for other_id, other in self._jobs.items()
                if other_id != job_id and other.get("_output") is not None
            }
            candidate = base_name
            number = 2
            while (
                candidate in used
                or (self.config.output_dir / candidate).exists()
                or (self.config.output_dir / candidate).is_symlink()
            ):
                candidate = f"{stem}-{number}{suffix}"
                number += 1
            output = self.config.output_dir / candidate
            self._jobs[job_id]["_output"] = output
            return output

    def _run_job(self, job_id: str) -> None:
        with self._lock:
            upload = self._jobs[job_id]["_upload"]
            filename = self._jobs[job_id]["filename"]
        tempdir = upload.parent
        try:
            try:
                facts = inspect_apk(upload)
            except (ApkError, OSError) as error:
                raise BuildError(str(error)) from error
            if not facts.package:
                raise BuildError(
                    f"{filename}: package name is missing from AndroidManifest.xml"
                )
            output = self._reserve_output(job_id, facts.package)
            self._update(
                job_id,
                message=(
                    "Conversion de "
                    f"{len(facts.arm64_libraries)} bibliothèque(s) arm64-v8a…"
                ),
            )
            report = build_apk(
                apk=upload,
                app=self.config.app,
                converter=self.config.converter,
                output=output,
                graphics=self.config.graphics,
                entry_library=self.config.entry_library,
            )
            public_report = {
                "fileName": Path(report.output).name,
                "package": report.package,
                "libraryCount": report.library_count,
                "assetCount": report.asset_count,
                "entryCount": report.entry_count,
                "outputSize": report.output_size,
            }
            self._update(
                job_id,
                state="done",
                message="IPA prêt.",
                finishedAt=time.time(),
                report=public_report,
            )
        except (BuildError, ApkError, OSError) as error:
            message = str(error).replace(str(upload), filename)
            self._update(
                job_id,
                state="error",
                message=message,
                finishedAt=time.time(),
                _output=None,
            )
        except Exception as error:  # keep the page informed on any failure
            message = f"Erreur interne : {error}".replace(str(upload), filename)
            self._update(
                job_id,
                state="error",
                message=message,
                finishedAt=time.time(),
                _output=None,
            )
        finally:
            shutil.rmtree(tempdir, ignore_errors=True)

    def public_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            public = {
                key: value
                for key, value in job.items()
                if not key.startswith("_")
            }
        if public["state"] == "done":
            public["downloadUrl"] = f"/api/jobs/{job_id}/download"
        return public

    def output_path(self, job_id: str) -> Path | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["state"] != "done":
                return None
            output = job["_output"]
        if output is None or not output.is_file():
            return None
        return output


_LOOPBACK_NAMES = {"127.0.0.1", "localhost", "[::1]"}


def _host_name(value: str) -> str | None:
    """Extract the hostname from an HTTP Host header, rejecting bad syntax."""
    value = value.strip().lower()
    if not value:
        return None
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None
        rest = value[end + 1 :]
        if rest and (not rest.startswith(":") or not rest[1:].isdigit()):
            return None
        return value[: end + 1]
    if value.count(":") == 1:
        name, port = value.rsplit(":", 1)
        if not port.isdigit():
            return None
        return name
    return value


class DeskHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PeakariumDesk/1.0"

    @property
    def state(self) -> DeskState:
        return self.server.desk  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _not_found(self) -> None:
        self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _check_host(self) -> bool:
        """Refuse DNS rebinding and requests for a non-loopback hostname."""
        host = self.headers.get("Host") or ""
        if _host_name(host) in _LOOPBACK_NAMES:
            return True
        self.close_connection = True
        self._json(HTTPStatus.FORBIDDEN, {"error": "hôte non autorisé"})
        return False

    def _check_origin(self) -> bool:
        """Refuse a browser request that comes from another origin."""
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        host = (self.headers.get("Host") or "").strip().lower()
        if origin.rstrip("/").lower() == f"http://{host}":
            return True
        self.close_connection = True
        self._json(HTTPStatus.FORBIDDEN, {"error": "origine non autorisée"})
        return False

    def do_GET(self) -> None:
        if not self._check_host():
            return
        path = urlsplit(self.path).path
        if path in ("/", "/index.html"):
            headers = {
                "Content-Security-Policy": (
                    "default-src 'none'; style-src 'unsafe-inline'; "
                    "script-src 'unsafe-inline'; connect-src 'self'; "
                    "img-src data:; base-uri 'none'; form-action 'none'; "
                    "frame-ancestors 'none'"
                )
            }
            self._send(
                200,
                DESK_HTML.encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=headers,
            )
            return
        if path == "/api/config":
            self._json(200, self.state.config.public())
            return
        parts = path.strip("/").split("/")
        if len(parts) in (3, 4) and parts[:2] == ["api", "jobs"]:
            job_id = parts[2]
            if len(parts) == 3:
                job = self.state.public_job(job_id)
                if job is None:
                    self._not_found()
                else:
                    self._json(200, job)
                return
            if parts[3] == "download":
                output = self.state.output_path(job_id)
                if output is None:
                    self._not_found()
                    return
                try:
                    size = output.stat().st_size
                    handle = output.open("rb")
                except OSError:
                    self._not_found()
                    return
                filename = output.name.replace('"', "").replace("\r", "").replace("\n", "")
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                try:
                    with handle:
                        while True:
                            chunk = handle.read(_COPY_CHUNK)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                except OSError:
                    pass
                return
        self._not_found()

    def do_POST(self) -> None:
        if not self._check_host():
            return
        path = urlsplit(self.path).path
        if path != "/api/build":
            self._not_found()
            return
        if not self._check_origin():
            return
        media_type = (
            (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        )
        if media_type != "application/octet-stream":
            self.close_connection = True
            self._json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "Content-Type application/octet-stream requis"},
            )
            return
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else 0
        except ValueError:
            length = 0
        if length <= 0:
            self.close_connection = True
            self._json(HTTPStatus.BAD_REQUEST, {"error": "corps APK vide ou taille absente"})
            return
        if length > self.state.config.max_upload_bytes:
            self.close_connection = True
            self._json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "APK trop volumineux pour cette page locale"},
            )
            return
        raw_name = unquote(self.headers.get("X-Peakarium-Filename", "")[:1024])
        name = raw_name.replace("\\", "/").rsplit("/", 1)[-1]
        name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"|?*').strip()
        if not name:
            name = "app.apk"
        name = name[:180]

        tempdir = Path(tempfile.mkdtemp(prefix="peakarium-desk-"))
        upload = tempdir / "upload.apk"
        received = 0
        try:
            with upload.open("wb") as handle:
                while received < length:
                    chunk = self.rfile.read(min(_COPY_CHUNK, length - received))
                    if not chunk:
                        break
                    handle.write(chunk)
                    received += len(chunk)
        except OSError:
            received = -1
        if received != length:
            shutil.rmtree(tempdir, ignore_errors=True)
            self.close_connection = True
            self._json(
                HTTPStatus.BAD_REQUEST,
                {"error": "envoi de l’APK incomplet ou interrompu"},
            )
            return
        job_id = self.state.start_job(upload, name)
        self._json(HTTPStatus.ACCEPTED, {"jobId": job_id})


class DeskServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], state: DeskState) -> None:
        self.desk = state
        super().__init__(address, DeskHandler)


def make_server(
    *,
    app: Path,
    converter: Path,
    output_dir: Path,
    graphics: str = "angle-metal",
    entry_library: str | None = None,
    port: int = DEFAULT_PORT,
    host: str = "127.0.0.1",
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
) -> DeskServer:
    """Create the loopback-only desk server (not started yet)."""
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("the desk server only accepts loopback hosts")
    if graphics not in GRAPHICS_BACKENDS:
        raise ValueError(f"unknown graphics backend: {graphics}")
    config = DeskConfig(
        app=app,
        converter=converter,
        output_dir=output_dir,
        graphics=graphics,
        entry_library=entry_library,
        max_upload_bytes=max_upload_bytes,
    )
    return DeskServer((host, port), DeskState(config))


def serve(
    *,
    app: Path,
    converter: Path,
    output_dir: Path,
    graphics: str = "angle-metal",
    entry_library: str | None = None,
    port: int = DEFAULT_PORT,
    open_browser: bool = True,
) -> None:
    """Serve the local desk page until interrupted with Ctrl+C."""
    server = make_server(
        app=app,
        converter=converter,
        output_dir=output_dir,
        graphics=graphics,
        entry_library=entry_library,
        port=port,
    )
    host, bound_port = server.server_address[:2]
    url = f"http://{host}:{bound_port}/"
    print(f"Peakarium desk - {url}", flush=True)
    print("  page locale (127.0.0.1). Ctrl+C pour arrêter.", flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
