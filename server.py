#!/usr/bin/env python3
"""AssetCrypt web API; serve only the single public entry point."""

import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import zipfile
from email import policy
import zlib
from email.parser import BytesHeaderParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
JOB_ROUTE = re.compile(r"/api/jobs/([0-9a-f]{32})(/download)?")
MAX_ACTIVE = 2
LOG_BYTES = 20_000
MULTIPART_OVERHEAD = 64 * 1024
CHUNK_SIZE = 64 * 1024


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def write_status(directory, status):
    temporary = directory / "status.server.tmp"
    temporary.write_text(json.dumps(status, ensure_ascii=False), encoding="utf-8")
    os.replace(temporary, directory / "status.json")


def read_status(directory):
    status = json.loads((directory / "status.json").read_text(encoding="utf-8"))
    if not isinstance(status, dict) or status.get("state") not in {
        "queued", "running", "done", "failed"
    }:
        raise ValueError("Invalid job status")
    return status


class Jobs:
    def __init__(self):
        self.lock = threading.Lock()
        self.pending = 0
        self.processes = {}

    def _reap(self):
        for job_id, process in list(self.processes.items()):
            code = process.poll()
            if code is None:
                continue
            directory = DATA / job_id
            try:
                status = read_status(directory)
            except (OSError, ValueError):
                status = {"state": "running", "stage": "worker"}
            if status["state"] in {"queued", "running"}:
                status.update(
                    state="failed",
                    stage="failed",
                    error=f"Worker exited before completing (exit code {code}).",
                )
                write_status(directory, status)
            del self.processes[job_id]

    def reserve(self):
        with self.lock:
            self._reap()
            if self.pending + len(self.processes) >= MAX_ACTIVE:
                raise RequestError(429, "Two jobs are already active; try again later.")
            self.pending += 1

    def release(self):
        with self.lock:
            self.pending -= 1

    def launch(self, job_id, directory):
        with self.lock:
            with (directory / "worker.log").open("ab", buffering=0) as log:
                process = subprocess.Popen(
                    [sys.executable, str(ROOT / "worker.py"), job_id],
                    cwd=str(ROOT),
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            self.processes[job_id] = process
            self.pending -= 1

    def reap(self):
        with self.lock:
            self._reap()


class Upload:
    """Consume one length-bounded multipart file without buffering the APK."""

    def __init__(self, stream, length, maximum):
        self.stream = stream
        self.remaining = length
        self.maximum = maximum

    def read(self, count):
        data = self.stream.read(min(count, self.remaining))
        if not data and self.remaining:
            raise RequestError(400, "Incomplete upload.")
        self.remaining -= len(data)
        return data

    def line(self, maximum):
        data = self.stream.readline(min(maximum + 1, self.remaining))
        self.remaining -= len(data)
        if len(data) > maximum or not data.endswith(b"\r\n"):
            raise RequestError(400, "Invalid multipart headers.")
        return data

    def save(self, boundary, target):
        if self.line(128) != b"--" + boundary + b"\r\n":
            raise RequestError(400, "Invalid multipart boundary.")
        lines = []
        size = 0
        while True:
            line = self.line(8192)
            size += len(line)
            if size > 16 * 1024:
                raise RequestError(400, "Multipart headers are too large.")
            lines.append(line)
            if line == b"\r\n":
                break
        headers = BytesHeaderParser(policy=policy.default).parsebytes(b"".join(lines))
        if (
            headers.defects
            or len(headers.get_all("Content-Disposition", [])) != 1
            or headers.get_content_disposition() != "form-data"
            or headers.get_param("name", header="Content-Disposition") != "apk"
            or headers.get_filename() is None
            or headers.get("Content-Transfer-Encoding", "binary").lower()
            not in {"binary", "8bit"}
        ):
            raise RequestError(400, "Expected one multipart file field named apk.")
        marker = b"\r\n--" + boundary
        buffer = b""
        written = 0

        def emit(output, data):
            nonlocal written
            written += len(data)
            if written > self.maximum:
                raise RequestError(413, "APK exceeds the configured size limit.")
            output.write(data)

        with target.open("xb") as output:
            while True:
                if self.remaining:
                    buffer += self.read(CHUNK_SIZE)
                start = 0
                while True:
                    index = buffer.find(marker, start)
                    if index < 0:
                        break
                    end = index + len(marker)
                    if len(buffer) < end + 2:
                        break
                    suffix = buffer[end:end + 2]
                    if suffix == b"\r\n":
                        raise RequestError(400, "Submit exactly one APK file.")
                    if suffix == b"--":
                        # A closing delimiter must end its line, not match a
                        # boundary-shaped byte sequence inside the ZIP data.
                        while len(buffer) < end + 4 and self.remaining:
                            buffer += self.read(end + 4 - len(buffer))
                        remainder = buffer[end + 2:]
                        if remainder and not remainder.startswith(b"\r\n"):
                            start = index + 1
                            continue
                        emit(output, buffer[:index])
                        while self.remaining:
                            self.read(CHUNK_SIZE)
                        if not written:
                            raise RequestError(400, "APK is empty.")
                        return
                    start = index + 1
                if not self.remaining:
                    raise RequestError(400, "Missing closing multipart boundary.")
                keep = len(marker) + 4
                if len(buffer) > keep:
                    emit(output, buffer[:-keep])
                    buffer = buffer[-keep:]


def validate_apk(path):
    try:
        with zipfile.ZipFile(path) as apk:
            for name in ("AndroidManifest.xml", "classes.dex"):
                entries = [entry for entry in apk.infolist() if entry.filename == name]
                if len(entries) != 1 or entries[0].is_dir() or entries[0].file_size == 0:
                    raise RequestError(400, "APK must contain AndroidManifest.xml and classes.dex.")
                if entries[0].flag_bits & 1:
                    raise RequestError(400, "Encrypted ZIP entries are not supported.")
                # Open the required entries to validate local ZIP headers; no
                # archive entry is ever extracted to a client-selected path.
                with apk.open(entries[0]) as entry:
                    entry.read(8)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, RuntimeError,
            NotImplementedError, ValueError, zlib.error) as error:
        raise RequestError(400, "Invalid APK ZIP archive.") from error


class Handler(BaseHTTPRequestHandler):
    server_version = "AssetWeb"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(120)

    def log_request(self, code="-", size="-"):
        # Job URLs are bearer capabilities; do not put them into access logs.
        self.log_message("request %s %s", self.command, code)

    def send_error(self, code, message=None, explain=None):
        self.json_response(code, {"error": message or "Request failed."})

    def json_response(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if code == 429:
            self.send_header("Retry-After", "10")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(body)

    def dispatch(self, action):
        try:
            try:
                action()
            except RequestError as error:
                self.json_response(error.status, {"error": str(error)})
            except (TimeoutError, socket.timeout):
                self.json_response(408, {"error": "Request timed out."})
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            except Exception:
                self.json_response(500, {"error": "Internal server error."})
        except OSError:
            # A disconnected client cannot receive a JSON response.
            self.close_connection = True

    def do_POST(self):
        self.dispatch(self.submit)

    def do_GET(self):
        self.dispatch(self.get)

    def submit(self):
        if urlsplit(self.path).path != "/api/jobs":
            raise RequestError(404, "Not found.")
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding"):
            raise RequestError(400, "Transfer-Encoding is not supported; send Content-Length.")
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise RequestError(411, "A valid Content-Length is required.")
        length = int(lengths[0])
        if length <= 0:
            raise RequestError(400, "Upload is empty.")
        if length > self.server.max_bytes + MULTIPART_OVERHEAD:
            raise RequestError(413, "Upload exceeds the configured size limit.")
        if (
            len(self.headers.get_all("Content-Type", [])) != 1
            or self.headers.get_content_type() != "multipart/form-data"
        ):
            raise RequestError(415, "Expected multipart/form-data.")
        boundary = self.headers.get_boundary()
        if not isinstance(boundary, str) or not re.fullmatch(
            r"[0-9A-Za-z'()+_,./:=? -]{1,70}", boundary
        ) or boundary.endswith(" "):
            raise RequestError(400, "Invalid multipart boundary.")
        self.server.jobs.reserve()
        reserved = True
        launched = False
        directory = None
        try:
            while True:
                job_id = secrets.token_hex(16)
                candidate = DATA / job_id
                try:
                    candidate.mkdir(mode=0o700)
                    directory = candidate
                    break
                except FileExistsError:
                    continue
            Upload(self.rfile, length, self.server.max_bytes).save(
                boundary.encode("ascii"), directory / "input.apk"
            )
            validate_apk(directory / "input.apk")
            status = {"state": "queued", "stage": "queued"}
            write_status(directory, status)
            self.server.jobs.launch(job_id, directory)
            reserved = False
            launched = True
            self.json_response(202, {
                "id": job_id,
                **status,
                "status_url": f"/api/jobs/{job_id}",
            })
        finally:
            if reserved:
                self.server.jobs.release()
            if directory is not None and not launched:
                shutil.rmtree(directory)

    def get(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_file(ROOT / "public" / "index.html", "text/html; charset=utf-8")
            return
        route = JOB_ROUTE.fullmatch(path)
        if not route:
            raise RequestError(404, "Not found.")
        job_id, download = route.groups()
        directory = DATA / job_id
        if not directory.is_dir():
            raise RequestError(404, "Job not found.")
        self.server.jobs.reap()
        status = read_status(directory)
        if download:
            if status["state"] != "done":
                raise RequestError(409, "Job is not ready for download.")
            self.send_file(directory / "output.apk", "application/vnd.android.package-archive", True)
            return
        try:
            with (directory / "worker.log").open("rb") as log:
                log.seek(0, os.SEEK_END)
                log.seek(max(0, log.tell() - LOG_BYTES))
                tail = log.read(LOG_BYTES).decode("utf-8", errors="replace")
        except FileNotFoundError:
            tail = ""
        payload = {**status, "id": job_id, "log": tail}
        payload.pop("download_url", None)
        if status["state"] == "done":
            payload["download_url"] = f"/api/jobs/{job_id}/download"
        self.json_response(200, payload)

    def send_file(self, path, content_type, download=False):
        try:
            source = path.open("rb")
        except FileNotFoundError as error:
            raise RequestError(404, "File not found.") from error
        with source:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(os.fstat(source.fileno()).st_size))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            if download:
                self.send_header("Content-Disposition", 'attachment; filename="protected.apk"')
            else:
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.close_connection = True
            shutil.copyfileobj(source, self.wfile, CHUNK_SIZE)


def main():
    try:
        max_mb = int(os.environ.get("ASSETWEB_MAX_MB", "300"))
        port = int(os.environ.get("ASSETWEB_PORT", "8080"))
        if max_mb <= 0 or not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise SystemExit("ASSETWEB_MAX_MB must be positive and ASSETWEB_PORT must be 1-65535.")
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    server = ThreadingHTTPServer((os.environ.get("ASSETWEB_HOST", "127.0.0.1"), port), Handler)
    server.max_bytes = max_mb * 1024 * 1024
    server.jobs = Jobs()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
