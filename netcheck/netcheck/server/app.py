"""`netcheck api`: a local, read-mostly JSON API over `netcheck.api` (one endpoint per UI screen).

Safety (NFR-03, PLAN.md §9):
- binds to 127.0.0.1 only, and answers only requests whose Host header is this address
  (no DNS rebinding);
- scan files are picked by id from /api/files (folders given at start), never by a path;
- the only write, POST/DELETE /api/names, needs a JSON body from a localhost origin, so a web
  page elsewhere cannot change anything (CSRF);
- live scans stay in the CLI (guardrail + sudo); this server only reads their results.
Stdlib only, like the rest of netcheck.
"""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from .. import api, history
from ..core.errors import LocalizedError
from ..explain.i18n import LANGS
from .openapi import OPENAPI

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY = 4096
_LOCAL_ORIGIN = re.compile(r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$")
_FILE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_. -]{1,200}\.xml$", re.IGNORECASE)


class ApiError(Exception):
    def __init__(self, status: int, en: str, ro: str):
        super().__init__(en)
        self.status, self.body = status, {"ok": False, "error": {"en": en, "ro": ro}}


def scan_folders(folders: List[Path]) -> Dict[str, Path]:
    """{label: folder}; the label is the folder name, made unique."""
    out: Dict[str, Path] = {}
    for folder in folders:
        folder = Path(folder).resolve()
        if not folder.is_dir():
            continue
        label = re.sub(r"[^A-Za-z0-9_.-]", "_", folder.name) or "scans"
        n, base = 2, label
        while label in out:
            label, n = f"{base}-{n}", n + 1
        out[label] = folder
    return out


def list_files(folders: Dict[str, Path]) -> List[dict]:
    files = []
    for label, folder in folders.items():
        for p in sorted(folder.iterdir(), key=lambda p: p.name):
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() == ".xml":
                files.append({"id": f"{label}/{p.name}", "folder": label, "name": p.name,
                              "size": p.stat().st_size})
    return files


def resolve_file(folders: Dict[str, Path], file_id: str) -> Path:
    """The scan file for an id from /api/files; anything else (paths, ..) is refused."""
    if not file_id or not _FILE_ID.match(file_id) or ".." in file_id:
        raise ApiError(400, "file: use an id from /api/files", "file: folosește un id din /api/files")
    label, name = file_id.split("/", 1)
    folder = folders.get(label)
    path = (folder / name) if folder else None
    if path is None or not path.is_file() or path.resolve().parent != folder:
        raise ApiError(404, f"no scan file '{file_id}'", f"nu există fișierul de scanare '{file_id}'")
    return path


def _lang(q: Dict[str, str]) -> str:
    lang = q.get("lang", "en")
    if lang not in LANGS:
        raise ApiError(400, "lang must be en or ro", "lang trebuie să fie en sau ro")
    return lang


def _required(q: Dict[str, str], name: str) -> str:
    value = q.get(name, "").strip()
    if not value:
        raise ApiError(400, f"missing parameter: {name}", f"lipsește parametrul: {name}")
    return value


def _port(q: Dict[str, str]) -> Optional[int]:
    if not q.get("port"):
        return None
    try:
        port = int(q["port"])
    except ValueError:
        port = -1
    if not 0 <= port <= 65535:
        raise ApiError(400, "port must be a number 0-65535", "port trebuie să fie un număr 0-65535")
    return port


def _result(data: dict) -> Tuple[int, dict]:
    """A screen result: 200 when ok, 422 when the scan cannot be used (the body says why)."""
    return (200 if data.get("ok") else 422), data


def route_get(path: str, q: Dict[str, str], folders: Dict[str, Path]) -> Tuple[int, dict]:
    if path == "/api/health":
        return 200, {"ok": True, "service": "netcheck", "version": OPENAPI["info"]["version"]}
    if path == "/api/openapi.json":
        return 200, OPENAPI
    if path == "/api/files":
        return 200, {"ok": True, "files": list_files(folders)}
    if path == "/api/home":
        return _result(api.home(resolve_file(folders, _required(q, "file")), _lang(q), q.get("gateway") or None,
                                q.get("network") or None))
    if path == "/api/device":
        return _result(api.device(resolve_file(folders, _required(q, "file")), _required(q, "ip"), _lang(q),
                                  q.get("gateway") or None, q.get("network") or None))
    if path == "/api/finding":
        return _result(api.finding(resolve_file(folders, _required(q, "file")), _required(q, "ip"),
                                   _required(q, "code").upper(), _port(q), _lang(q), q.get("gateway") or None))
    if path == "/api/history":
        return _result(api.history(q.get("network") or None, _lang(q), q.get("gateway") or None))
    if path == "/api/receipt":
        return _result(api.receipt(q.get("ref") or None, _lang(q)))
    if path == "/api/names":
        return 200, {"ok": True, "names": history.all_names(q.get("network") or None)}
    raise ApiError(404, "no such endpoint", "nu există acest endpoint")


def route_names(method: str, body: dict, q: Dict[str, str]) -> Tuple[int, dict]:
    """I7: name a device (POST) or forget its name (DELETE)."""
    network = body.get("network") or q.get("network") or None
    try:
        if method == "POST":
            name = history.set_name(str(body.get("ip", "")), str(body.get("name", "")), network)
            return 200, {"ok": True, "ip": body.get("ip"), "name": name}
        forgot = history.forget_name(str(body.get("ip") or q.get("ip", "")), network)
        return 200, {"ok": True, "forgotten": forgot}
    except LocalizedError as exc:
        return 400, {"ok": False, "error": {lang: exc.text(lang) for lang in LANGS}}


STATIC = Path(__file__).resolve().parent / "static" / "swagger-ui"
STATIC_FILES = {"swagger-ui-bundle.js": "text/javascript; charset=utf-8", "swagger-ui.css": "text/css; charset=utf-8"}

SWAGGER_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>netcheck API</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/api/docs/swagger-ui.css"></head>
<body><div id="swagger-ui"></div>
<script src="/api/docs/swagger-ui-bundle.js"></script>
<script>
window.ui = SwaggerUIBundle({url: "/api/openapi.json", dom_id: "#swagger-ui", deepLinking: true,
                             tryItOutEnabled: true, validatorUrl: null});
</script></body></html>
"""

# fallback when the vendored Swagger UI files are missing (e.g. an install without package data)
DOCS_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>netcheck API</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#111}
code,pre{background:#f2f2f2;padding:.1rem .3rem;border-radius:4px}pre{padding:1rem;overflow:auto}
h2{margin-top:2rem}.m{font-weight:700;display:inline-block;width:4.5rem}</style></head>
<body><h1>netcheck API</h1>
<p>OpenAPI 3 (Swagger) description: <a href="/api/openapi.json">/api/openapi.json</a>.
Open it in any Swagger / OpenAPI viewer for "Try it out".</p>
<div id="ops"></div>
<script>
fetch('/api/openapi.json').then(r => r.json()).then(spec => {
  const ops = document.getElementById('ops');
  for (const [path, item] of Object.entries(spec.paths)) {
    for (const [method, op] of Object.entries(item)) {
      const h = document.createElement('h2');
      h.textContent = method.toUpperCase() + ' ' + path;
      const p = document.createElement('p');
      p.textContent = op.summary + (op.description ? ' ' + op.description : '');
      ops.append(h, p);
      for (const prm of (op.parameters || [])) {
        const li = document.createElement('div');
        li.textContent = '\\u2022 ' + prm.name + (prm.required ? ' (required)' : '') + ': ' + (prm.description || '');
        ops.append(li);
      }
    }
  }
});
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "netcheck"
    folders: Dict[str, Path] = {}

    def log_message(self, fmt, *args):  # no request log with file names on the console
        pass

    def _send(self, status: int, data, content_type: str = "application/json; charset=utf-8") -> None:
        if isinstance(data, bytes):
            body = data
        elif isinstance(data, str):
            body = data.encode("utf-8")
        else:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "max-age=3600" if content_type.startswith(("text/css", "text/javascript"))
                         else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        origin = self.headers.get("Origin", "")
        if _LOCAL_ORIGIN.match(origin):  # a UI served from another localhost port may call us
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def _host_ok(self) -> bool:
        host = self.headers.get("Host", "")
        port = self.server.server_address[1]
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        return origin is None or bool(_LOCAL_ORIGIN.match(origin))

    def _handle(self, method: str) -> None:
        if not self._host_ok():
            return self._send(421, {"ok": False, "error": {"en": "wrong Host header", "ro": "antet Host greșit"}})
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if method == "GET" and url.path in ("/", "/api/docs", "/api/docs/"):
                swagger = all((STATIC / name).is_file() for name in STATIC_FILES)
                return self._send(200, SWAGGER_PAGE if swagger else DOCS_PAGE, "text/html; charset=utf-8")
            if method == "GET" and url.path.startswith("/api/docs/"):
                name = url.path[len("/api/docs/"):]
                if name not in STATIC_FILES or not (STATIC / name).is_file():  # a fixed list, never a path
                    raise ApiError(404, "no such file", "nu există acest fișier")
                return self._send(200, (STATIC / name).read_bytes(), STATIC_FILES[name])
            if method == "GET":
                return self._send(*route_get(url.path, q, self.folders))
            if url.path != "/api/names":
                raise ApiError(404, "no such endpoint", "nu există acest endpoint")
            if not self._origin_ok() or not self.headers.get("Content-Type", "").startswith("application/json"):
                raise ApiError(403, "only JSON from a localhost page", "doar JSON de pe o pagină localhost")
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ApiError(413, "body too large", "corpul cererii este prea mare")
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                raise ApiError(400, "body is not valid JSON", "corpul nu este JSON valid") from None
            if not isinstance(body, dict):
                raise ApiError(400, "body must be a JSON object", "corpul trebuie să fie un obiect JSON")
            return self._send(*route_names(method, body, q))
        except ApiError as exc:
            return self._send(exc.status, exc.body)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_OPTIONS(self):  # CORS preflight from a localhost UI
        if not self._host_ok() or not self._origin_ok():
            return self._send(403, {"ok": False, "error": {"en": "forbidden", "ro": "interzis"}})
        self.send_response(204)
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()


def make_server(folders: List[Path], port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    """A server on 127.0.0.1 (port 0 = any free port) serving the scan files in `folders`."""
    handler = type("NetcheckHandler", (Handler,), {"folders": scan_folders(folders)})
    return ThreadingHTTPServer((HOST, port), handler)


def serve(folders: List[Path], port: int = DEFAULT_PORT) -> None:
    server = make_server(folders, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
