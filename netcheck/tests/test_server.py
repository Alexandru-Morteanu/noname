"""`netcheck api`: every endpoint answers with exactly the shapes in the OpenAPI spec, and the
server refuses what it must (wrong Host, paths, writes from other sites). Loopback only."""

import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from netcheck.server import OPENAPI, make_server

FIXTURES = Path(__file__).parent / "fixtures"
SPEC_FILE = Path(__file__).resolve().parents[2] / "docs" / "api" / "openapi.json"


def resolve(schema):
    while "$ref" in schema:
        schema = OPENAPI["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]
    return schema


def check(value, schema, where="$"):
    """A small OpenAPI 3.0 schema check: type, nullable, enum, required, properties, items, allOf."""
    schema = resolve(schema)
    if value is None:
        assert schema.get("nullable"), f"{where}: null but not nullable"
        return
    for part in schema.get("allOf", []):
        check(value, part, where)
    kind = schema.get("type")
    types = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int}
    if kind:
        ok = isinstance(value, types[kind]) and not (kind == "integer" and isinstance(value, bool))
        assert ok, f"{where}: {type(value).__name__} is not {kind}"
    if "enum" in schema:
        assert value in schema["enum"], f"{where}: {value!r} not in {schema['enum']}"
    if kind == "object":
        for key in schema.get("required", []):
            assert key in value, f"{where}: missing {key}"
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                check(value[key], sub, f"{where}.{key}")
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict):
            for key, item in value.items():
                check(item, extra, f"{where}.{key}")
    if kind == "array":
        for i, item in enumerate(value):
            check(item, schema["items"], f"{where}[{i}]")


class ServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.TemporaryDirectory()
        cls.env = mock.patch.dict(os.environ, {"NETCHECK_HOME": cls.home.name})
        cls.env.start()
        cls.server = make_server([FIXTURES / "validation", FIXTURES / "lab"], 0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.seen = set()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.env.stop()
        cls.home.cleanup()

    def call(self, method, path, body=None, headers=None, expect=200):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}", **(headers or {})}
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        res = conn.getresponse()
        raw = res.read()
        conn.close()
        self.assertEqual(res.status, expect, msg=f"{method} {path}: {raw[:300]!r}")
        out = json.loads(raw) if res.getheader("Content-Type", "").startswith("application/json") else raw
        route = path.split("?")[0]
        if route in OPENAPI["paths"] and isinstance(out, (dict, list)):
            op = OPENAPI["paths"][route][method.lower()]
            responses = op["responses"]
            self.assertIn(str(expect), responses, msg=f"{method} {route} {expect} is not in the spec")
            check(out, responses[str(expect)]["content"]["application/json"]["schema"], f"{method} {route}")
            self.seen.add((route, method.lower()))
        return res, out

    def test_every_screen_matches_the_spec(self):
        _, files = self.call("GET", "/api/files")
        ids = [f["id"] for f in files["files"]]
        self.assertIn("validation/V4_legacy.xml", ids)
        for fid in ids:
            if fid.endswith("V7_broken.xml"):
                continue
            for lang in ("en", "ro"):
                _, home = self.call("GET", f"/api/home?file={fid}&lang={lang}")
                for d in home["devices"]:
                    self.call("GET", f"/api/device?file={fid}&ip={d['ip']}&lang={lang}")
                if home["fix_first"]:
                    f = home["fix_first"]
                    port = "" if f["port"] is None else f"&port={f['port']}"
                    self.call("GET", f"/api/finding?file={fid}&ip={f['ip']}&code={f['code']}{port}&lang={lang}")
        _, unknown = self.call("GET", "/api/finding?file=validation/V4_legacy.xml&ip=192.168.1.99&code=unknown_device")
        self.assertTrue(all(c["ok"] for c in unknown["why"]["checks"]))
        self.call("GET", "/api/health")
        self.call("GET", "/api/history?lang=ro")
        self.call("GET", "/api/receipt", expect=422)  # no recheck yet: a readable reason
        _, spec = self.call("GET", "/api/openapi.json")
        self.assertEqual(spec, json.loads(json.dumps(OPENAPI)))

    def test_names_round_trip(self):
        _, r = self.call("POST", "/api/names", {"ip": "192.168.1.40", "name": "Camera\nsufragerie"})
        self.assertEqual(r["name"], "Camera sufragerie")
        _, names = self.call("GET", "/api/names")
        self.assertEqual(names["names"], {"192.168.1.40": "Camera sufragerie"})
        _, home = self.call("GET", "/api/home?file=validation/V2_smart_home.xml")
        self.assertEqual(next(d for d in home["devices"] if d["ip"] == "192.168.1.40")["name"], "Camera sufragerie")
        _, bad = self.call("POST", "/api/names", {"ip": "not-an-ip", "name": "x"}, expect=400)
        self.assertIn("ro", bad["error"])
        _, gone = self.call("DELETE", "/api/names", {"ip": "192.168.1.40"})
        self.assertTrue(gone["forgotten"])

    def test_errors_are_readable_and_in_the_spec(self):
        _, broken = self.call("GET", "/api/home?file=validation/V7_broken.xml&lang=ro", expect=422)
        self.assertIn("nu poate fi analizat", broken["error"]["ro"])
        self.call("GET", "/api/home", expect=400)
        self.call("GET", "/api/home?file=validation/nope.xml", expect=404)
        self.call("GET", "/api/home?file=validation/V1_home_basic.xml&lang=fr", expect=400)
        self.call("GET", "/api/finding?file=validation/V1_home_basic.xml&ip=192.168.1.1&code=X&port=abc", expect=400)

    def test_no_file_outside_the_given_folders(self):
        for fid in ("../../../etc/passwd", "/etc/passwd", "validation/../lab/lab_after.xml",
                    "validation/..%2F..%2Fsecret.xml", "validation", "unknown/V1_home_basic.xml"):
            res, _ = self.call("GET", f"/api/home?file={fid}", expect=400 if "unknown/" not in fid else 404)

    def test_wrong_host_is_refused(self):
        for host in ("evil.example:%d", "192.168.1.5:%d", "127.0.0.1"):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            conn.request("GET", "/api/health", headers={"Host": host % self.port if "%d" in host else host})
            self.assertEqual(conn.getresponse().status, 421, msg=host)
            conn.close()

    def test_writes_only_as_json_from_a_localhost_page(self):
        self.call("POST", "/api/names", {"ip": "192.168.1.1", "name": "x"},
                  headers={"Origin": "https://evil.example"}, expect=403)
        self.call("POST", "/api/names", {"ip": "192.168.1.1", "name": "x"},
                  headers={"Content-Type": "text/plain"}, expect=403)
        res, _ = self.call("GET", "/api/health", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(res.getheader("Access-Control-Allow-Origin"), "http://localhost:5173")
        res, _ = self.call("GET", "/api/health", headers={"Origin": "https://evil.example"})
        self.assertIsNone(res.getheader("Access-Control-Allow-Origin"))
        res, page = self.call("GET", "/api/docs")
        self.assertIn(b"/api/openapi.json", page)

    def test_swagger_ui_is_served_locally(self):
        _, page = self.call("GET", "/api/docs")
        self.assertIn(b'src="/api/docs/swagger-ui-bundle.js"', page)
        self.assertNotIn(b"https://", page)  # no CDN
        res, js = self.call("GET", "/api/docs/swagger-ui-bundle.js")
        self.assertTrue(res.getheader("Content-Type").startswith("text/javascript"))
        self.assertGreater(len(js), 1_000_000)
        res, css = self.call("GET", "/api/docs/swagger-ui.css")
        self.assertTrue(res.getheader("Content-Type").startswith("text/css"))
        for name in ("VENDOR.md", "LICENSE", "../app.py", "..%2Fapp.py", "swagger-ui.js"):
            self.call("GET", f"/api/docs/{name}", expect=404)

    def test_zz_every_documented_operation_was_called(self):
        documented = {(p, m) for p, item in OPENAPI["paths"].items() for m in item}
        self.assertEqual(documented - self.seen, set())

    def test_committed_spec_file_is_current(self):
        self.assertEqual(json.loads(SPEC_FILE.read_text(encoding="utf-8")), json.loads(json.dumps(OPENAPI)),
                         msg="regenerate it: python3 -m netcheck api --spec ../docs/api/openapi.json")


if __name__ == "__main__":
    unittest.main()
