"""OpenAPI 3.0 (Swagger) description of `netcheck api`, served at /api/openapi.json.

Written by hand (no framework, no dependency). tests/test_server.py checks that every route
answers with exactly the shapes below, so this description cannot drift from the code.
"""

from __future__ import annotations

from .._version import __version__


def _ref(name: str) -> dict:
    return {"$ref": f"#/components/schemas/{name}"}


def _str(desc: str = "", nullable: bool = False) -> dict:
    s = {"type": "string"}
    if desc:
        s["description"] = desc
    if nullable:
        s["nullable"] = True
    return s


def _int(desc: str = "", nullable: bool = False) -> dict:
    s = {"type": "integer"}
    if desc:
        s["description"] = desc
    if nullable:
        s["nullable"] = True
    return s


def _obj(props: dict, required: tuple = (), desc: str = "", nullable: bool = False) -> dict:
    s = {"type": "object", "properties": props, "required": list(required or props)}
    if desc:
        s["description"] = desc
    if nullable:
        s["nullable"] = True
    return s


def _arr(items: dict, desc: str = "") -> dict:
    s = {"type": "array", "items": items}
    if desc:
        s["description"] = desc
    return s


BILINGUAL = _obj({"en": _str(), "ro": _str()}, desc="The same text in English and Romanian.")

SCHEMAS = {
    "Bilingual": BILINGUAL,
    "Error": _obj({"ok": {"type": "boolean", "enum": [False]}, "error": _ref("Bilingual")},
                  desc="A problem the user can read, in both languages (e.g. a damaged scan file)."),
    "Health": _obj({"ok": {"type": "boolean"}, "service": _str(), "version": _str()}),
    "ScanFile": _obj({"id": _str("Pass this as `file` to the other endpoints."), "folder": _str(),
                      "name": _str(), "size": _int("Bytes.")}),
    "Files": _obj({"ok": {"type": "boolean"}, "files": _arr(_ref("ScanFile"))}),
    "Band": _obj({"level": {"type": "string", "enum": ["good", "medium", "high"]}, "label": _ref("Bilingual")},
                 desc="Traffic light. Never `good` while a high-severity finding is open."),
    "FixRow": _obj({
        "ip": _str(), "port": _int(nullable=True), "protocol": _str(nullable=True), "code": _str(),
        "severity": _str(), "where": _str(), "title": _str(), "first_step": _str(), "effort": _str(),
        "points_gained": _int(), "score_before": _int(), "score_after": _int()},
        desc="One step of the fix plan (I1), biggest gain first."),
    "FindingText": _obj({
        "ip": _str(), "port": _int(nullable=True), "protocol": _str(nullable=True), "code": _str(),
        "severity": {"type": "string", "enum": ["high", "medium", "low", "info"]}, "points": _int(),
        "title": _str(), "explanation": _str("At most two sentences, plain words."),
        "steps": _arr(_str(), "1 to 5 ordered fix steps."), "analogy": _str("Everyday comparison (I8)."),
        "effort": _str(), "references": _arr(_str(), "CIS / OWASP references.")}),
    "FixFirst": {"allOf": [_ref("FindingText"), _ref("FixRow")], "nullable": True,
                 "description": "The worst problem on the most dangerous device (same as the CLI), with its "
                                "score preview from today's score. Null when there is nothing to fix."},
    "Device": _obj({
        "ip": _str(), "name": _str("The user's name for it (I7), else hostname, vendor or device type."),
        "named_by_user": {"type": "boolean"}, "device_type": _str(), "device_type_label": _str(),
        "vendor": _str(nullable=True), "hostname": _str(nullable=True),
        "mac_masked": _str("Only the manufacturer part; never a full MAC.", nullable=True),
        "risk_points": _int(), "worst_severity": _str(nullable=True), "findings": _int(), "open_ports": _int(),
        "unknown": {"type": "boolean"}}),
    "Port": _obj({"protocol": _str(), "port": _int(), "service": _str(), "product": _str(), "version": _str()}),
    "NewThings": _obj({
        "nothing_new": {"type": "boolean"}, "summary": _str(),
        "new_devices": _arr({"type": "object"}), "new_ports": _arr({"type": "object"})},
        desc="New devices and newly opened ports in plain words (FR-13, I5).", nullable=True),
    "Home": _obj({
        "ok": {"type": "boolean"}, "file": _str(), "scanned_at": _int(nullable=True),
        "score": _int("Standard network score, 0-100."), "band": _ref("Band"),
        "most_dangerous_ip": _str(nullable=True), "fix_first": _ref("FixFirst"),
        "next_fixes": _arr(_ref("FixRow"), "The next three fixes."), "total_fixes": _int(),
        "devices": _arr(_ref("Device"), "Worst first."), "alert": _ref("NewThings")}),
    "DeviceDetail": {"allOf": [_ref("Device"), _obj({
        "ok": {"type": "boolean"}, "ports": _arr(_ref("Port")),
        "finding_list": _arr(_ref("FindingText"), "Worst first.")})]},
    "Why": _obj({
        "code": _str(), "ip": _str(), "port": _int(nullable=True), "protocol": _str(nullable=True),
        "severity": _str(), "points": _int(), "rule": _str("The catalog rule in plain words."),
        "device": {"type": "object"}, "entries": _arr({"type": "object"}, "The scan lines the rule looked at."),
        "checks": _arr(_obj({"ok": {"type": "boolean"}, "text": _str()}), "Each condition, with the scan's value.")},
        desc='"Why do we say this?" (I4).'),
    "FindingDetail": {"allOf": [_ref("FindingText"), _obj({
        "ok": {"type": "boolean"}, "why": _ref("Why"),
        "helper_card": _obj({"ip": _str(), "port": _int(nullable=True), "code": _str(), "severity": _str(),
                             "plain": {"type": "object"}, "technical": {"type": "object"},
                             "share_text": _str("Plain text for the QR code.")}, desc="I3.")})]},
    "HistoryScan": _obj({"id": _str(), "file": _str(), "scanned_at": _int(), "score": _int(), "findings": _int(),
                         "change": _int("Score change since the scan before.", nullable=True)}),
    "History": _obj({
        "ok": {"type": "boolean"}, "network": _str(nullable=True), "scans": _arr(_ref("HistoryScan")),
        "trend": _arr(_int()), "last_change": {"type": "object", "nullable": True,
                                               "description": "Diff of the last two scans, with new_things."},
        "rechecks": _int()}),
    "Receipt": _obj({"ok": {"type": "boolean"}, "receipt": {"type": "object", "description": "I2 proof receipt."},
                     "check": _obj({"fingerprint_ok": {"type": "boolean"}, "before": _str(), "after": _str()}),
                     "verdict": _ref("Bilingual")}),
    "Names": _obj({"ok": {"type": "boolean"},
                   "names": {"type": "object", "additionalProperties": _str(), "description": "{ip: name}"}}),
    "NameSet": _obj({"ok": {"type": "boolean"}, "ip": _str(), "name": _str("As stored: cleaned, max 40 chars.")}),
    "NameForgotten": _obj({"ok": {"type": "boolean"}, "forgotten": {"type": "boolean"}}),
    "NameRequest": _obj({"ip": _str(), "name": _str(), "network": _str("Optional: only on this network.")},
                        required=("ip",)),
}


def _param(name: str, desc: str, required: bool = False, schema: dict = None) -> dict:
    return {"name": name, "in": "query", "required": required, "description": desc, "schema": schema or _str()}


FILE = _param("file", "Scan file id from /api/files, e.g. `validation/V4_legacy.xml`.", True)
LANG = _param("lang", "Language of the texts.", schema={"type": "string", "enum": ["en", "ro"], "default": "en"})
GATEWAY = _param("gateway", "Gateway IP; improves the device-type guess.")
NETWORK = _param("network", "History group (default: from the scan / the latest).")


def _json(schema: str, desc: str = "OK") -> dict:
    return {"description": desc, "content": {"application/json": {"schema": _ref(schema)}}}


ERRORS = {"400": _json("Error", "Bad or missing parameter."), "404": _json("Error", "No such scan file.")}
UNUSABLE = {"422": _json("Error", "The scan file cannot be analysed (damaged, empty, not nmap XML...).")}


def _get(summary: str, schema: str, params: list, extra: dict = None, desc: str = "") -> dict:
    op = {"summary": summary, "parameters": params, "responses": {"200": _json(schema), **(extra or {})}}
    if desc:
        op["description"] = desc
    return {"get": op}


OPENAPI = {
    "openapi": "3.0.3",
    "info": {
        "title": "netcheck API",
        "version": __version__,
        "description": "Local JSON API for the netcheck UI: one endpoint per screen. Runs on 127.0.0.1 only "
                       "(`netcheck api`). Every score, finding and text comes from the same code as the CLI "
                       "and the CSV. Scan text (hostnames, titles) is returned as data: escape it in the UI. "
                       "Live scans stay in the CLI.",
    },
    "servers": [{"url": "/", "description": "the netcheck api server this page came from (127.0.0.1)"}],
    "paths": {
        "/api/health": _get("Is the server up?", "Health", []),
        "/api/files": _get("Scan files the UI can open", "Files", []),
        "/api/home": _get("Home screen", "Home", [FILE, LANG, GATEWAY, NETWORK], {**ERRORS, **UNUSABLE},
                          "Score, traffic light, most dangerous device, fix this first, next fixes, devices, "
                          "change alert. Answers the jury question in one call."),
        "/api/device": _get("One device and its findings", "DeviceDetail",
                            [FILE, _param("ip", "Device IP.", True), LANG, GATEWAY, NETWORK],
                            {**ERRORS, **UNUSABLE}),
        "/api/finding": _get("Fix screen for one finding", "FindingDetail",
                             [FILE, _param("ip", "Device IP.", True),
                              _param("code", "Finding code, e.g. TELNET_OPEN.", True),
                              _param("port", "Port; leave out for UNKNOWN_DEVICE.", schema=_int()), LANG, GATEWAY],
                             {**ERRORS, **UNUSABLE}, "Explanation, steps, comparison, why (I4), helper card (I3)."),
        "/api/history": _get("History screen", "History", [NETWORK, LANG, GATEWAY], ERRORS),
        "/api/receipt": _get("Proof receipt of a recheck (I2)", "Receipt",
                             [_param("ref", "Recheck id (default: the latest)."), LANG],
                             {**ERRORS, **UNUSABLE}),
        "/api/names": {
            "get": {"summary": "Device names (I7)", "parameters": [NETWORK],
                    "responses": {"200": _json("Names")}},
            "post": {"summary": "Name a device (I7)",
                     "description": "JSON body from a localhost page only (Content-Type: application/json).",
                     "requestBody": {"required": True, "content": {"application/json": {"schema": _ref("NameRequest")}}},
                     "responses": {"200": _json("NameSet"), "400": _json("Error", "Bad IP or empty name."),
                                   "403": _json("Error", "Not JSON, or not from a localhost page.")}},
            "delete": {"summary": "Forget a device name (I7)",
                       "requestBody": {"required": True, "content": {"application/json": {"schema": _ref("NameRequest")}}},
                       "responses": {"200": _json("NameForgotten"), "400": _json("Error"),
                                     "403": _json("Error", "Not JSON, or not from a localhost page.")}},
        },
        "/api/openapi.json": _get("This description", "Health", []),
    },
    "components": {"schemas": SCHEMAS},
}
# /api/openapi.json returns this document itself, not a Health object
OPENAPI["paths"]["/api/openapi.json"]["get"]["responses"]["200"] = {
    "description": "OpenAPI 3.0 document", "content": {"application/json": {"schema": {"type": "object"}}}}

# Groups in Swagger UI (one block per group, like "pet" in the Petstore example)
OPENAPI["tags"] = [
    {"name": "screens", "description": "One call per UI screen: Home, device, fix, history, proof receipt"},
    {"name": "files", "description": "The scan files the UI can open"},
    {"name": "device names", "description": "Names people give their devices (I7)"},
    {"name": "server", "description": "Health and this description"},
]
_TAG_OF = {"/api/home": "screens", "/api/device": "screens", "/api/finding": "screens", "/api/history": "screens",
           "/api/receipt": "screens", "/api/files": "files", "/api/names": "device names",
           "/api/health": "server", "/api/openapi.json": "server"}
for _path, _item in OPENAPI["paths"].items():
    for _op in _item.values():
        _op["tags"] = [_TAG_OF[_path]]
