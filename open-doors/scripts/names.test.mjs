// Scan file names the UI accepts (lib/server/sources.ts XML_NAME_RE): the jury's own names must
// pass unchanged (they go into findings.csv / scores.csv as given), paths and tricks must not.
// Offline: reads the pattern from the source file, starts nothing.   node --test scripts/names.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import { test } from "node:test";

const src = fs.readFileSync(new URL("../lib/server/sources.ts", import.meta.url), "utf8");
const m = /export const XML_NAME_RE = (\/.*\/[a-z]*);/.exec(src);
assert.ok(m, "XML_NAME_RE not found in lib/server/sources.ts");
const body = m[1].slice(1, m[1].lastIndexOf("/"));
const flags = m[1].slice(m[1].lastIndexOf("/") + 1);
const XML_NAME_RE = new RegExp(body, flags);

test("names a Test Set may use are accepted as they are", () => {
  for (const n of ["V1_home_basic.xml", "T1.XML", "test 01.xml", "scanare ușă.xml", "_secret.xml", "Test-Set (2).xml", "a..b.xml"]) {
    assert.ok(XML_NAME_RE.test(n), n);
  }
});

test("paths, hidden files, options and odd characters are refused", () => {
  const long = "x".repeat(124) + ".xml";
  for (const n of ["../x.xml", "a/b.xml", "a\\b.xml", ".hidden.xml", "._V1.xml", "-o.xml", "x.xml.txt", "x.csv", "x\u0000.xml", "x\n.xml", "a:b.xml", 'a"b.xml', long, ".xml", "..xml"]) {
    assert.ok(!XML_NAME_RE.test(n), JSON.stringify(n));
  }
});
