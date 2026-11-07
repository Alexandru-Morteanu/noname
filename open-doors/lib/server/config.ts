import os from "node:os";
import path from "node:path";

// These folders are read at run time on the team laptop; they are not part of the build,
// so bundler file tracing is told to ignore them.

/** Folder of the netcheck Python package (the one with pyproject.toml). */
export const NETCHECK_DIR = path.resolve(
  /*turbopackIgnore: true*/ process.env.NETCHECK_DIR ?? path.join(/*turbopackIgnore: true*/ process.cwd(), "..", "netcheck"),
);

/** Python interpreter used to run `python -m netcheck`. */
export const PYTHON = process.env.PYTHON ?? "python3";

/** Same default as netcheck itself: ~/.netcheck. Passed on to every CLI call. */
export const NETCHECK_HOME = path.resolve(
  /*turbopackIgnore: true*/ process.env.NETCHECK_HOME ?? path.join(/*turbopackIgnore: true*/ os.homedir(), ".netcheck"),
);

export const UPLOADS_DIR = path.join(/*turbopackIgnore: true*/ NETCHECK_HOME, "uploads");
export const EXPORTS_DIR = path.join(/*turbopackIgnore: true*/ NETCHECK_HOME, "exports");
export const HISTORY_DIR = path.join(/*turbopackIgnore: true*/ NETCHECK_HOME, "history");
export const LIVE_SCANS_DIR = path.join(/*turbopackIgnore: true*/ NETCHECK_HOME, "scans");

/** Same limit netcheck applies to scan files (NFR-03). */
export const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
