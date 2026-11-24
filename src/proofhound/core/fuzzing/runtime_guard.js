// ProofHound runtime guard, preloaded into every sandboxed Node process (NODE_OPTIONS=--require).
//
// It keeps errors that are not security findings from ending a fuzzing run, without hiding a single
// finding. Two kinds of noise otherwise kill the run before the fuzzer reaches the sink:
//
//  1. Asynchronous errors from the target. A promise rejection or a throw inside a callback
//     (fs.readFile, child_process.exec, a Promise executor) happens after the fuzz function has
//     returned, so the harness cannot catch it and Node exits ("fuzz target exited"). The guard
//     swallows these. A Jazzer bug-detector finding raised the same way is NOT swallowed: it is
//     printed and the process exits exactly as Node would have done, so libFuzzer still saves the
//     input and the finding is still reported.
//  2. Metadata writes on the read-only target mount. Packages that chmod/chown their own files at
//     load time (e.g. making a bundled binary executable) throw EROFS in the sandbox. The guard
//     turns EROFS from those calls into a no-op; real file writes still fail.
//
// Synchronous errors thrown inside the fuzz function are untouched: Jazzer reports them itself.
"use strict";

const DETECTORS = /^(Command Injection|Path Traversal|Prototype Pollution)\b/;
const MAX_LOGGED = 3;
let logged = 0;

function isFinding(err) {
  if (!err) return false;
  const name = err.constructor && err.constructor.name;
  const message = String(err.message === undefined ? err : err.message);
  return name === "Finding" || DETECTORS.test(message);
}

function onAsyncError(err) {
  if (isFinding(err)) {
    // What Node does with an uncaught exception: print it and exit with status 1.
    process.stderr.write(`${(err && err.stack) || err}\n`);
    process.exit(1);
  }
  if (logged < MAX_LOGGED) {
    logged += 1;
    const text = String((err && err.message) || err).split("\n")[0].slice(0, 200);
    process.stderr.write(`[proofhound-guard] ignored async error from the target: ${text}\n`);
  }
}

process.on("unhandledRejection", onAsyncError);
process.on("uncaughtException", onAsyncError);

const fs = require("fs");
const TARGET = "/work/target";
const METADATA_SYNC = ["chmodSync", "chownSync", "lchownSync", "utimesSync", "lutimesSync"];
const METADATA_ASYNC = ["chmod", "chown", "lchown", "utimes", "lutimes"];

function onTarget(path) {
  return typeof path === "string" && (path === TARGET || path.startsWith(`${TARGET}/`));
}

for (const name of METADATA_SYNC) {
  const original = fs[name];
  if (typeof original !== "function") continue;
  fs[name] = function guarded(path, ...rest) {
    try {
      return original.call(this, path, ...rest);
    } catch (err) {
      if (err && err.code === "EROFS" && onTarget(path)) return undefined;
      throw err;
    }
  };
}

for (const name of METADATA_ASYNC) {
  const original = fs[name];
  if (typeof original !== "function") continue;
  fs[name] = function guarded(path, ...rest) {
    const callback = rest[rest.length - 1];
    if (typeof callback === "function" && onTarget(path)) {
      rest[rest.length - 1] = (err, ...values) =>
        callback(err && err.code === "EROFS" ? null : err, ...values);
    }
    return original.call(this, path, ...rest);
  };
}
