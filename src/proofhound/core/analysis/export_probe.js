// ProofHound export probe: load a target module in the sandbox and list every function reachable
// from its exports, with the access path a harness would use and the function's source location.
//
//   node export_probe.js <module path> <file filter>
//
// Prints one JSON object: {loaded, error, functions: [{path, file, line, kind}]}. Locations come
// from V8 (the inspector's [[FunctionLocation]]), so a match is exact even for anonymous functions,
// nested objects (target.utils.wfVars.remove) and class methods. Only functions defined in a file
// whose path ends with <file filter> are reported. Getters are never invoked.
"use strict";

const inspector = require("inspector");

const [modulePath, fileFilter] = process.argv.slice(2);
const MAX_DEPTH = 5;
const MAX_NODES = 4000;
const SKIP = new Set(["caller", "callee", "arguments", "length", "name", "constructor", "__proto__"]);

const session = new inspector.Session();
session.connect();
const scriptUrls = new Map();
session.on("Debugger.scriptParsed", (msg) => scriptUrls.set(msg.params.scriptId, msg.params.url));
session.post("Debugger.enable");

const result = { loaded: false, error: null, functions: [] };
let root;
try {
  root = require(modulePath);
  result.loaded = true;
} catch (err) {
  result.error = String((err && err.stack) || err).split("\n").slice(0, 4).join("\n");
}

function locate(fn) {
  globalThis.__proofhoundProbe = fn;
  let location = null;
  // An in-process inspector session answers synchronously.
  session.post("Runtime.evaluate", { expression: "globalThis.__proofhoundProbe" }, (err, res) => {
    if (err || !res || !res.result || !res.result.objectId) return;
    session.post("Runtime.getProperties", { objectId: res.result.objectId }, (err2, props) => {
      const internal = (props && props.internalProperties) || [];
      const entry = internal.find((p) => p.name === "[[FunctionLocation]]");
      if (entry) location = entry.value.value;
    });
  });
  if (!location) return null;
  const url = scriptUrls.get(location.scriptId) || "";
  return { file: url.replace(/^file:\/\//, ""), line: location.lineNumber + 1 };
}

function isIdentifier(key) {
  return /^[A-Za-z_$][\w$]*$/.test(key);
}

if (result.loaded) {
  const seen = new Set();
  const queue = [[root, "target", 0, "export"]];
  while (queue.length && seen.size < MAX_NODES) {
    const [value, path, depth, kind] = queue.shift();
    if (value === null || (typeof value !== "object" && typeof value !== "function")) continue;
    if (seen.has(value)) continue;
    seen.add(value);
    if (typeof value === "function") {
      const loc = locate(value);
      if (loc && loc.file.endsWith(fileFilter) && !loc.file.includes("/node_modules/")) {
        result.functions.push({ path, file: loc.file, line: loc.line, kind });
      }
    }
    if (depth >= MAX_DEPTH) continue;
    let keys = [];
    try {
      keys = Object.getOwnPropertyNames(value);
    } catch (_) {
      continue;
    }
    for (const key of keys) {
      if (SKIP.has(key)) continue;
      let desc;
      try {
        desc = Object.getOwnPropertyDescriptor(value, key);
      } catch (_) {
        continue;
      }
      if (!desc || !("value" in desc)) continue; // never run a getter
      const child = desc.value;
      const childPath = isIdentifier(key) ? `${path}.${key}` : `${path}[${JSON.stringify(key)}]`;
      const childKind = key === "prototype" ? "prototype" : kind === "prototype" ? "method" : kind;
      queue.push([child, childPath, depth + 1, childKind]);
    }
  }
}

process.stdout.write(`\n@@PROOFHOUND_EXPORTS@@${JSON.stringify(result)}\n`);
process.exit(0);
