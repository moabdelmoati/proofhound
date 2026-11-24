"""Resolve, by loading the target in the sandbox, how a harness reaches the function with the sink.

The static call chain (call_chain.py) finds exports with regexes, so it misses nested objects
(`target.utils.wfVars.remove`), inline object-literal exports and IIFE modules — and a small model
then guesses: on alfred-workflow-nodejs it called `storage.remove`, one of three `remove` functions
in the file. Here the module is `require`d in the sandbox (export_probe.js) and every function
reachable from its exports is listed with V8's own source location. Walking the tree-sitter call
graph up from the sink function to the first function that is reachable at runtime gives an access
path that is correct by construction, e.g.

    Entry point (verified by loading the module in the sandbox):
      `target.utils.wfVars.remove(key, callback)` is the function that contains the sink (line 443).
"""

import json
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from proofhound.core.analysis.call_chain import (
    FuncNode,
    _collect_calls_in_range,
    _collect_functions,
    _find_sink_func,
    _parse,
)
from proofhound.core.fuzzing.sandbox import OUT, TARGET, DockerSandbox
from proofhound.core.models import Finding

PROBE_SOURCE = Path(__file__).with_name("export_probe.js")
PROBE_NAME = ".proofhound-export-probe.js"
MARKER = "@@PROOFHOUND_EXPORTS@@"
MAX_CHAIN = 6
MAX_LISTED = 12


@dataclass
class RuntimeFunction:
    path: str  # "target.utils.wfVars.remove"
    line: int  # 1-based start line in the finding's file
    kind: str  # "export" | "prototype" | "method"


@dataclass
class ExportProbe:
    loaded: bool = False
    error: str | None = None
    functions: list[RuntimeFunction] = field(default_factory=list)
    ran: bool = False  # False when the probe itself could not run or its output was unreadable


def probe_exports(sandbox: DockerSandbox, target: Path, finding: Finding, out: Path) -> ExportProbe:
    """Load the finding's module in the sandbox; list the functions of its file reachable from it."""
    out.mkdir(parents=True, exist_ok=True)
    (out / PROBE_NAME).write_text(PROBE_SOURCE.read_text(encoding="utf-8"), encoding="utf-8")
    file = finding.file.as_posix()
    result = sandbox.run(
        ["node", f"{OUT}/{PROBE_NAME}", f"{TARGET}/{file}", f"/{file}"], target, out, timeout_s=60,
    )
    return parse_probe_output(result.output)


def parse_probe_output(output: str) -> ExportProbe:
    line = next((ln for ln in reversed(output.splitlines()) if ln.startswith(MARKER)), None)
    if line is None:
        return ExportProbe()
    try:
        data = json.loads(line[len(MARKER):])
    except json.JSONDecodeError:
        return ExportProbe()
    return ExportProbe(
        loaded=bool(data.get("loaded")), error=data.get("error"), ran=True,
        functions=[RuntimeFunction(f["path"], int(f["line"]), f.get("kind", "export"))
                   for f in data.get("functions", [])],
    )


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _best_path(candidates: list[RuntimeFunction]) -> RuntimeFunction | None:
    # A plain export beats an instance method; then the shortest access path.
    order = {"export": 0, "prototype": 1, "method": 2}
    return min(candidates, key=lambda f: (order.get(f.kind, 3), len(f.path)), default=None)


def resolve_chain(
    source: str, suffix: str, sink_line: int, probe: ExportProbe,
) -> list[tuple[FuncNode, RuntimeFunction | None]]:
    """The functions from a runtime-reachable entry down to the one holding the sink, each with its
    runtime access path (only the first is guaranteed to have one). Empty if there is none."""
    root = _parse(source.encode("utf-8"), suffix)
    funcs = _collect_functions(root, source.splitlines())
    for fn in funcs:
        fn.calls = _collect_calls_in_range(root, fn.start_line, fn.end_line)
    sink = _find_sink_func(funcs, sink_line)
    if sink is None:
        return []
    by_line: dict[int, list[RuntimeFunction]] = {}
    for rf in probe.functions:
        by_line.setdefault(rf.line, []).append(rf)

    def runtime(fn: FuncNode) -> RuntimeFunction | None:
        return _best_path(by_line.get(fn.start_line, []))

    callers: dict[str, list[FuncNode]] = {}
    for fn in funcs:
        for callee in fn.calls:
            callers.setdefault(_short(callee), []).append(fn)

    queue: deque[list[FuncNode]] = deque([[sink]])
    seen = {id(sink)}
    while queue:
        path = queue.popleft()
        entry = runtime(path[0])
        if entry is not None:
            return [(fn, runtime(fn)) for fn in path]
        if len(path) >= MAX_CHAIN:
            continue
        for caller in callers.get(_short(path[0].name), []):
            if id(caller) not in seen:
                seen.add(id(caller))
                queue.append([caller, *path])
    return []


def _call(rf: RuntimeFunction, params: str) -> str:
    params = params or "(...)"
    if ".prototype." in rf.path:
        owner, method = rf.path.split(".prototype.", 1)
        return f"`new {owner}(...).{method}{params}` (an instance method of `{owner}`)"
    return f"`{rf.path}{params}`"


def entry_point_section(source: str, suffix: str, finding: Finding, probe: ExportProbe) -> str:
    """Prompt text describing the verified way in, or "" when the probe has nothing to add."""
    if not probe.ran:
        return ""
    header = "Entry point (verified by loading the module in the sandbox):"
    if not probe.loaded:
        error = (probe.error or "unknown error").strip()
        return (f"{header}\n  Loading the module threw before any export was available:\n"
                f"  {error.replace(chr(10), chr(10) + '  ')}\n"
                "  Stub what the module needs at load time before `require`.")
    chain = resolve_chain(source, suffix, finding.line, probe)
    if chain:
        first_fn, first_rf = chain[0]
        lines = [header]
        if len(chain) == 1:
            lines.append(f"  {_call(first_rf, first_fn.params)} is the function that contains the sink"
                         f" (line {first_fn.start_line}).")
        else:
            rest = ", which calls ".join(f"`{_short(fn.name)}` (line {fn.start_line})" for fn, _ in chain[1:])
            lines.append(f"  Call {_call(first_rf, first_fn.params)} (line {first_fn.start_line});"
                         f" it calls {rest}, which contains the sink.")
        return "\n".join(lines)
    listed = sorted({f.path for f in probe.functions if f.kind == "export"}, key=len)[:MAX_LISTED]
    if not listed:
        return (f"{header}\n  The module loads, but no function of this file is reachable from its"
                " exports; the sink must be reached through another module or a side effect of loading.")
    return (f"{header}\n  No exported function was found on a path to the sink. Functions reachable"
            f" from the module's exports: {', '.join(f'`{p}`' for p in listed)}.")
