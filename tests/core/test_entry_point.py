"""Entry-point resolution: probe output parsing and the path from a runtime export to the sink."""

import json
from pathlib import Path

from proofhound.core.analysis.call_chain import _scan_exports_object
from proofhound.core.analysis.entry_point import (
    MARKER,
    ExportProbe,
    RuntimeFunction,
    entry_point_section,
    parse_probe_output,
)
from proofhound.core.harness.agent import build_prompt
from proofhound.core.models import ChangedFunction, Finding, Severity

# Three functions named `remove` (as in alfred-workflow-nodejs); only the nested one has the sink.
SOURCE = """\
var exec = require('child_process').exec;
var Storage = {
    remove: function(key) {
        return key;
    }
};
var Utils = {
    wfVars: {
        remove: function(key, callback) {
            exec('defaults delete ' + key, callback);
        }
    }
};
function helper(x) {
    return run(x);
}
function run(cmd) {
    exec(cmd);
}
module.exports = { storage: Storage, utils: Utils, helper: helper };
"""


def _finding(line: int, start: int, end: int, name: str) -> Finding:
    fn = ChangedFunction(file=Path("m.js"), name=name, start_line=start, end_line=end, language="javascript")
    return Finding(id="f1", rule_id="r", severity=Severity.HIGH, message="m", file=Path("m.js"),
                   line=line, sink="exec", vuln_class="command-injection", function=fn)


def _probe(*functions: tuple[str, int]) -> ExportProbe:
    return ExportProbe(loaded=True, ran=True,
                       functions=[RuntimeFunction(path, line, "export") for path, line in functions])


def test_parse_probe_output_reads_the_marker_line():
    data = {"loaded": True, "error": None,
            "functions": [{"path": "target.a", "file": "/work/target/m.js", "line": 3, "kind": "export"}]}
    probe = parse_probe_output(f"noise\n{MARKER}{json.dumps(data)}\n")
    assert probe.ran and probe.loaded
    assert probe.functions == [RuntimeFunction("target.a", 3, "export")]


def test_unreadable_probe_output_adds_nothing():
    probe = parse_probe_output("node: something went wrong\n")
    assert not probe.ran
    assert entry_point_section(SOURCE, ".js", _finding(10, 9, 11, "remove"), probe) == ""


def test_nested_export_is_picked_over_same_named_functions():
    probe = _probe(("target.storage.remove", 3), ("target.utils.wfVars.remove", 9), ("target.helper", 14))
    section = entry_point_section(SOURCE, ".js", _finding(10, 9, 11, "remove"), probe)
    assert "`target.utils.wfVars.remove(key, callback)`" in section
    assert "storage" not in section


def test_internal_sink_is_reached_through_its_exported_caller():
    probe = _probe(("target.helper", 14))
    section = entry_point_section(SOURCE, ".js", _finding(18, 17, 19, "run"), probe)
    assert "Call `target.helper(x)` (line 14); it calls `run` (line 17)" in section


def test_module_that_throws_at_load_says_so():
    probe = ExportProbe(loaded=False, ran=True, error="Error: EROFS: read-only file system, chmod 'x'")
    section = entry_point_section(SOURCE, ".js", _finding(10, 9, 11, "remove"), probe)
    assert "Loading the module threw" in section and "EROFS" in section


def test_prompt_places_entry_point_outside_code_blocks():
    finding = _finding(10, 9, 11, "remove")
    prompt = build_prompt(finding, "remove: function(key, callback) {}", SOURCE, "/work/target/m.js",
                          "template", entry_point="Entry point (verified ...):\n  `target.x()`")
    before_module = prompt.split("Full module source")[0]
    assert "Entry point (verified" in before_module
    assert before_module.count("```") % 2 == 0  # not inside an open code block


def test_inline_function_exports_are_recognised():
    exports = _scan_exports_object(
        "module.exports = { resolve: function resolve(h) { return {a: 1}; }, run: async (x) => x, b: b }"
    )
    assert exports == {"resolve": "resolve", "run": "run", "b": "b"}
