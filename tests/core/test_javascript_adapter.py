from pathlib import Path

from proofhound.core.adapters.base import innermost
from proofhound.core.adapters.javascript import (
    JavaScriptAdapter,
    first_target_frame,
    parse_jazzer_output,
)
from proofhound.core.analysis.semgrep import to_finding

SOURCE = b"""\
class A {
  ping(x) { return 1 }
}
module.exports.foo = function (a) {
  const inner = () => a;
  return inner();
};
exports.bar = (b) => b;
"""

JAZZER_OUTPUT = """\
#843	REDUCE cov: 12 ft: 12 corp: 4/4b lim: 8 exec/s: 210 rss: 149Mb L: 1/1 MS: 1 ShuffleBytes-
==1== Command Injection
    in execSync(): called with 'command -v jaz_zerp 2>/dev/null'
    at commandExistsUnixSync (/work/target/lib/command-exists.js:78:22)
    at Function.sync (/work/target/lib/command-exists.js:124:12)
    at module.exports.fuzz (/work/out/harness.js:8:19)
MS: 4 ChangeBinInt-ChangeBit-ChangeBit-CMP- DE: "jaz_zer"-;
artifact_prefix='/work/out/'; Test unit written to /work/out/crash-7ecae466
"""


def test_function_names_and_ranges():
    fns = JavaScriptAdapter().functions(Path("x.js"), SOURCE)
    assert [(f.name, f.start_line, f.end_line) for f in fns] == [
        ("A.ping", 2, 2),
        ("module.exports.foo", 4, 7),
        ("inner", 5, 5),
        ("exports.bar", 8, 8),
    ]


def test_innermost_prefers_smallest_named_function():
    fns = JavaScriptAdapter().functions(Path("x.js"), SOURCE)
    assert innermost(fns, 5).name == "inner"
    assert innermost(fns, 6).name == "module.exports.foo"
    assert innermost(fns, 1) is None


def test_parse_jazzer_command_injection():
    [report] = parse_jazzer_output(JAZZER_OUTPUT)
    assert report.kind == "Command Injection"
    assert report.is_vulnerability
    assert report.crash_file == "crash-7ecae466"
    assert first_target_frame(report.frames) == "lib/command-exists.js:78:22"


# A finding raised inside a promise (eslint-fixer_0.1.5, ground-truth run v8): no "==N==" header,
# and libFuzzer's own "fuzz target exited" report comes before the saved input.
ASYNC_OUTPUT = """\
INFO: seed corpus: files: 32 min: 1b max: 21b total: 295b rss: 150Mb
Error: Command Injection
    in exec(): called with 'npx eslint --fix jaz_zer'
    at reportFinding (/opt/jazzer/node_modules/@jazzer.js/core/finding.ts:72:11)
    at Object.exec (/opt/jazzer/node_modules/@jazzer.js/hooking/manager.ts:379:10)
    at /work/target/index.js:24:18
    at new Promise (<anonymous>)
==1== ERROR: libFuzzer: fuzz target exited
SUMMARY: libFuzzer: fuzz target exited
MS: 0 ; base unit: 0000000000000000000000000000000000000000
artifact_prefix='/work/out/'; Test unit written to /work/out/crash-891b95d0
Base64: Y5SRjNaclJGM
"""


def test_parse_async_finding_without_header():
    reports = parse_jazzer_output(ASYNC_OUTPUT)
    [finding] = [r for r in reports if r.is_vulnerability]
    assert finding.kind == "Command Injection"
    assert finding.crash_file == "crash-891b95d0"
    assert first_target_frame(finding.frames) == "index.js:24:18"


def test_parse_bluebird_possibly_unhandled_finding():
    output = (
        "Possibly unhandled Command Injection\n"
        "    in exec(): called with 'git blame  jaz_zer'\n"
        "    at call (/work/target/src/vcs/git.js:24:5)\n"
    )
    [report] = parse_jazzer_output(output)
    assert report.kind == "Command Injection" and report.is_vulnerability


def test_target_error_with_detector_text_is_not_a_finding():
    # Target code throwing `new Error("Command Injection")` has no detector evidence.
    output = (
        "Error: Command Injection\n"
        "    at check (/work/target/index.js:3:9)\n"
        "==1== ERROR: libFuzzer: fuzz target exited\n"
    )
    assert not any(r.is_vulnerability for r in parse_jazzer_output(output))


def test_header_finding_keeps_its_crash_file():
    [report] = parse_jazzer_output(JAZZER_OUTPUT)
    assert report.crash_file == "crash-7ecae466"


def test_parse_uncaught_exception_is_not_a_vulnerability():
    [report] = parse_jazzer_output("==7== Uncaught Exception: TypeError: x is not a function\n")
    assert report.kind == "Uncaught Exception"
    assert not report.is_vulnerability


def test_semgrep_result_to_finding():
    finding = to_finding({
        "check_id": "rules.proofhound.js.command-injection",
        "path": "lib/command-exists.js",
        "start": {"line": 78, "col": 31},
        "extra": {
            "message": "[source: commandName] [sink: 'command -v ' +\n  commandName] Data reaches a shell.",
            "severity": "ERROR",
            "metadata": {"vuln_class": "command-injection"},
        },
    })
    assert finding.rule_id == "proofhound.js.command-injection"
    assert finding.source == "commandName"
    assert finding.sink == "'command -v ' + commandName"
    assert finding.message == "Data reaches a shell."
    assert finding.vuln_class == "command-injection"


def test_python_adapter_extracts_qualified_names():
    from proofhound.core.adapters.python import PythonAdapter

    src = b"def handler(req, path):\n    return path\n\nclass A:\n    def m(self, x):\n        return x\n"
    fns = PythonAdapter().functions(Path("x.py"), src)
    assert [(f.name, f.start_line) for f in fns] == [("handler", 1), ("A.m", 5)]


def test_adapter_registry():
    from proofhound.core.adapters import get_adapter

    assert get_adapter("javascript").name == "javascript"
    assert get_adapter("python").name == "python"


def test_shelljs_prefixed_detector_title_is_a_finding():
    # shelljs prefixes the error name: Jazzer prints "ShellJSInternalCommand Injection" (aaptjs).
    output = (
        "==1== ShellJSInternalCommand Injection\n"
        "    in exec(): called with '/work/target/bin/linux/aapt l jaz_zer'\n"
        "    at promistify (/work/target/index.js:18:3)\n"
    )
    [report] = parse_jazzer_output(output)
    assert report.kind == "Command Injection" and report.is_vulnerability


def test_only_the_findings_class_detector_runs():
    adapter = JavaScriptAdapter()
    fuzz = adapter.fuzz_command(5, "command-injection")
    assert "--disable_bug_detectors=prototype-pollution" in fuzz
    assert "--disable_bug_detectors=path-traversal" in fuzz
    assert "--disable_bug_detectors=command-injection" not in fuzz
    assert fuzz.index("--disable_bug_detectors=path-traversal") < fuzz.index("--")  # a Jazzer flag
    # Replay and coverage must run with the same detectors, or the crash would not reproduce.
    assert adapter.replay_command("crash-1", "command-injection")[-2:] == [
        "--disable_bug_detectors=path-traversal", "--disable_bug_detectors=prototype-pollution"]
    assert sum(f.startswith("--disable_bug_detectors") for f in adapter.coverage_command("c", "redos")) == 3


def test_all_detectors_run_without_a_class_or_when_focus_is_off():
    adapter = JavaScriptAdapter()
    assert not any(f.startswith("--disable") for f in adapter.fuzz_command(5))
    adapter.focus_detectors = False
    assert not any(f.startswith("--disable") for f in adapter.fuzz_command(5, "command-injection"))
