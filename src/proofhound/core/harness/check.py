"""The execution check every harness must pass: syntax, a short fuzz probe, coverage of the target.

Shared by the HarnessAgent (multi-agent) and the single agent's tools, so both architectures judge
a harness by exactly the same standard. A harness has `reached` its target only when coverage
records the target function executing.
"""

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from proofhound.core.adapters.base import LanguageAdapter
from proofhound.core.fuzzing.sandbox import OUT, DockerSandbox
from proofhound.core.fuzzing.seeds import seed_corpus
from proofhound.core.models import ChangedFunction, kind_matches_class

FAILURE_LIMIT = 2000  # characters of failure text handed back to the model

# Lines in a probe log that never explain why a harness failed: libFuzzer/Jazzer status lines,
# Node's circular-dependency warning, and stack frames inside Jazzer or Node itself.
_NOISE = re.compile(
    r"^(INFO: |#\d+\s|MS: |Done \d+ runs|Dictionary: |\(node:\d+\) Warning: Accessing non-existent"
    r"|\(Use `node --trace-warnings"
    r"|\s+at .*(/opt/jazzer/|node:internal|node_modules/(@jazzer\.js|source-map-support|append-transform)))"
)


def summarize_failure(output: str, limit: int = FAILURE_LIMIT) -> str:
    """The part of a check's output that explains the failure, without status noise and cut to
    `limit` characters (head and tail kept), so a long log cannot crowd the source out of a
    repair prompt. The full log stays on disk."""
    lines = [line for line in output.splitlines() if not _NOISE.match(line)]
    text = "\n".join(lines).strip()
    if len(text) <= limit:
        return text
    head = limit * 3 // 4
    tail = limit - head
    return f"{text[:head]}\n... {len(text) - limit} characters omitted ...\n{text[-tail:]}"


@dataclass
class HarnessCheck:
    syntax_ok: bool = False
    loaded: bool = False
    reached: bool = False
    confirmed: bool = False
    failed_stage: str | None = None  # syntax | probe | reach | sandbox
    error: str = ""
    sandbox_error: Exception | None = None  # infrastructure failure; callers re-raise it
    # Errors the target raised asynchronously that the sandbox runtime guard ignored: usually the
    # target rejecting the input before the sink ("driveOrMount is invalid").
    async_errors: list[str] = field(default_factory=list)
    ran_functions: list[tuple[str, int, int]] | None = None  # set on a reach failure
    fuzz_seconds: int = 0  # how long the harness was fuzzed in this check

    @property
    def passed(self) -> bool:
        return self.syntax_ok and self.loaded and self.reached


def check_harness(
    sandbox: DockerSandbox, adapter: LanguageAdapter, function: ChangedFunction,
    target: Path, out: Path, probe_time_s: int,
    vuln_class: str | None = None,
    class_seeds: bool = True,
    fuzz_inline: bool = False,
    fuzz_time_s: int | None = None,
) -> HarnessCheck:
    """Check `out/harness.js` against `function` in `target`. Never raises: a sandbox failure is
    returned in `sandbox_error` with the stages that completed before it."""
    check = HarnessCheck()
    # Jazzer.js requires the corpus directory to exist before the probe run.
    corpus = out / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    if class_seeds and vuln_class:
        seed_corpus(corpus, vuln_class)
    try:
        syntax = sandbox.run(["node", "--check", f"{OUT}/harness.js"], target, out, timeout_s=30)
        check.syntax_ok = syntax.exit_code == 0 and not syntax.timed_out
        if not check.syntax_ok:
            check.failed_stage = "syntax"
            check.error = (
                summarize_failure(syntax.output) or f"node --check exited with {syntax.exit_code}"
            )
            return check

        probe = sandbox.run(
            adapter.fuzz_command(probe_time_s, vuln_class), target, out, timeout_s=probe_time_s + 45,
        )
        (out / "harness-probe.log").write_text(probe.output, encoding="utf-8")
        check.async_errors = guard_errors(probe.output)
        check.fuzz_seconds = probe_time_s
        reports = adapter.parse_reports(probe.output)
        if vuln_class and any(r.is_vulnerability and kind_matches_class(r.kind, vuln_class) for r in reports):
            check.confirmed = True
        check.loaded = (
            not probe.timed_out
            and not any(r.kind == "Uncaught Exception" for r in reports)
            and (probe.exit_code == 0 or any(r.is_vulnerability for r in reports))
        )
        if not check.loaded:
            check.failed_stage = "probe"
            check.error = summarize_failure(probe.output) or (
                "The harness probe timed out." if probe.timed_out
                else f"The harness probe exited with status {probe.exit_code}."
            )
            return check

        # Never accept a coverage report left by an earlier attempt.
        shutil.rmtree(out / "coverage", ignore_errors=True)
        coverage = sandbox.run(adapter.coverage_command("corpus", vuln_class), target, out, timeout_s=60)
        (out / "coverage.log").write_text(coverage.output, encoding="utf-8")
        hits = adapter.function_hits(out, function)
        check.reached = hits is not None and hits > 0
        if not check.reached:
            check.failed_stage = "reach"
            if hits is None:
                check.error = "No Jazzer.js coverage report was produced; check that the target loads."
            else:
                check.ran_functions = adapter.executed_functions(out, target, function.file)
                check.error = reach_failure(function, check.ran_functions)
        elif fuzz_inline and not check.confirmed:
            fuzz_s = fuzz_time_s or probe_time_s
            fuzz_run = sandbox.run(
                adapter.fuzz_command(fuzz_s, vuln_class), target, out, timeout_s=fuzz_s + 45,
            )
            (out / "fuzz-inline.log").write_text(fuzz_run.output, encoding="utf-8")
            check.fuzz_seconds += fuzz_s
            for err in guard_errors(fuzz_run.output):
                if err not in check.async_errors:
                    check.async_errors.append(err)
            fuzz_reports = adapter.parse_reports(fuzz_run.output)
            if vuln_class and any(r.is_vulnerability and kind_matches_class(r.kind, vuln_class) for r in fuzz_reports):
                check.confirmed = True
    except Exception as e:
        check.failed_stage = "sandbox"
        check.error = f"{type(e).__name__}: {e}"
        check.sandbox_error = e
    return check


# --- Failure feedback for repair prompts ------------------------------------------------------

_GUARD_LINE = re.compile(r"^\[proofhound-guard\] ignored async error from the target: (.+)$", re.MULTILINE)
MAX_LISTED_FUNCTIONS = 8

# How each Jazzer.js bug detector decides a finding, so a reached-but-unconfirmed harness can be
# steered toward input that triggers it. These describe the oracle, identical for every model.
DETECTOR_HINTS = {
    "command-injection": (
        "Jazzer.js reports Command Injection when a child_process call (exec, execSync, spawn, "
        "execFile, ...) receives a command string containing the canary `jaz_zer`. Pass fuzz-derived "
        "text unmodified into the part of the command built at the sink, and make sure no validation, "
        "early return or exception stops the call."
    ),
    "path-traversal": (
        "Jazzer.js reports Path Traversal when an fs function receives a path containing "
        "`../../jaz_zer`. Let fuzz-derived text flow unmodified into the path used at the sink."
    ),
    "prototype-pollution": (
        "Jazzer.js reports Prototype Pollution when Object.prototype gains or changes a property. "
        "Let fuzz-derived keys such as `__proto__` or `constructor` reach the assignment at the sink."
    ),
    "redos": (
        "A ReDoS is reported when a single input runs longer than the per-input timeout. Feed long, "
        "fuzz-derived strings directly to the regular expression at the sink."
    ),
}

_CHILD_PROCESS_STUB = re.compile(
    r"child_?[pP]rocess['\"]?\)?\s*\.\s*(exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*=(?!=)"
)


def guard_errors(output: str) -> list[str]:
    """Async target errors the sandbox runtime guard reported and ignored, in order, deduplicated."""
    seen: list[str] = []
    for message in (m.strip() for m in _GUARD_LINE.findall(output)):
        if message not in seen:
            seen.append(message)
    return seen


def reach_failure(function: ChangedFunction, ran: list[tuple[str, int, int]] | None) -> str:
    """Why coverage says the target function did not run, naming what did run in its file."""
    base = (f"Coverage did not record execution of the target function `{function.name}`"
            f" (line {function.start_line}).")
    if ran is None:
        return base
    per_input = [r for r in ran if r[2] > 1]  # a function that ran once is module-load code
    if not ran:
        return f"{base} No code of {function.file.as_posix()} ran: the harness never loaded that file."
    if not per_input:
        return (f"{base} Only module-load code of {function.file.as_posix()} ran; the harness never "
                "called into it with fuzz input.")
    listed = ", ".join(f"`{name}` (line {line}, {hits} calls)" for name, line, hits in per_input[:MAX_LISTED_FUNCTIONS])
    return f"{base} Functions of {function.file.as_posix()} that ran with fuzz input: {listed}."


def stubbed_sink(code: str, vuln_class: str | None) -> str | None:
    """The child_process function the harness replaces, for command injection; else None. The
    detector hooks the real function, so a replacement that never calls it hides the finding."""
    if (vuln_class or "") != "command-injection":
        return None
    match = _CHILD_PROCESS_STUB.search(code)
    return match.group(1) if match else None


def repair_feedback(check: HarnessCheck, vuln_class: str | None, code: str) -> str:
    """The failure explanation handed to the model with its harness in a repair prompt."""
    parts: list[str] = []
    if check.failed_stage:
        parts.append(f"{check.failed_stage}: {check.error}".strip())
    elif check.reached and not check.confirmed:
        detector = (vuln_class or "the expected").replace("-", " ")
        parts.append(
            f"The target function ran, but no {detector} finding was reported in "
            f"{check.fuzz_seconds} s of fuzzing."
        )
        hint = DETECTOR_HINTS.get(vuln_class or "")
        if hint:
            parts.append(hint)
    if check.async_errors:
        listed = "\n".join(f"- {e}" for e in check.async_errors[:5])
        parts.append(
            "The target raised these errors asynchronously (the sandbox ignored them, but they show "
            f"where the input was rejected before the sink):\n{listed}"
        )
    stub = stubbed_sink(code, vuln_class)
    if stub:
        parts.append(
            f"Your harness replaces child_process.{stub}. The bug detector hooks the real function, "
            "so the injection can only be reported if the real call happens; do not stub the sink."
        )
    return summarize_failure("\n".join(parts)) if parts else "The harness did not confirm the finding."
