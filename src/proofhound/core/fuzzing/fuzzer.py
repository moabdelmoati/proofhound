"""Runs the fuzzer in the sandbox, collects bug-detector reports, and replays each crash input.

Security bug-detector reports that reproduce on every replay become `Crash`es. Only a crash whose
detector matches the finding's vulnerability class confirms the finding: a command-injection crash
is a real bug, but it does not prove a ReDoS finding in the same function.
"""

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from proofhound.core.adapters.base import FuzzerReport, LanguageAdapter
from proofhound.core.agent import Agent
from proofhound.core.datalog.logger import AttemptLogger, case_id
from proofhound.core.fuzzing.sandbox import DockerSandbox, SandboxResult
from proofhound.core.fuzzing.seeds import seed_corpus
from proofhound.core.models import Crash, Finding, kind_matches_class

# A ReDoS crash is confirmed by the input hanging, so its replay is bounded short and a sandbox
# timeout (not a parsed detector report) counts as a reproduction.
_REDOS_REPLAY_TIMEOUT_S = 15


@dataclass
class FuzzJob:
    finding: Finding
    target: Path  # code under test (host path)
    out: Path  # holds harness.js; receives corpus/ and crash files
    time_s: int


@dataclass
class FuzzOutcome:
    crashes: list[Crash] = field(default_factory=list)  # every reproduced security crash
    other_reports: list[FuzzerReport] = field(default_factory=list)  # exceptions, timeouts
    run: SandboxResult | None = None
    confirmed: bool = False  # some crash reproduced under the detector for the finding's class


class FuzzerAgent(Agent[FuzzJob, FuzzOutcome]):
    name = "fuzzer"

    def __init__(
        self, sandbox: DockerSandbox, adapter: LanguageAdapter, replays: int = 3,
        attempt_logger: AttemptLogger | None = None,
        class_seeds: bool = True,
    ):
        self.sandbox = sandbox
        self.adapter = adapter
        self.replays = replays
        self.attempt_logger = attempt_logger
        self.class_seeds = class_seeds

    def run(self, data: FuzzJob) -> FuzzOutcome:
        corpus = data.out / "corpus"
        corpus.mkdir(parents=True, exist_ok=True)
        if self.class_seeds and data.finding.vuln_class:
            seed_corpus(corpus, data.finding.vuln_class)
        result = self.sandbox.run(
            self.adapter.fuzz_command(data.time_s, data.finding.vuln_class), data.target, data.out,
            timeout_s=data.time_s + 60,
        )
        (data.out / "fuzz.log").write_text(result.output, encoding="utf-8")
        outcome = FuzzOutcome(run=result)
        for report in self.adapter.parse_reports(result.output):
            if not report.is_vulnerability or report.crash_file is None:
                outcome.other_reports.append(report)
                continue
            crash = self._to_crash(data, report)
            crash.reproduced = self._replay(data, report)
            if crash.reproduced == self.replays:
                outcome.crashes.append(crash)
                if not outcome.confirmed and kind_matches_class(crash.kind, data.finding.vuln_class):
                    outcome.confirmed = True
                    if self.attempt_logger is not None:
                        self.attempt_logger.mark_crash_confirmed(data.finding.id, case_id(data.target))
            else:
                outcome.other_reports.append(report)
        return outcome

    def _to_crash(self, data: FuzzJob, report: FuzzerReport) -> Crash:
        sink = self.adapter.target_frame(report.frames)
        trace = report.message + "\n".join(report.frames)
        signature = hashlib.sha1(f"{report.kind}|{sink}".encode()).hexdigest()[:12]
        return Crash(
            finding_id=data.finding.id,
            kind=report.kind,
            input_path=data.out / report.crash_file,
            stack_trace=trace,
            signature=signature,
            sink_location=sink,
        )

    def _replay(self, data: FuzzJob, report: FuzzerReport) -> int:
        # A ReDoS crash is a per-input hang, not a detector report: replaying the slow input makes
        # the regression run hang too, so a sandbox timeout is its reproduction signal.
        is_hang = "timeout" in report.kind.lower() or report.kind.lower().replace(" ", "") == "redos"
        reproduced = 0
        for _ in range(self.replays):
            result = self.sandbox.run(
                self.adapter.replay_command(report.crash_file, data.finding.vuln_class), data.target, data.out,
                timeout_s=_REDOS_REPLAY_TIMEOUT_S if is_hang else 60,
            )
            matched = any(r.kind == report.kind for r in self.adapter.parse_reports(result.output))
            if is_hang:
                # The slow input either hangs past the replay budget (sandbox kill) or trips the
                # same per-input timeout again and exits with the report — both reproduce the ReDoS.
                reproduced += result.timed_out or matched
            elif matched:
                reproduced += 1
        return reproduced
