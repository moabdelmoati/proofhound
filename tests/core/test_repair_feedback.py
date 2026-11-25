"""Phase 2: failure feedback for repairs, and rejection sampling that repairs after K samples."""

from pathlib import Path

from proofhound.core.config import HarnessSettings
from proofhound.core.datalog.logger import AttemptLogger
from proofhound.core.harness.agent import HarnessAgent
from proofhound.core.harness.check import (
    DETECTOR_HINTS,
    HarnessCheck,
    guard_errors,
    reach_failure,
    repair_feedback,
    stubbed_sink,
)
from proofhound.core.llm.client import FakeClient
from proofhound.core.models import ChangedFunction
from tests.core.test_harness_agent import FakeSandbox, HitAdapter, _finding

FN = ChangedFunction(file=Path("lib/a.js"), name="remove", start_line=443, end_line=450, language="javascript")
STUB = 'require("child_process").exec = function (cmd, cb) { cb(null, "", ""); };\n'


def test_guard_errors_are_read_in_order_without_duplicates():
    output = (
        "[proofhound-guard] ignored async error from the target: driveOrMount is invalid\n"
        "INFO: noise\n"
        "[proofhound-guard] ignored async error from the target: driveOrMount is invalid\n"
        "[proofhound-guard] ignored async error from the target: ENOENT: index.html\n"
    )
    assert guard_errors(output) == ["driveOrMount is invalid", "ENOENT: index.html"]


def test_reach_failure_names_what_ran_per_input():
    ran = [("<module>", 1, 1), ("remove", 247, 27)]
    text = reach_failure(FN, ran)
    assert "`remove` (line 443)" in text
    assert "`remove` (line 247, 27 calls)" in text and "<module>" not in text


def test_reach_failure_when_only_load_code_or_nothing_ran():
    assert "Only module-load code" in reach_failure(FN, [("x", 1, 1)])
    assert "never loaded that file" in reach_failure(FN, [])


def test_stubbed_sink_only_for_command_injection():
    assert stubbed_sink(STUB, "command-injection") == "exec"
    assert stubbed_sink("const cp = require('child_process'); cp.exec(x);", "command-injection") is None
    assert stubbed_sink(STUB, "path-traversal") is None


def test_feedback_for_reached_but_unconfirmed_explains_the_detector():
    check = HarnessCheck(syntax_ok=True, loaded=True, reached=True, fuzz_seconds=10,
                         async_errors=["driveOrMount is invalid"])
    text = repair_feedback(check, "command-injection", STUB)
    assert "no command injection finding was reported in 10 s" in text
    assert DETECTOR_HINTS["command-injection"][:40] in text
    assert "- driveOrMount is invalid" in text
    assert "replaces child_process.exec" in text


def _target(tmp_path):
    target = tmp_path / "repo"
    (target / "lib").mkdir(parents=True)
    (target / "lib/target.js").write_text("module.exports.run = (input) => input;\n", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    return target, out


def _agent(tmp_path, replies, hits, repair_after):
    client = FakeClient(replies=replies)
    logger = AttemptLogger(tmp_path / "attempts.jsonl")
    agent = HarnessAgent(
        client, "fake-model", HitAdapter(), FakeSandbox(hits),
        HarnessSettings(probe_time_s=1, sampling_repair_after=repair_after), logger,
    )
    return agent, client, logger


def test_plain_sampling_sends_the_same_prompt_every_time(tmp_path):
    target, out = _target(tmp_path)
    replies = [f"module.exports.fuzz = (d) => {i};" for i in range(3)]
    agent, client, _ = _agent(tmp_path, replies, [0, 0, 0], repair_after=0)
    agent.produce_with_sampling(_finding(), target, out, temps=[0.1, 0.3, 0.5])
    assert len(set(client.prompts)) == 1


def test_attempts_after_k_repair_the_best_harness(tmp_path):
    target, out = _target(tmp_path)
    replies = ["module.exports.fuzz = (d) => 'first';", "module.exports.fuzz = (d) => 'second';",
               "module.exports.fuzz = (d) => 'third';"]
    agent, client, logger = _agent(tmp_path, replies, [0, 0, 0], repair_after=1)
    agent.produce_with_sampling(_finding(), target, out, temps=[0.1, 0.3, 0.5])
    assert "previous harness failed" not in client.prompts[0]
    assert "previous harness failed" in client.prompts[1]
    assert "'first'" in client.prompts[1] and "Coverage did not record" in client.prompts[1]
    assert "'second'" in client.prompts[2]  # latest harness at the best stage is repaired
    assert [r.prompt for r in logger.read()] == client.prompts  # the log keeps the prompt sent


def test_unchanged_repair_is_not_rerun_and_next_attempt_samples_afresh(tmp_path):
    target, out = _target(tmp_path)
    same = "module.exports.fuzz = (d) => 'same';"
    agent, client, logger = _agent(tmp_path, [same, same, "module.exports.fuzz = (d) => 'new';"],
                                   [0, 0], repair_after=1)
    agent.produce_with_sampling(_finding(), target, out, temps=[0.1, 0.3, 0.5])
    # Only two coverage runs are scripted: a re-run of the unchanged reply would exhaust them.
    records = logger.read()
    assert "previous harness failed" in client.prompts[1]
    assert "previous harness failed" not in client.prompts[2]  # fresh sample after a no-op repair
    assert records[1].failed_stage == "reach" and len(records) == 3


def test_harness_that_does_not_stub_the_sink_wins_a_tie(tmp_path):
    target, out = _target(tmp_path)
    stubbed = STUB + "module.exports.fuzz = (d) => 1;"
    clean = "module.exports.fuzz = (d) => 2;"
    agent, _, _ = _agent(tmp_path, [stubbed, clean], [4, 4], repair_after=0)
    harness = agent.produce_with_sampling(_finding(), target, out, temps=[0.1, 0.3])
    assert harness is not None and harness.code.strip() == clean
    assert (out / "harness.js").read_text(encoding="utf-8").strip() == clean
