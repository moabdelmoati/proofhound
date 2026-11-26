"""Re-score recorded harnesses under the current oracle, without calling any model.

Every evaluation run stores each attempt's harness in attempts_<model>.jsonl. This script replays
those harnesses through the same checks compare.py --rejection-sampling uses (syntax, probe,
coverage, a short inline fuzz, then a full FuzzJob when the best harness reached its target), so a
change to the oracle (parser, sandbox runtime guard) can be measured on every model's real output
for free and like-for-like. Attempts are replayed in their recorded order and a finding stops at
its first confirmation, as rejection sampling does.

    python scripts/rescore_harnesses.py --runs runs/groundtruth-final-v8 runs/gt-cli-sonnet5 \
        --out runs/rescore-phase0 --workers 3
    # ablation: the same harnesses with the runtime guard off
    python scripts/rescore_harnesses.py ... --no-runtime-guard --out runs/rescore-phase0-noguard
"""

import argparse
import json
import sys
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import yaml

from proofhound.core.adapters.javascript import JavaScriptAdapter
from proofhound.core.analysis.analyzer import AnalyzeJob, AnalyzerAgent
from proofhound.core.analysis.semgrep import SemgrepEngine
from proofhound.core.config import load_settings
from proofhound.core.fuzzing.fuzzer import FuzzerAgent, FuzzJob
from proofhound.core.fuzzing.sandbox import DockerSandbox
from proofhound.core.harness.check import check_harness
from proofhound.evaluation.compare import ground_truth_findings

STAGES = ("syntax_ok", "loaded", "reached", "confirmed")


def load_attempts(run_dir: Path) -> tuple[str, dict[tuple[str, str], list[dict]]]:
    """(label, attempts per (case, finding)). The label is the run dir's name, since two runs of
    one model (gt-cli-opus5, gt-cli-opus5-r2) share the model key."""
    [path] = sorted(run_dir.glob("attempts_*.jsonl"))
    model = run_dir.resolve().name
    per: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            per[(r["case"], r["finding_id"])].append(r)
    for attempts in per.values():
        attempts.sort(key=lambda r: r["attempt"])
    return model, per


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=Path, nargs="+", required=True, help="run dirs holding attempts_*.jsonl")
    ap.add_argument("--cases", type=Path, default=Path("benchmark/cases"))
    ap.add_argument("--config", type=Path, default=Path("configs/default.yaml"))
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--only", nargs="*", default=None, help="case ids to replay (default: all)")
    ap.add_argument("--workers", type=int, default=3, help="parallel findings (each uses one container)")
    ap.add_argument("--runtime-guard", action=argparse.BooleanOptionalAction, default=True)
    ap.add_argument("--class-detectors-only", action=argparse.BooleanOptionalAction, default=True)
    args = ap.parse_args()

    settings = load_settings(args.config)
    settings.sandbox.runtime_guard = args.runtime_guard
    sandbox = DockerSandbox(settings.sandbox)
    sandbox.check_ready()
    adapter = JavaScriptAdapter()
    adapter.focus_detectors = args.class_detectors_only
    analyzer = AnalyzerAgent(adapter, SemgrepEngine(), settings.sast.rules_dir)
    fuzzer = FuzzerAgent(sandbox, adapter, class_seeds=settings.harness.class_seeds)

    runs = {run_dir: load_attempts(run_dir) for run_dir in args.runs}
    wanted = {case for _, per in runs.values() for case, _ in per}
    if args.only:
        wanted &= set(args.only)

    # The finding objects (function ranges for the reach check) come from the analyzer, exactly as
    # in the original run; the ground-truth filter picks the same finding id.
    findings = {}
    recorded = {key for _, per in runs.values() for key in per}
    # Attempts name a case by its manifest id, which is not always its directory name.
    manifests = {}
    for path in args.cases.glob("*/case.yaml"):
        manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
        manifests[manifest["id"]] = (manifest, path.parent / "repo")
    for case in sorted(wanted):
        if case not in manifests:
            print(f"  {case}: no case.yaml with this id under {args.cases} — skipped", flush=True)
            continue
        manifest, repo = manifests[case]
        # Semgrep occasionally returns nothing on one call; retry until the recorded finding is back.
        for _ in range(3):
            gt = ground_truth_findings(analyzer.run(AnalyzeJob(repo, manifest["commit"])).findings, manifest, case)
            if any((case, f.id) in recorded for f in gt):
                break
        for f in gt:
            findings[(case, f.id)] = (f, repo)
    print(f"{len(findings)} findings, {len(runs)} run(s), runtime_guard={args.runtime_guard}, "
          f"class_detectors_only={args.class_detectors_only}", flush=True)

    jobs = []
    for model, per in runs.values():
        for key, attempts in per.items():
            if key in findings:
                jobs.append((model, key, attempts))
            elif key[0] in wanted:
                print(f"  [{model}] {key}: finding not reproduced by the analyzer — skipped", flush=True)

    def replay(model: str, key: tuple[str, str], attempts: list[dict]) -> dict:
        finding, repo = findings[key]
        out = args.out / key[0] / key[1] / model
        best = dict.fromkeys(STAGES, False)
        replayed, best_rank = 0, -1
        for a in attempts:
            code = a.get("output") or ""
            if "module.exports" not in code:
                continue  # the original attempt had no harness to run either
            replayed += 1
            out.mkdir(parents=True, exist_ok=True)
            (out / "harness.js").write_text(code, encoding="utf-8")
            check = check_harness(
                sandbox, adapter, finding.function, repo, out, settings.harness.probe_time_s,
                vuln_class=finding.vuln_class, class_seeds=settings.harness.class_seeds,
                fuzz_inline=True,
            )
            if check.sandbox_error is not None:
                raise check.sandbox_error
            for stage, value in zip(STAGES, (check.syntax_ok, check.loaded, check.reached, check.confirmed), strict=True):
                best[stage] = best[stage] or value
            rank = sum((check.syntax_ok, check.loaded, check.reached, check.confirmed))
            if rank > best_rank:
                best_rank, best_code = rank, code
            if check.confirmed:
                break
        if replayed and not best["confirmed"] and best["reached"]:
            (out / "harness.js").write_text(best_code, encoding="utf-8")
            job = FuzzJob(finding, repo, out, settings.budgets.fuzz_time_per_target_s)
            best["confirmed"] = fuzzer.run(job).confirmed
        orig = {s: any(a.get("crash_confirmed" if s == "confirmed" else s) for a in attempts) for s in STAGES}
        return {"model": model, "case": key[0], "finding_id": key[1], "replayed": replayed,
                **best, "original_confirmed": orig["confirmed"], "original_reached": orig["reached"]}

    args.out.mkdir(parents=True, exist_ok=True)
    results_path = args.out / "rescore.jsonl"
    lock = threading.Lock()
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(replay, *job) for job in jobs]
        for fut in as_completed(futures):
            try:
                r = fut.result()
            except Exception as e:  # infrastructure failure: report, keep the rest going
                print(f"  error: {type(e).__name__}: {e}", flush=True)
                continue
            with lock:
                results.append(r)
                with results_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(r) + "\n")
            flip = "" if r["confirmed"] == r["original_confirmed"] else (
                "  <-- NEW CONFIRM" if r["confirmed"] else "  <-- lost confirm")
            print(f"  [{r['model']}] {r['case']}: confirmed={r['confirmed']} "
                  f"(was {r['original_confirmed']}){flip}", flush=True)

    print("\nmodel                 orig_confirmed  rescored_confirmed  of")
    for model in sorted({r["model"] for r in results}):
        rs = [r for r in results if r["model"] == model]
        orig, new = sum(r["original_confirmed"] for r in rs), sum(r["confirmed"] for r in rs)
        print(f"{model:22}{orig:>14}{new:>20}  {len(rs)}")
    if len(results) < len(jobs):
        sys.exit(f"{len(jobs) - len(results)} finding(s) failed to replay")


if __name__ == "__main__":
    main()
