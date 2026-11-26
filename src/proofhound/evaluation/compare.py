"""Compare harness models end to end on pre-built benchmark cases (requires Docker).

    proofhound compare-models --model local-harness --model cli-opus5 --out runs/compare
    # one process per model runs them in parallel:
    python -m proofhound.evaluation.compare --models local-harness --out runs/compare-local
    python -m proofhound.evaluation.compare --models cli-opus5 --out runs/compare-claude

The Analyzer runs once per case. For every SAST finding in a changed function each model gets the
full HarnessAgent loop (generate, syntax, probe, coverage, repairs); a harness that reaches its
target is then fuzzed to see whether the vulnerability is confirmed. A finding counts at the best
stage any of its attempts reached. Sandbox failures are reported as errors, not model failures.

Writes <out>/summary.json (overall and per-vulnerability-class rows plus per-finding records) and
<out>/attempts_<model>.jsonl.
"""

import argparse
import json
import sys
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import yaml

STAGES = ("syntax_ok", "loaded", "reached", "confirmed")


@dataclass
class Tally:
    findings: int = 0
    errors: int = 0
    syntax_ok: int = 0
    loaded: int = 0
    reached: int = 0
    confirmed: int = 0
    tokens: int = 0
    seconds: float = 0.0

    def add(self, record: dict) -> None:
        self.findings += 1
        for stage in STAGES:
            setattr(self, stage, getattr(self, stage) + int(record[stage]))
        self.tokens += record["tokens"]
        self.seconds += record["seconds"]

    def row(self, **labels) -> dict:
        pct = lambda n: f"{n} ({100 * n / self.findings:.0f}%)" if self.findings else "-"  # noqa: E731
        return {
            **labels, "findings": self.findings, "errors": self.errors,
            **{stage: pct(getattr(self, stage)) for stage in STAGES},
            "avg_tokens": self.tokens // max(self.findings, 1),
            "avg_seconds": round(self.seconds / max(self.findings, 1), 1),
        }


def _print_table(rows: list[dict]) -> None:
    if not rows:
        return
    keys = list(rows[0])
    widths = {k: max(len(k), *(len(str(r[k])) for r in rows)) for k in keys}
    print("  ".join(k.ljust(widths[k]) for k in keys))
    print("  ".join("-" * widths[k] for k in keys))
    for r in rows:
        print("  ".join(str(r[k]).ljust(widths[k]) for k in keys))


def ground_truth_findings(findings: list, manifest: dict, case_id: str) -> list:
    """The SAST finding(s) that match the case's authoritative ground_truth vulnerability.

    case.yaml records one real CVE per case as ground_truth: {class, sink: "path:line[:col]"}.
    We keep the SAST finding whose class and sink line match it, so evaluation scores the real
    vulnerability instead of the full, over-approximate SAST finding set.
    """
    gt = manifest.get("ground_truth") or {}
    gt_sink = gt.get("sink") or manifest.get("sink")
    gt_class = gt.get("class") or manifest.get("vuln_class")
    if not gt_sink or ":" not in gt_sink:
        print(f"[{case_id}] ground_truth has no usable sink — cannot filter")
        return []
    path_part, line_part = gt_sink.rsplit(":", 2)[0], gt_sink.rsplit(":", 2)[1]
    try:
        gt_line = int(line_part)
    except ValueError:
        return []
    wanted = path_part.replace("\\", "/").lstrip("./")

    matches = [
        f for f in findings
        if f.line == gt_line
        and f.file.as_posix().replace("\\", "/").endswith(wanted)
        and (gt_class is None or f.vuln_class == gt_class)
    ]
    if not matches:
        # Fall back to line-only (a class mislabel in SAST should not hide the real finding).
        matches = [
            f for f in findings
            if f.line == gt_line and f.file.as_posix().replace("\\", "/").endswith(wanted)
        ]
    return matches


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", default="benchmark/cases", type=Path)
    ap.add_argument("--config", default="configs/default.yaml", type=Path)
    ap.add_argument("--models", nargs="+", required=True, help="Model keys from the config.")
    ap.add_argument("--out", default="runs/compare", type=Path)
    ap.add_argument("--max-cases", type=int, default=None, help="Only the first N cases (smoke test).")
    ap.add_argument("--progress-every", type=int, default=None, metavar="N",
                    help="Print a running summary after every N cases.")
    ap.add_argument("--no-fuzz", action="store_true", help="Stop at coverage; skip crash confirmation.")
    ap.add_argument("--class-seeds", action=argparse.BooleanOptionalAction, default=True,
                    help="Seed Jazzer corpus with class-specific payloads (default true).")
    ap.add_argument("--rejection-sampling", action=argparse.BooleanOptionalAction, default=False,
                    help="Generate harnesses using rejection sampling across temperatures.")
    ap.add_argument("--call-chain-v2", dest="call_chain_v2", action="store_true", default=True,
                    help="Use enriched call chain with arg types and preconditions (default).")
    ap.add_argument("--call-chain-v1", "--no-call-chain-v2", dest="call_chain_v2", action="store_false",
                    help="Use legacy v1 call chain format.")
    ap.add_argument("--entry-points", action=argparse.BooleanOptionalAction, default=False,
                    help="Load each target in the sandbox and add the verified access path to the "
                         "sink function to the prompt (core/analysis/entry_point.py).")
    ap.add_argument("--repair-after", type=int, default=0, metavar="K",
                    help="With --rejection-sampling: after K fresh samples, the remaining attempts "
                         "repair the best harness so far with its failure feedback (0 = off).")
    ap.add_argument("--class-detectors-only", action=argparse.BooleanOptionalAction, default=None,
                    help="Override sandbox.class_detectors_only (default: config value).")
    ap.add_argument("--runtime-guard", action=argparse.BooleanOptionalAction, default=None,
                    help="Override sandbox.runtime_guard from the config (default: config value).")
    ap.add_argument("--ground-truth-only", action="store_true",
                    help="Evaluate only each case's ground_truth vulnerability (the real CVE from "
                         "case.yaml), not every SAST finding. The SAST pass over-approximates — it "
                         "flags .split()/linear regexes as redos, etc. — so the full finding set is "
                         "mostly false positives. The benchmark ships one authoritative finding per "
                         "case; this scores against that.")
    args = ap.parse_args(argv)

    from dotenv import load_dotenv

    load_dotenv(override=True)  # .env wins over stale keys in the OS environment

    from proofhound.core.adapters.javascript import JavaScriptAdapter
    from proofhound.core.analysis.analyzer import AnalyzeJob, AnalyzerAgent
    from proofhound.core.analysis.semgrep import SemgrepEngine
    from proofhound.core.config import load_settings
    from proofhound.core.datalog.logger import AttemptLogger
    from proofhound.core.fuzzing.fuzzer import FuzzerAgent, FuzzJob
    from proofhound.core.fuzzing.sandbox import DockerSandbox, SandboxUnavailable
    from proofhound.core.harness.agent import HarnessAgent
    from proofhound.core.llm.client import build_client

    settings = load_settings(args.config)
    settings.harness.class_seeds = args.class_seeds
    settings.harness.rejection_sampling = args.rejection_sampling
    settings.harness.call_chain_v2 = args.call_chain_v2
    settings.harness.entry_points = args.entry_points
    settings.harness.sampling_repair_after = args.repair_after
    if args.runtime_guard is not None:
        settings.sandbox.runtime_guard = args.runtime_guard
    if args.class_detectors_only is not None:
        settings.sandbox.class_detectors_only = args.class_detectors_only
    missing = [k for k in args.models if k not in settings.models]
    if missing:
        sys.exit(f"unknown model(s) {missing}; available: {', '.join(settings.models)}")

    sandbox = DockerSandbox(settings.sandbox)
    try:
        sandbox.check_ready()
    except SandboxUnavailable as e:
        sys.exit(f"sandbox not ready, nothing was run (is Docker Desktop running?): {e}")

    args.out.mkdir(parents=True, exist_ok=True)
    adapter = JavaScriptAdapter()
    adapter.focus_detectors = settings.sandbox.class_detectors_only
    analyzer = AnalyzerAgent(adapter, SemgrepEngine(), settings.sast.rules_dir)
    agents, fuzzers, loggers = {}, {}, {}
    for key in args.models:
        cfg = settings.models[key]
        loggers[key] = AttemptLogger(args.out / f"attempts_{key}.jsonl")
        agents[key] = HarnessAgent(
            client=build_client(key, cfg), model=cfg.model or key, adapter=adapter,
            sandbox=sandbox, settings=settings.harness, logger=loggers[key],
        )
        fuzzers[key] = FuzzerAgent(
            sandbox, adapter, attempt_logger=loggers[key], class_seeds=args.class_seeds,
        )

    case_dirs = sorted(
        d for d in args.cases.iterdir() if (d / "case.yaml").exists() and (d / "repo").exists()
    )[:args.max_cases]
    print(f"cases: {len(case_dirs)}  models: {args.models}  fuzz: {not args.no_fuzz}\n")

    overall = {k: Tally() for k in args.models}
    by_class: dict[tuple[str, str], Tally] = defaultdict(Tally)
    records: list[dict] = []
    cases_done = 0

    for case_dir in case_dirs:
        manifest = yaml.safe_load((case_dir / "case.yaml").read_text(encoding="utf-8"))
        case_id, repo = manifest["id"], case_dir / "repo"
        try:
            analysis = analyzer.run(AnalyzeJob(repo, manifest["commit"]))
        except Exception as e:
            print(f"[{case_id}] analyzer error: {e}")
            continue
        findings = analysis.findings
        if args.ground_truth_only:
            findings = ground_truth_findings(findings, manifest, case_id)
            if not findings:
                print(f"[{case_id}] no SAST finding matches the ground_truth sink — skipped")
                continue

        print(f"[{case_id}] {len(findings)} finding(s)"
              f"{' (ground_truth only)' if args.ground_truth_only else ''}")

        for finding in findings:
            for key in args.models:
                out = args.out / case_id / finding.id / key
                out.mkdir(parents=True, exist_ok=True)
                before = len(loggers[key].read())
                start = time.monotonic()
                try:
                    if args.rejection_sampling:
                        harness = agents[key].produce_with_sampling(finding, repo, out)
                    else:
                        harness = agents[key].produce(finding, repo, out)
                    confirmed = getattr(harness, "confirmed", False)
                    if not confirmed and harness is not None and not args.no_fuzz and harness.reached_target:
                        job = FuzzJob(finding, repo, out, settings.budgets.fuzz_time_per_target_s)
                        confirmed = fuzzers[key].run(job).confirmed
                except SandboxUnavailable as e:
                    # Every later attempt would fail the same way and be scored against the model.
                    sys.exit(f"Docker stopped during {case_id}; stopping the run: {e}")
                except Exception as e:
                    overall[key].errors += 1
                    print(f"  [{key}] error: {type(e).__name__}: {str(e)[:200]}")
                    continue
                attempts = loggers[key].read()[before:]
                record = {
                    "case": case_id, "finding_id": finding.id,
                    "vuln_class": finding.vuln_class or manifest["vuln_class"], "model": key,
                    "attempts": len(attempts),
                    "syntax_ok": any(a.syntax_ok for a in attempts),
                    "loaded": any(a.loaded for a in attempts),
                    "reached": any(a.reached for a in attempts),
                    "confirmed": confirmed or any(a.crash_confirmed for a in attempts),
                    "tokens": sum(a.input_tokens + a.output_tokens for a in attempts),
                    "seconds": round(time.monotonic() - start, 1),
                }
                records.append(record)
                overall[key].add(record)
                by_class[(key, record["vuln_class"])].add(record)
                best = next((s for s in reversed(STAGES) if record[s]), "failed")
                print(f"  [{key}] {best} in {record['attempts']} attempt(s) | "
                      f"{record['tokens']:,} tokens | {record['seconds']}s")

        cases_done += 1
        if args.progress_every and cases_done % args.progress_every == 0:
            print(f"\n{'='*60}")
            print(f"PROGRESS — {cases_done}/{len(case_dirs)} cases done")
            print(f"{'='*60}")
            _print_table([overall[k].row(model=k) for k in args.models])
            print()

    rows = [overall[k].row(model=k) for k in args.models]
    class_rows = [t.row(model=k, vuln_class=c) for (k, c), t in sorted(by_class.items())]
    print("\n" + "=" * 80 + "\nSUMMARY\n" + "=" * 80)
    _print_table(rows)
    print()
    _print_table(class_rows)
    summary = args.out / "summary.json"
    summary.write_text(
        json.dumps({"models": rows, "by_class": class_rows, "per_finding": records}, indent=2),
        encoding="utf-8",
    )
    print(f"\n-> {summary}")


if __name__ == "__main__":
    main()
