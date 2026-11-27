"""Build the v9 training dataset from confirmed distillation harnesses.

Strict no-leakage policy: every evaluation package (from benchmark/unseen.json AND benchmark/cases)
is excluded. Only harnesses whose crash was confirmed by the fuzzer are included. The script
rebuilds each row's prompt from the case's current repo so training sees exactly the format the
HarnessAgent sends at inference time.

Inputs:
  - training/data/distill_attempts_*.jsonl       — prior Claude/Gemini distillation attempts
  - training/data/eval141-distill_attempts.jsonl — fresh distillation (when present)
  - training/data/harness_attempts.jsonl         — early hand-written seed harnesses (optional)

Output: training/data/harness_train_v9.jsonl, ready for training/train/train_local.py.

    python scripts/build_training_v9.py --out training/data/harness_train_v9.jsonl
"""

import argparse
import collections
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from proofhound.core.adapters.javascript import JavaScriptAdapter
from proofhound.core.analysis.analyzer import AnalyzeJob, AnalyzerAgent
from proofhound.core.analysis.semgrep import SemgrepEngine
from proofhound.core.harness.agent import SYSTEM_PROMPT, build_prompt
from proofhound.core.analysis.call_chain import extract_call_chain

CASE_POOLS = (Path("benchmark/cases"), Path("training/cases"))


def eval_packages() -> set[str]:
    pkgs = set()
    for p in Path("benchmark/cases").glob("*/case.yaml"):
        pkgs.add(yaml.safe_load(p.read_text(encoding="utf-8"))["package"])
    manifest = Path("benchmark/unseen.json")
    if manifest.is_file():
        for c in json.loads(manifest.read_text(encoding="utf-8")).get("cases", []):
            pkgs.add(c["id"].rsplit("_", 1)[0])
    return pkgs


def find_case(case_id: str) -> tuple[Path, dict] | None:
    for pool in CASE_POOLS:
        yaml_path = pool / case_id / "case.yaml"
        if yaml_path.is_file():
            return yaml_path.parent, yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    return None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=Path("training/data/harness_train_v9.jsonl"))
    ap.add_argument("--sources", nargs="+", default=None,
                    help="Explicit distillation files; default: training/data/distill_attempts_*.jsonl")
    args = ap.parse_args()

    excluded = eval_packages()
    sources = [Path(s) for s in args.sources] if args.sources else sorted(Path("training/data").glob("distill_attempts_*.jsonl"))
    print(f"excluding {len(excluded)} evaluation packages; reading {len(sources)} distillation file(s)")

    # Pick the best confirmed attempt per (case, finding) — the earliest one that confirmed.
    picked: dict[tuple[str, str], dict] = {}
    seen_source = collections.Counter()
    for src in sources:
        for line in src.read_text(encoding="utf-8").splitlines():
            if not line.strip(): continue
            r = json.loads(line)
            seen_source[src.name] += 1
            if not r.get("crash_confirmed"): continue
            if r["case"].rsplit("_", 1)[0] in excluded: continue
            key = (r["case"], r["finding_id"])
            if key in picked: continue
            picked[key] = {"case": r["case"], "finding_id": r["finding_id"], "vuln_class": r["vuln_class"],
                           "harness": r["output"], "source": src.stem}
    print(f"read: {dict(seen_source)}")
    print(f"confirmed attempts, non-eval, deduped by (case, finding): {len(picked)}")

    # Rebuild each prompt from the current repo to match inference format exactly.
    adapter = JavaScriptAdapter()
    analyzer = AnalyzerAgent(adapter, SemgrepEngine(), Path("rules/semgrep/javascript"))
    examples: list[dict] = []
    dropped = collections.Counter()
    for (case_id, finding_id), row in picked.items():
        info = find_case(case_id)
        if not info:
            dropped["case directory missing"] += 1
            continue
        case_dir, manifest = info
        repo = case_dir / "repo"
        try:
            findings = analyzer.run(AnalyzeJob(repo, manifest["commit"])).findings
        except Exception as e:
            dropped[f"analyzer error: {type(e).__name__}"] += 1
            continue
        target = next((f for f in findings if f.id == finding_id), None)
        if target is None:
            dropped["finding no longer produced by the analyzer"] += 1
            continue
        source_path = repo / target.file
        if not source_path.is_file():
            dropped["sink file missing"] += 1
            continue
        source = source_path.read_text(encoding="utf-8", errors="replace")
        lines = source.splitlines()
        func = target.function
        if func is None:
            dropped["no function at sink"] += 1
            continue
        function_source = "\n".join(lines[max(0, func.start_line - 1):func.end_line])
        module = f"/work/target/{target.file.as_posix()}"
        template = adapter.harness_template(module=module)
        call_chain = extract_call_chain(repo, target, v2=True)
        prompt = build_prompt(target, function_source, source, module, template, True,
                              call_chain=call_chain, entry_point="")
        examples.append({
            "system": SYSTEM_PROMPT, "prompt": prompt, "completion": row["harness"],
            "case": case_id, "finding_id": finding_id, "vuln_class": row["vuln_class"],
            "source": row["source"], "split": "train",
        })
    print(f"built {len(examples)} examples; dropped {sum(dropped.values())} {dict(dropped)}")
    print("by class:", dict(collections.Counter(e["vuln_class"] for e in examples)))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as f:
        for ex in examples:
            f.write(json.dumps(ex) + "\n")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
