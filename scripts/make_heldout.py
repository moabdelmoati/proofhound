"""Build a held-out benchmark of cases the local model never saw in training.

The original benchmark (benchmark/cases, 27 ground-truth findings) shares 13 cases with the v8
training data (training/data/harness_train_v6.jsonl), 9 of them the exact same finding. This builds
a second, clean evaluation set from training/cases:

  - the case's *package* never appears in the training data, nor in benchmark/cases;
  - its ground_truth class is command-injection or path-traversal (the classes of the benchmark);
  - its dependencies are installed (repo/node_modules);
  - the SAST analyzer produces the ground-truth finding (ground_truth_findings), exactly as
    compare.py --ground-truth-only requires.

Writes benchmark/heldout.json (the manifest, tracked) and benchmark/heldout/<case dir> as
junctions/symlinks to training/cases (ignored), so compare.py can run with --cases benchmark/heldout.

    python scripts/make_heldout.py
"""

import json
import os
import sys
from pathlib import Path

import yaml

from proofhound.core.adapters.javascript import JavaScriptAdapter
from proofhound.core.analysis.analyzer import AnalyzeJob, AnalyzerAgent
from proofhound.core.analysis.semgrep import SemgrepEngine
from proofhound.evaluation.compare import ground_truth_findings

TRAIN_DATA = Path("training/data/harness_train_v6.jsonl")  # the v8 adapter's training set (173 examples)
POOL = Path("training/cases")
BENCH = Path("benchmark/cases")
OUT_DIR = Path("benchmark/heldout")
MANIFEST = Path("benchmark/heldout.json")
CLASSES = {"command-injection", "path-traversal"}


def package(case_id: str) -> str:
    return case_id.rsplit("_", 1)[0]


def link(src: Path, dst: Path) -> None:
    if dst.exists():
        return
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(src.resolve()), str(dst))
    else:
        os.symlink(src.resolve(), dst, target_is_directory=True)


def main() -> None:
    seen = {package(json.loads(line)["case"]) for line in TRAIN_DATA.read_text(encoding="utf-8").splitlines() if line.strip()}
    seen |= {package(yaml.safe_load(p.read_text(encoding="utf-8"))["id"]) for p in BENCH.glob("*/case.yaml")}
    analyzer = AnalyzerAgent(JavaScriptAdapter(), SemgrepEngine(), Path("rules/semgrep/javascript"))

    kept, dropped = [], []
    for path in sorted(POOL.glob("*/case.yaml")):
        m = yaml.safe_load(path.read_text(encoding="utf-8"))
        gt = m.get("ground_truth") or {}
        repo = path.parent / "repo"
        if package(m["id"]) in seen or gt.get("class") not in CLASSES or not gt.get("sink"):
            continue
        if not (repo / "node_modules").is_dir():
            dropped.append((m["id"], "dependencies not installed"))
            continue
        try:
            findings = ground_truth_findings(analyzer.run(AnalyzeJob(repo, m["commit"])).findings, m, m["id"])
        except Exception as e:  # noqa: BLE001 - a case the analyzer cannot process is just dropped
            dropped.append((m["id"], f"analyzer error: {type(e).__name__}"))
            continue
        if not findings:
            dropped.append((m["id"], "no SAST finding at the ground-truth sink"))
            continue
        kept.append({"id": m["id"], "dir": path.parent.name, "class": gt["class"], "sink": gt["sink"],
                     "finding_id": findings[0].id})
        print(f"  kept {m['id']} [{gt['class']}] {gt['sink']}", flush=True)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for case in kept:
        link(POOL / case["dir"], OUT_DIR / case["dir"])
    MANIFEST.write_text(json.dumps({
        "description": "Held-out cases: package unseen in training/data/harness_train_v6.jsonl and "
                       "benchmark/cases; ground truth command-injection or path-traversal; the analyzer "
                       "finds the ground-truth sink. Built by scripts/make_heldout.py.",
        "cases": kept, "dropped": [{"id": i, "reason": r} for i, r in dropped],
    }, indent=2), encoding="utf-8")
    by_class = {c: sum(k["class"] == c for k in kept) for c in sorted(CLASSES)}
    print(f"\nkept {len(kept)} {by_class}, dropped {len(dropped)} -> {MANIFEST}, {OUT_DIR}/")


if __name__ == "__main__":
    main()
