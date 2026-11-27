"""Build the evaluation set: SecBench.js vulnerabilities from packages the local model never saw.

Every case comes from SecBench.js (vendor/SecBench.js, turned into git repos by
src/proofhound/evaluation/secbench.py) and lives in benchmark/cases or training/cases. A case is
in the evaluation set when:

  - its *package* does not appear anywhere in the model's training data
    (training/data/harness_train_v6.jsonl, the v8 adapter's 173 examples);
  - its ground-truth class is one the oracle can confirm (command injection, path traversal,
    prototype pollution, or ReDoS via the per-input timeout);
  - its dependencies are installed (repo/node_modules), or it declares none;
  - the SAST analyzer produces the ground-truth finding (ground_truth_findings), as
    compare.py --ground-truth-only requires.

A package present in both trees is taken once, from benchmark/cases. Writes benchmark/unseen.json
(the manifest, tracked) and benchmark/unseen/<case dir> as junctions/symlinks (ignored), so the
whole evaluation runs with:

    python scripts/make_eval_set.py
    python -m proofhound.evaluation.compare --models local-harness --cases benchmark/unseen \
        --ground-truth-only --class-seeds --rejection-sampling --call-chain-v2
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

TRAIN_DATA = Path("training/data/harness_train_v6.jsonl")
POOLS = (Path("benchmark/cases"), Path("training/cases"))  # earlier pool wins on a shared package
OUT_DIR = Path("benchmark/unseen")
MANIFEST = Path("benchmark/unseen.json")
# Classes the oracle can confirm: three Jazzer.js bug detectors plus ReDoS (per-input timeout).
CLASSES = ("command-injection", "path-traversal", "prototype-pollution", "redos")


def package(case_id: str) -> str:
    return case_id.rsplit("_", 1)[0]


def needs_install(repo: Path) -> bool:
    """True when the package declares dependencies that are not installed. A package without
    dependencies needs no node_modules."""
    if (repo / "node_modules").is_dir():
        return False
    try:
        manifest = json.loads((repo / "package.json").read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return True
    return bool(manifest.get("dependencies"))


def link(src: Path, dst: Path) -> None:
    if dst.exists():
        return
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(src.resolve()), str(dst))
    else:
        os.symlink(src.resolve(), dst, target_is_directory=True)


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description="Build benchmark/unseen.json from SecBench cases.")
    ap.add_argument("--classes", nargs="+", default=list(CLASSES),
                    help=f"Ground-truth classes to include (default: {' '.join(CLASSES)}).")
    classes = set(ap.parse_args().classes)
    trained = {package(json.loads(line)["case"])
               for line in TRAIN_DATA.read_text(encoding="utf-8").splitlines() if line.strip()}
    analyzer = AnalyzerAgent(JavaScriptAdapter(), SemgrepEngine(), Path("rules/semgrep/javascript"))

    kept, dropped, taken = [], [], set()
    for pool in POOLS:
        for path in sorted(pool.glob("*/case.yaml")):
            m = yaml.safe_load(path.read_text(encoding="utf-8"))
            gt = m.get("ground_truth") or {}
            pkg, repo = package(m["id"]), path.parent / "repo"
            if pkg in trained or pkg in taken or gt.get("class") not in classes or not gt.get("sink"):
                continue
            if needs_install(repo):
                dropped.append((m["id"], "dependencies not installed"))
                continue
            try:
                findings = ground_truth_findings(analyzer.run(AnalyzeJob(repo, m["commit"])).findings, m, m["id"])
            except Exception as e:
                dropped.append((m["id"], f"analyzer error: {type(e).__name__}"))
                continue
            if not findings:
                dropped.append((m["id"], "no SAST finding at the ground-truth sink"))
                continue
            taken.add(pkg)
            kept.append({"id": m["id"], "pool": pool.as_posix(), "dir": path.parent.name,
                         "class": gt["class"], "sink": gt["sink"], "finding_id": findings[0].id})
            print(f"  kept {m['id']} [{gt['class']}] {gt['sink']}", flush=True)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for case in kept:
        link(Path(case["pool"]) / case["dir"], OUT_DIR / case["dir"])
    MANIFEST.write_text(json.dumps({
        "description": "Evaluation set: SecBench.js vulnerabilities whose package never appears in the "
                       "model's training data (training/data/harness_train_v6.jsonl); ground truth is a "
                       "class the oracle can confirm (command injection, path traversal, prototype "
                       "pollution, or ReDoS); the analyzer finds the ground-truth sink. "
                       "Built by scripts/make_eval_set.py.",
        "classes": sorted(classes),
        "cases": kept, "dropped": [{"id": i, "reason": r} for i, r in dropped],
    }, indent=2), encoding="utf-8")
    by_class = {c: sum(k["class"] == c for k in kept) for c in sorted(classes)}
    print(f"\nkept {len(kept)} {by_class}, dropped {len(dropped)} -> {MANIFEST}, {OUT_DIR}/")


if __name__ == "__main__":
    main()
