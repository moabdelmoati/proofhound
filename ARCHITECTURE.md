# ProofHound — System Architecture

ProofHound takes a code change, finds candidate vulnerabilities, and **proves** which ones are
really exploitable by generating a fuzzing harness and crashing the code. It outputs confirmed
vulnerabilities (with a proof-of-crash), separating true bugs from SAST false positives.

```
                         ┌───────────────────────────────────────────────────────────┐
                         │                        ProofHound                          │
                         │                                                            │
   a commit / PR  ──────▶│  1. Analyzer      2. Harness agent     3. Fuzzer           │──▶  report.sarif
   (changed code)        │   (Semgrep SAST)   (LLM writes a         (Jazzer.js in       │     report.json
                         │        │           Jazzer.js harness)    Docker)             │     (confirmed
                         │        ▼                │                    │               │      vulns + PoC)
                         │   findings in      ┌────▼─────┐         ┌─────▼──────┐        │
                         │   changed funcs ──▶│  model   │────────▶│  harness   │        │
                         │                    │ endpoint │ harness │  + crafted │        │
                         │                    └──────────┘  code   │  input →   │        │
                         │                      (GPU)              │  crash?    │        │
                         │                                         └─────┬──────┘        │
                         │                        confirmed = a matching ▼ bug detector  │
                         │                        fired (CommandInjection / PathTraversal │
                         │                        / PrototypePollution / ReDoS)          │
                         └───────────────────────────────────────────────────────────┘
```

## The pipeline (one finding at a time)

1. **Analyzer** — `core/analysis/` (Semgrep via `core/analysis/semgrep.py`).
   Runs SAST over the functions changed in the commit, producing `Finding`s (rule, class, sink
   location). Only *changed* functions are analyzed, so a PR scan is fast.

2. **Harness agent** — `core/harness/` (`agent.py`, `build_prompt`, `core/analysis/call_chain.py`).
   For each finding it builds a prompt — the vulnerable function, the sink line, and a tree-sitter
   call chain from an exported API down to the sink — and asks the model for a Jazzer.js harness.
   It validates syntax, loads the harness in the sandbox, and repairs on failure (or samples several
   temperatures with `produce_with_sampling`).
   - **Entry point** (`core/analysis/entry_point.py` + `export_probe.js`, `--entry-points`): the
     module is `require`d in the sandbox and every function reachable from its exports is located
     through V8; the prompt states the verified access path to the sink function
     (e.g. `target.utils.wfVars.remove(key, callback)`).
   - **Prompt fitting** (`chat_format.py`, shared by training and serving): over-long prompts keep
     the functions the prompt names by line plus import/export lines before any head/tail cut.
   - **Sampling + repair** (`--repair-after K`): after K fresh samples, the remaining attempts
     repair the best harness so far with `check.repair_feedback` — which functions of the file ran,
     async errors the target raised, how the class's bug detector fires, and a warning when the
     harness stubs the sink.

3. **Fuzzer** — `core/fuzzing/` (`fuzzer.py`, `sandbox.py`) + `docker/jazzerjs/`.
   Runs the harness under Jazzer.js inside a locked-down Docker sandbox (`--network none`, read-only
   target, memory/CPU/pid limits), seeded with class-specific inputs from `data/seeds/`. A finding is
   **confirmed** only when a bug detector whose kind matches the finding's class fires and the crash
   replays. Detector reports raised inside promises/callbacks (`Error: Command Injection`, no
   `==N==` header) are parsed too. Every Node process preloads `core/fuzzing/runtime_guard.js`
   (`sandbox.runtime_guard`): asynchronous target errors that are not findings no longer end the
   run, so the fuzzer gets past input the target rejects; findings still end it. Only the bug
   detector of the finding's class runs (`sandbox.class_detectors_only`): another class's detector
   never confirms the finding but would end the run first (shelljs trips Prototype Pollution at load).

4. **Reporting** — `core/reporting/sarif.py`.
   Emits `report.json` and `report.sarif`. SARIF uploads into GitHub code scanning (Security tab +
   inline PR annotations).

The **model** is the only GPU component. It is served over an OpenAI-compatible HTTP endpoint
(`training/serve/serve_local.py`), reached via `MODEL_ENDPOINT` (or `127.0.0.1:8000` through an SSH
tunnel). Everything else — SAST and Docker fuzzing — runs on an ordinary machine or CI runner.

## Two run modes (`proofhound scan --agent ...`)

- **single** — one LLM drives every tool through a step loop (`single_agent/`).
- **multi** — the specialized pipeline above, one stage per component (`multi_agent/`). This is what
  the GitHub Action and the evaluations use.

## Repository layout

```
src/proofhound/
  cli.py                  `proofhound scan` entry point
  core/
    analysis/             SAST (Semgrep) + tree-sitter call-chain extraction
    harness/              prompt building, the harness agent, syntax/load checks
    fuzzing/              Docker sandbox + Jazzer.js fuzzer + class-aware seeds
    adapters/             language adapter (JavaScript/TypeScript)
    llm/                  OpenAI-compatible client (local endpoint / gateways)
    reporting/            SARIF + JSON reports
    datalog/              attempt logging
  single_agent/ multi_agent/   the two run modes
  evaluation/             compare.py — benchmark evaluation + --ground-truth-only

benchmark/cases/          eval set (one ground_truth CVE per case + exploit test)
benchmark/heldout.json    held-out eval set: packages never seen in training (scripts/make_heldout.py)
training/                 data builders, the model fine-tuning notebooks, the inference server
data/seeds/               class-aware fuzzer seed corpora
docker/jazzerjs/          the fuzzing sandbox image
rules/semgrep/            the SAST rules
deploy/                   on-demand GPU demo server + GitHub Action (see deploy/README.md)
configs/default.yaml      models, budgets, sandbox limits
```

## The model

`Qwen2.5-Coder-14B-Instruct` + a LoRA adapter, fine-tuned on Claude/Gemini-distilled confirmed
harnesses (pipeline-format prompts). Note: 13 of the 27 benchmark ground-truth cases were also in
the v8 training data (a split-check bug, fixed in scripts/build_training_v6.py); results are
reported on the clean subset and on a separate held-out set too. On the benchmark's ground-truth CVEs,
re-scored under the corrected oracle, it confirms **85% (23/27)**, on par with Claude 5 (86%) and ~1.6x
GPT-6 (52%). On **62 cases from packages it never saw** (14 clean benchmark cases + the 48-case
held-out set) it confirms **68%** vs Claude 5's 84–87%, about 80% of Claude's result. See `runs/RESULTS_TABLE.md`. The adapter was trained with a 1826-token prompt budget;
`serve_local.py --prompt-budget` serves longer prompts (the base model's context is 32K).

## Deployment

- **Demo / defense:** `deploy/demo_server.py up` rents a GPU, serves the model, prints the tunnel;
  `down` destroys it. Pay only for the minutes of the demo. See `deploy/README.md`.
- **Production / CI:** copy `.github/workflows/proofhound.yml` into a repo and set `MODEL_ENDPOINT`
  to a served model (a scale-to-zero HF Inference Endpoint is cheapest for intermittent scans).
```
PR / push → GitHub runner (Docker) → analyze diff → harnesses (model endpoint) → fuzz → SARIF
```
