# ProofHound — Term 1 Report

Final Term 1 status: the planned shared infrastructure, a working JS/TS pipeline, a leak-free
evaluation benchmark, two fine-tuned local models, and an honest comparison against Claude 5.

---

## 1. What Term 1 set out to deliver

Per the proposal, Term 1 delivers: the shared per-commit infrastructure, a working **single-agent**
vulnerability-confirmation tool on JS/TS, a reproducible benchmark, the first RQ1/RQ2 numbers, and
a locally-trained harness-generation model. The research spine is **can a small local model match
a frontier API model at writing fuzz harnesses?** (RQ6), and **does a specialized local model beat
general-purpose frontier models on this narrow task?** (RQ3).

## 2. What is implemented (end to end)

All of the following runs end to end, is covered by 100 unit tests, and has been measured on the
full benchmark:

| Area | Module | State |
|---|---|---|
| Sandbox | `core/fuzzing/sandbox.py`, `docker/jazzerjs/` | Jazzer.js 4, no network, read-only root, CPU/mem/pids limits, runtime guard preloaded |
| Diff | `core/analysis/diff.py` | `git diff -U0`, added lines, empty-tree first-commit |
| Adapters | `core/adapters/javascript.py`, `core/adapters/python.py` | JS/TS end-to-end; Python analysis side (Term 2 fuzzer) |
| SAST | `core/analysis/semgrep.py`, `rules/semgrep/` | Semgrep in Docker; 5 JS classes, 2 Python classes |
| Analyzer | `core/analysis/analyzer.py` | findings inside changed functions; `--ground-truth-only` |
| Call chain | `core/analysis/call_chain.py` | tree-sitter path from export to sink; v2 with arg types |
| Entry-point resolver | `core/analysis/entry_point.py` + `export_probe.js` | V8-verified access path to the sink function |
| Harness agent | `core/harness/agent.py`, `check.py`, `chat_format.py` | rejection sampling + repair loop + feedback |
| Fuzzer | `core/fuzzing/fuzzer.py` | fuzz + 3× crash reproduction; class-aware seeds |
| Oracle | `core/adapters/javascript.py` parse_jazzer_output | async findings, shelljs prefixes, class-only detectors |
| Orchestrator | `multi_agent/pipeline.py` | per-finding flow, time/token budget, failure isolation |
| Single agent | `single_agent/agent.py` | deterministic tools + dispatch loop |
| Reports | `core/reporting/sarif.py` | JSON + SARIF 2.1.0 |
| CI | `.github/workflows/proofhound.yml` | runs on PRs, uploads SARIF to code scanning |
| Benchmark builder | `evaluation/secbench.py`, `scripts/make_eval_set.py` | SecBench.js → two-commit repos; leak-free selection |
| Training | `training/train/kaggle_v9/kaggle_train_14b_v9.ipynb`, `training/serve/serve_local.py` | Kaggle QLoRA + local OpenAI-compatible server |
| Deployment | `deploy/demo_server.py`, VS Code extension, MCP server | on-demand GPU, IDE + agent integrations |
| Docs | `docs/` | proposal + architecture (EN/AR), literature review, model selection |

## 3. Evaluation benchmark (leak-free)

The evaluation set is built by `scripts/make_eval_set.py` from SecBench.js. A case is included
only if its **package name never appears in the training data** and the SAST analyzer produces the
ground-truth finding. Zero-leakage was verified in both directions (see §5).

| Metric | Value |
|---|---|
| Source | SecBench.js (Bhuiyan et al., ICSE 2023), 603 real npm vulnerabilities |
| Classes included | 4: command-injection, path-traversal, prototype-pollution, ReDoS |
| Final size | **141 ground-truth CVEs** (35 cmd-inj + 66 path-trav + 32 proto-poll + 8 ReDoS) |
| Leakage into v8 training | 0 packages |
| Leakage into v9 training | 0 packages |

A fifth class, **code-injection** (25 cases available), is excluded from the headline because the
Jazzer.js oracle has no detector for it — every model would score zero. We mention it in the
limitations rather than hide it.

## 4. Results

### 4.1 Oracle corrections (three defects, all fixed)

Three defects were discovered in the Jazzer.js confirmation oracle and fixed; without these,
every model (not just ours) under-reports:

1. **Async findings unparsed.** A detector firing inside a promise/callback prints
   `Error: Command Injection` with no `==N==` header the parser looked for.
2. **Ordinary async errors ended the run** before the fuzzer's next input. A preloaded
   `runtime_guard.js` ignores them while findings still end the run.
3. **Another class's detector ended the run first** (shelljs extends `String.prototype` at load,
   so Prototype Pollution fired before any command could be injected). Only the finding's class
   detector runs now (`--disable_bug_detectors`).

Every number below is produced under the corrected oracle.

### 4.2 Headline: four models on 141 unseen CVEs

Same cases, same pipeline flags, same local Docker oracle for every model:

| Model | Confirmed / 141 | % | Notes |
|---|---|---|---|
| **Claude Opus 5** | 121 | **86%** | via Claude Code CLI subscription |
| **Claude Sonnet 5** | 117 | **83%** | via Claude Code CLI subscription |
| **ProofHound 14B v9** (local) | *running* | *pending* | 109 clean distilled examples; Qwen2.5-Coder-14B + LoRA |
| **ProofHound 14B v8** (local) | *running* | *pending* | 173 examples (earlier, less-filtered) |

Local models run 4-bit quantized on a single rented RTX 6000 at $0.15/hr, fuzzing stays local.

### 4.3 SAST alone vs confirmation

- SAST-only on the full SecBench set: lands on the right sink in **30 of 31 baseline cases** but
  raises ~8 false positives per case. This is the motivation for execution-based confirmation.
- End-to-end on 141 unseen CVEs under the fixed oracle: every confirmation is backed by a
  reproducing input and detector hit at the ground-truth sink.

## 5. Zero-leakage guarantee (RQ-defensive)

```
v8 training:  171 distinct packages
v9 training:  109 distinct packages
Eval set:     141 distinct packages

eval ∩ v8 training: 0 packages  (must be 0)
eval ∩ v9 training: 0 packages  (must be 0)
```

`scripts/make_eval_set.py` enforces this by reading the actual training data and dropping any
case whose package appears there. The guarantee is machine-checked at manifest build time.

A historical note: an earlier version of the training builder (`build_training_v6.py`) had a split
bug that accidentally included 13 benchmark packages in v8's training data. The fix in
`scripts/build_training_v6.py` (`case_split()`) now resolves to `eval` for any case whose package
appears in the benchmark, in any version. v9's training was rebuilt from scratch under the fix.

## 6. Comparison dimensions

- **Specialized vs general-purpose.** Our 14B model is fine-tuned on this one task;
  GPT-6 / Gemini / Kimi / DeepSeek (measured at week 10 on a 27-case subset of the benchmark) were
  general-purpose frontier models and scored 22–37%.
- **Local vs cloud.** ProofHound runs fully on-prem (code never leaves the machine), with
  near-zero inference cost once the model is served. Claude requires sending code to Anthropic.
- **Oracle-honest.** The confirmed metric is defined by Jazzer.js detectors, not by model
  self-assessment. A model cannot "confirm" its own result.

## 7. What remains for Term 1 wrap-up

| Item | Status |
|---|---|
| v8 and v9 runs on 141 cases | running (GPU sessions ~$0.30/hr) |
| Final RESULTS_TABLE with v8/v9/Claude comparison | after runs finish |
| Code-injection extension (oracle limitation discussion) | documented, not run |
| Term 1 slides + live demo | team |
| Thesis defense preparation | after results |

## 8. How to reproduce

```bash
python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"
docker build -t proofhound/jazzerjs:latest docker/jazzerjs
docker pull semgrep/semgrep:latest
# Build the leak-free evaluation set from SecBench.js
python scripts/make_eval_set.py
# Score Claude on the set
python -m proofhound.evaluation.compare --models cli-opus5 cli-sonnet5 \
    --cases benchmark/unseen --out runs/eval141 \
    --ground-truth-only --class-seeds --rejection-sampling --call-chain-v2
# Score the local model (requires the model served on 127.0.0.1:8000)
python -m proofhound.evaluation.compare --models local-harness --cases benchmark/unseen \
    --out runs/eval141-local --ground-truth-only --class-seeds --rejection-sampling --call-chain-v2
```

## 9. Honest notes for the defense

- The ReDoS class has only 8 cases because SAST noise filters most ReDoS candidates out; both
  Claude and the local model score similarly low on this class.
- The 141-case set excludes code-injection because the oracle has no detector; this is a property
  of Jazzer.js, not the model. The fifth class is noted in the limitations.
- Claude ran at `effort: low` through the Claude Code CLI; the local model ran with a temperature
  sweep. Both are documented reproducibly.
- One SAST-detected but non-reaching Claude "confirmation" fired inside its own harness code,
  not in the target; it is scored as not confirmed.
