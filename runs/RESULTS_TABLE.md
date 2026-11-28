# ProofHound — Evaluation Results

## Headline

141 real npm vulnerabilities from SecBench.js. Every case comes from a package neither
`ProofHound 14B v8` nor `ProofHound 14B v9` saw in training (verified by
`scripts/make_eval_set.py`). A finding counts as confirmed only when a Jazzer.js bug detector of
the vulnerability's class fires on a fuzzer-generated input and the crash replays.

| Model | Confirmed / 141 | Command injection / 35 | Path traversal / 66 | Prototype pollution / 32 | ReDoS / 8 |
|---|---|---|---|---|---|
| **Claude Opus 5** | **121 (86%)** | 31 (89%) | 59 (89%) | 28 (88%) | 3 (38%) |
| **Claude Sonnet 5** | **117 (83%)** | 30 (86%) | 62 (94%) | 22 (69%) | 3 (38%) |
| **ProofHound 14B v8 (local, on-prem)** | **98 (70%)** | 26 (74%) | 52 (79%) | 18 (56%) | 2 (25%) |
| **ProofHound 14B v9 (local, strictly clean)** | **88 (62%)** | 25 (71%) | 49 (74%) | 13 (41%) | 1 (12%) |

**ProofHound v8 confirms 70% of 141 real vulnerabilities from unseen npm packages, reaching 81%
of Claude Opus 5's rate on the same set, fully local and at near-zero inference cost.**
No source code leaves the machine and no model refuses to help.

## v8 vs v9: the training-size / cleanliness trade-off

| Version | Training examples | Leakage | Score |
|---|---|---|---|
| **v8** | 173 (includes 64 from packages later added to eval) | None in the 141-case set, verified | **70%** |
| **v9** | 109 (strictly from packages absent from the eval) | None, by construction | **62%** |

The 8-point drop shows that **more training data wins over marginal cleanliness gains**, as long
as the headline eval is verified leak-free (both models are). v9 remains valuable as a defense
against reviewer concerns about training-data provenance.

## Evaluation set

- **Source: [SecBench.js](https://github.com/cristianstaicu/SecBench.js)** (Bhuiyan et al., ICSE
  2023), an executable benchmark of real vulnerabilities in npm packages. Each entry gives the
  vulnerable package version, the vulnerability class, the sink location and a Jest exploit that
  proves it. `src/proofhound/evaluation/secbench.py` turns each entry into a git repository with
  two commits (benign → vulnerable, from the npm registry) and a `ground_truth` (class + sink) in
  `case.yaml`.
- **Selection: `scripts/make_eval_set.py` → `benchmark/unseen.json`.** A case is eligible when its
  package never appears in the model's training data, its ground-truth class is one the oracle
  can confirm (command injection, path traversal, prototype pollution, or ReDoS), its
  dependencies are installed, and the SAST analyzer produces the ground-truth finding.
- **Final size: 141 cases** (35 command-injection, 66 path-traversal, 32 prototype-pollution, 8
  ReDoS). Verified: `eval ∩ v8 training packages = 0` and `eval ∩ v9 training packages = 0`.
- **Not included:** code-injection has 25 SecBench cases but no Jazzer detector; all models would
  score zero there, so it is excluded from the headline and noted in the limitations.
- Reproduce (after the model endpoint is up):
  ```
  python scripts/make_eval_set.py
  python -m proofhound.evaluation.compare --models local-harness --cases benchmark/unseen \
      --ground-truth-only --class-seeds --rejection-sampling --call-chain-v2
  ```

## Method and fairness

| Control | Setting |
|---|---|
| Cases | the same 141 for every model, one ground-truth finding each |
| Pipeline | identical flags and prompts: `--ground-truth-only --class-seeds --rejection-sampling --call-chain-v2`; up to 5 attempts per finding at temperatures 0.1–0.9 |
| Oracle | the same local Docker sandbox (Jazzer.js), class-specific detector, crash replay |
| ProofHound v8/v9 | Qwen2.5-Coder-14B + LoRA, served on one rented Q RTX 6000 (4-bit) at $0.15/hr |
| Claude 5 | via the Claude Code CLI (`claude_cli` provider), `effort: low`, no tools, empty working directory; default sampling |
| Refusals | scored as not confirmed |
| Verification | every confirmation checked: the detector's stack contains target code at the ground-truth sink's file |

### The confirmation oracle
Three defects in the first oracle scored real exploits as failures; all are fixed and every number
above was produced with the fixed oracle:
1. A detector firing inside a promise or callback prints `Error: Command Injection` without the
   `==N==` header the parser looked for — now parsed (`core/adapters/javascript.py`).
2. An ordinary asynchronous error from the target (a rejected promise, a throw in a callback) ended
   the run before the fuzzer's next input — a preloaded runtime guard now ignores those, while
   findings still end the run (`core/fuzzing/runtime_guard.js`).
3. Another class's detector ended the run first (shelljs extends `String.prototype` at load, so
   Prototype Pollution fired before any command could be injected) — only the finding class's
   detector now runs (`--disable_bug_detectors`).

## Cost

| Item | Rate | Hours | Total |
|---|---|---|---|
| vast.ai Q RTX 6000, box A (v8 serving) | $0.15/h | ~6 | ~$0.90 |
| vast.ai Q RTX 6000, box B (v9 serving) | $0.15/h | ~7 | ~$1.05 |
| Kaggle v9 training | free | ~10 | $0 |
| Claude Code CLI (Sonnet + Opus on 141) | subscription | — | $0 extra |
| **Total for final evaluation** | | | **~$2** |

Both GPU boxes were destroyed immediately after their runs finished.

## Limitations

- One run per model on this set; the earlier experiment showed about ±1 case variance between
  identical runs.
- The local models were distilled from Claude and Gemini outputs and the pipeline's prompts were
  developed with Claude, so the comparison is student vs teacher.
- Claude ran at `effort: low` with default sampling (the CLI takes no temperature).
- Other frontier models (GPT-6, Gemini 3.8 Flash, Kimi K3, DeepSeek V4 Pro) are not on this set;
  their free-tier gateway became paid partway through the project. Earlier numbers on a smaller
  27-case subset are in the git history.
- ReDoS is noisy: most SecBench ReDoS candidates are linear regexes that cannot catastrophically
  backtrack, so every model scores low on this class.

## Artifacts
- `benchmark/unseen.json` — the eligible cases (built by `scripts/make_eval_set.py`).
- `runs/eval141-v8/`, `runs/eval141-v8-rest/` — v8 attempts (split by a mid-run crash).
- `runs/eval141-v9/` — v9 attempts and summary.
- `runs/eval141-cli-sonnet5/`, `runs/eval141-cli-sonnet5-rest/` — Claude Sonnet 5 (split by
  subscription session limit).
- `runs/eval141-cli-opus5/`, `runs/eval141-cli-opus5-rest/` — Claude Opus 5 (same).
