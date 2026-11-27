# ProofHound — Evaluation Results

## Headline

62 real npm vulnerabilities from packages the local model **never saw in training**. A finding
counts as confirmed only when a Jazzer.js bug detector of the vulnerability's class fires on a
fuzzer-generated input and the crash replays.

| Model | Confirmed / 62 | Command injection / 32 | Path traversal / 30 |
|---|---|---|---|
| **ProofHound 14B v8 (local, on-prem)** | **42 (68%)** | **23 (72%)** | **19 (63%)** |
| Claude Sonnet 5 | 54 (87%) | 27 (84%) | 27 (90%) |
| Claude Opus 5 | 52 (84%) | 26 (81%) | 26 (87%) |

**The local 14B model confirms ~80% as many vulnerabilities as Claude 5 (42 vs a mean of 53) on
code it never saw, with no source code leaving the machine and no refusals.** On command injection
it is close to Claude (23 vs 26–27); the gap is path traversal (19 vs 26–27), mostly HTTP
request handlers.

## Evaluation set

- **Source: [SecBench.js](https://github.com/cristianstaicu/SecBench.js)** (Bhuiyan et al., ICSE
  2023), an executable benchmark of real vulnerabilities in npm packages. Each entry gives the
  vulnerable package version, the vulnerability class, the sink location and a Jest exploit that
  proves it. `src/proofhound/evaluation/secbench.py` turns each entry into a git repository with
  two commits (benign → vulnerable, from the npm registry) and a `ground_truth` (class + sink) in
  `case.yaml`.
- **Selection: `scripts/make_eval_set.py` → `benchmark/unseen.json`.** A case is eligible when its
  package never appears in the model's training data (`training/data/harness_train_v6.jsonl`), its
  ground-truth class is command injection or path traversal, its dependencies are installed (or it
  has none), and the SAST analyzer produces the ground-truth finding.
- The script yields 101 eligible cases. **The 62 above were evaluated;** the other 39 (36 path
  traversal, 3 command injection — all packages without dependencies) were left out of this round
  by a selection bug since fixed, and have not been run yet.
- Reproduce (after the model endpoint is up):
  ```
  python scripts/make_eval_set.py
  python -m proofhound.evaluation.compare --models local-harness --cases benchmark/unseen \
      --ground-truth-only --class-seeds --rejection-sampling --call-chain-v2
  ```

## Method and fairness

| Control | Setting |
|---|---|
| Cases | the same 62 for every model, one ground-truth finding each |
| Pipeline | identical flags and prompts: `--ground-truth-only --class-seeds --rejection-sampling --call-chain-v2`; up to 5 attempts per finding at temperatures 0.1–0.9 |
| Oracle | the same local Docker sandbox (Jazzer.js), class-specific detector, crash replay |
| ProofHound v8 | Qwen2.5-Coder-14B + LoRA, served on one rented RTX 3090 (4-bit), prompt budget 1826 tokens |
| Claude 5 | via the Claude Code CLI (`claude_cli` provider), `effort: low`, no tools, empty working directory; default sampling |
| Refusals | scored as not confirmed (Opus 5 refused 2 of the 62) |
| Verification | every confirmation checked: the detector's stack contains target code at the ground-truth sink's file. One Sonnet 5 "confirmation" (hangersteak) fired inside its own harness (`path.join` on the fuzz input) and is scored as not confirmed |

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

## Where the local model falls short (its 20 misses)

| Failure | Cases |
|---|---|
| harness loaded but never reached the sink (wrong entry point or missing stubs) | 9 |
| harness never loaded | 6 |
| reached the sink without triggering the detector | 5 |

Prompt truncation (the 1826-token budget) affected 3 of them. 4 cases are missed by all three
models (dns-sync, git-dummy-commit, git-lib, hot-formula-parser); dns-sync cannot be confirmed by
any model with this oracle (shelljs runs the command in a child Node process without Jazzer's hooks).

## Limitations
- One run per model on this set; earlier repeated runs varied by about ±1 case.
- The local model was distilled from Claude and Gemini outputs and the pipeline's prompts were
  developed with Claude, so the comparison is student vs teacher.
- Claude ran at `effort: low` with default sampling (the CLI takes no temperature).
- Other frontier models (GPT-6, Gemini, Kimi, DeepSeek) were not run on this set: their gateway
  became paid.
- 39 eligible cases remain to be run (see "Evaluation set").

## Artifacts
- `benchmark/unseen.json` — the eligible cases (built by `scripts/make_eval_set.py`).
- `runs/eval/<model>/summary.json` — per-finding outcome for the 62; `attempts.jsonl` — every
  prompt, harness and check result.
