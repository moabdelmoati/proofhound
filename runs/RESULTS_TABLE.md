# ProofHound — Final Results

## Headline: 62 vulnerabilities the local model never saw in training

The evaluation set is every ground-truth vulnerability whose package is **not** in the v8
training data: the 14 clean cases of `benchmark/cases` plus the 48-case held-out set
(`benchmark/heldout.json`). Fresh runs, corrected oracle, same pipeline for every model
(`--ground-truth-only --class-seeds --rejection-sampling --call-chain-v2`), v8 served locally at
its trained prompt budget. Every confirmation was checked to fire in target code.

| Model | Confirmed / 62 | Command injection / 32 | Path traversal / 30 |
|---|---|---|---|
| **ProofHound 14B v8 (local, on-prem)** | **42 (68%)** | **23 (72%)** | **19 (63%)** |
| Claude Sonnet 5 | 54 (87%) | 27 (84%) | 27 (90%) |
| Claude Opus 5 | 52 (84%), 2 refusals | 26 (81%) | 26 (87%) |

**v8 reaches ~80% of Claude 5's result (42 vs 53 mean) on vulnerabilities it never saw, fully
local.** On command injection it is close (23 vs 26–27); the gap is path traversal (19 vs 26–27),
mostly HTTP-server-style request handlers. The other frontier models (GPT-6, Gemini, Kimi,
DeepSeek) were not run on the held-out set (their gateway became paid), so they are not in this
table. The original 27-case benchmark is kept below for the record only: 13 of its cases were in
the training data (see the next section).

## Reproduction, leakage check and held-out benchmark (2026-11-27)

All runs below are **fresh** (new model calls, not replays) under the corrected oracle, original
pipeline flags (`--ground-truth-only --class-seeds --rejection-sampling --call-chain-v2`), v8
served at its trained prompt budget (1826). Every confirmation was checked: the detector's stack
contains target code (and, on the held-out set, the ground-truth sink's file).

**Leakage found.** 13 of the 27 benchmark ground-truth cases were in v8's training data
(`training/data/harness_train_v6.jsonl`); 9 of them are the exact evaluated finding. Cause: the
training builder read `training/cases/<case>/case.yaml` (`split: train`) before the benchmark's copy
(`split: eval`); fixed in `scripts/build_training_v6.py`. So the benchmark is reported in two parts,
and a separate held-out set was built (`scripts/make_heldout.py`, `benchmark/heldout.json`): 48
cases whose **package** appears in neither the training data nor the benchmark (20
command-injection, 28 path-traversal).

| Model | Benchmark, all 27 (fresh) | Benchmark, 14 clean | **Held-out, 48 unseen** | **All unseen (14 + 48 = 62)** |
|---|---|---|---|---|
| **ProofHound 14B v8 (local)** | 23 (85%) | 12 | **30 (62%)** | **42 (68%)** |
| Claude Sonnet 5 | 24 (89%) | 12 | **42 (88%)** | **54 (87%)** |
| Claude Opus 5 | 24 (89%), 1 refusal | 12 | **40 (83%)**, 1 refusal | **52 (84%)** |

- The fresh benchmark runs reproduce the replayed scores (v8 23, Sonnet 24/23, Opus 23/23) within
  ±1 case.
- **On packages it never saw, v8 confirms 68% vs Claude 5's 84–87% — about 80% of Claude's
  result.** The parity on the original benchmark (23 vs 23.5) does not fully generalize; on its 14
  clean cases it does hold (12 vs 12), but that sample is small.
- Held-out by class: command injection v8 13/20, Sonnet 17, Opus 16; path traversal v8 17/28,
  Sonnet 26, Opus 24 — the gap is mostly path traversal (HTTP-server style handlers).
- v8's 18 held-out failures: 7 loaded but never reached the sink (wrong entry or missing stubs),
  6 never loaded, 5 reached without confirming; prompt truncation touched only 3 of them.
- Sonnet's hangersteak "confirmation" was the harness itself calling `path.join` with
  `../../jaz_zer`, so the detector fired in harness code — scored here as **not** confirmed
  (Sonnet's summary says 43). No other confirmation in these runs lacks target code in its stack.
- Artifacts: `runs/gt-v8-r2`, `runs/gt-cli-{sonnet5,opus5}-r3`, `runs/heldout-{v8,cli-sonnet5,cli-opus5}`.

## Final (2026-11-26) — every run re-scored under the corrected oracle

The confirmation oracle had three defects that scored real exploits as failures, for every model.
All are fixed, and every recorded harness of every run was replayed under the fixed oracle with
`scripts/rescore_harnesses.py` (no model calls; harnesses byte-identical to the original runs).
Artifacts: `runs/rescore-oracle2/`.

1. **Async findings were not parsed** — a detector firing inside a promise/callback prints
   `Error: Command Injection` with no `==N==` header (section 0).
2. **Ordinary async target errors ended the run** before the fuzzer's next input — fixed by the
   preloaded runtime guard (section 0).
3. **Another class's detector ended the run first.** shelljs extends `String.prototype` at load,
   so Prototype Pollution fired before any command could be injected (aaptjs, buns, dns-sync —
   every model); on eslint-fixer `path.normalize` tripped Path Traversal before `exec`. Fuzz,
   replay and coverage now run only the finding class's detector (`--disable_bug_detectors`).

### Same pipeline as the original runs (`--ground-truth-only --class-seeds --rejection-sampling --call-chain-v2`)

| Model | Confirmed (corrected oracle) | As originally scored |
|---|---|---|
| **ProofHound 14B v8 (ours, local)** | **23/27 = 85%** | 17/27 = 63% |
| Claude Sonnet 5 (run 1 / run 2) | 24 / 23 → **87% mean** | 22 / 21 |
| Claude Opus 5 (run 1 / run 2) | 23 / 23 → **85%** (refusals scored as failures) | 22 / 21 |
| GPT-6 | 14/27 = 52% | 10/27 = 37% |
| Gemini 3.8 Flash | 12/27 = 44% | 10/27 = 37% |
| Kimi K3 | 12/27 = 44% | 10/27 = 37% |
| DeepSeek V4 Pro | 10/27 = 37% | 6/27 = 22% |

**ProofHound v8 23 vs Claude 5 mean 23.25 — parity, within Claude's own run-to-run variance (±1).**
GPT-6 (the best non-Claude frontier model) confirms 14: ours is ~1.6x.

### Phase 0–2 pipeline (`+ --entry-points --repair-after 2`)

| Model | Confirmed (corrected oracle) |
|---|---|
| **ProofHound 14B v8** (prompt budget 4096) | **23/27 = 85%** |
| Claude Sonnet 5 | 26/27 = 96% |
| Claude Opus 5 | 24/27 = 89% (2 refusals scored as failures) |
| Claude Sonnet 5, entry points without repair | 23/27 = 85% |

- The repair loop (attempts 3–5 get the failed harness and its feedback) is what lifts Claude here:
  without it Sonnet scores 23, the same as v8. v8 was never trained on a repair prompt (0 of 173
  training examples) and its repairs mostly return the harness unchanged; the entry point gave it
  alfred-workflow-nodejs, the case its cut-off prompt had made it miss.
- v8's remaining failures in this run: codecov, api-proxy, eslint-fixer, dns-sync. dns-sync cannot
  be confirmed by any model with this oracle (shelljs runs the command in a child Node process
  without Jazzer hooks), so 26 is the ceiling.
- Phase 0–2 numbers for Claude and v8 are replays of the harnesses those runs produced under the
  older oracle; a fresh run's repair feedback could differ slightly. Treat every number as ±1 case.

### Checks behind the numbers
- Gains from defect 3, by run: aaptjs in all 13 runs, buns in 7, eslint-fixer in 2 (GPT-6,
  DeepSeek), curling in 1 (Kimi, recovering its earlier fuzzing-variance loss). **No run lost a
  case.** Hand-checked: aaptjs stack reaches `index.js:18:3` (the ground-truth sink) through
  `list → promistify → shelljs exec`; buns hits `execSync('npm i --save-dev jaz_zer')` at
  `lib/index.js:678:9` (the ground-truth sink).
- Same 27 findings for every model; prompts byte-identical across models within a pipeline;
  Claude via the CLI at `effort: low`; one fuzzing environment (local Docker).

## 0. Update 2026-11-25 — oracle correction, step 1 (superseded by "Final" above)

Two defects in the confirmation oracle scored real exploits as failures, for every model:

1. **Async findings were not parsed.** A Jazzer bug detector that fires inside a promise or
   callback prints `Error: Command Injection` (no `==N==` header) and libFuzzer then reports
   `fuzz target exited`; the parser only read the header form. eslint-fixer's harness (v8) hit
   `exec('npx eslint --fix jaz_zer')` at the ground-truth sink and was scored a probe failure.
2. **Ordinary async errors from the target ended the run.** A rejected promise or a throw inside a
   callback (`driveOrMount is invalid`, `ENOENT index.html`, `exec('')` on an empty seed) happens
   after the fuzz function returns, so no harness can catch it and Node exits before the fuzzer
   tries a second input. A preloaded runtime guard (`src/proofhound/core/fuzzing/runtime_guard.js`)
   now ignores such errors; detector findings still end the run exactly as before.

Every recorded harness of every run was **replayed** under the corrected oracle with
`scripts/rescore_harnesses.py` (same checks as `--rejection-sampling`: syntax, probe, coverage,
5 s inline fuzz, then a 30 s FuzzJob for a reached-but-unconfirmed harness). No model was called,
so prompts and harnesses are byte-identical to the original runs. Artifacts: `runs/rescore-phase0/`.

| Model | Confirmed (as run) | **Confirmed (re-scored)** | Gained | Lost |
|---|---|---|---|---|
| **ProofHound 14B v8 (ours)** | 17/27 = 63% | **21/27 = 78%** | angular-http-server, async-git, eslint-fixer, freespace | — |
| Claude Opus 5 (run 1 / run 2) | 22 / 21 | **22 / 21** (81% / 78%) | — | — |
| Claude Sonnet 5 (run 1 / run 2) | 22 / 21 | **22 / 21** (81% / 78%) | — | — |
| GPT-6 | 10 | **12 = 44%** | ffmpeg-sdk, freespace | — |
| Gemini 3.8 Flash | 10 | **11 = 41%** | ffmpeg-sdk | — |
| Kimi K3 | 10 | **10 = 37%** | ffmpeg-sdk | curling (fuzzing variance) |
| DeepSeek V4 Pro | 6 | **8 = 30%** | ffmpeg-sdk, freespace | — |

- Ours vs Claude (mean of 4 runs, 21.5/27 = 80%): **21 vs 21.5 — within Claude's own run-to-run
  variance (±1)**. The earlier 4–5 case gap was mostly the oracle, not the model.
- Every new confirmation was checked by hand: the detector fired at the case's ground-truth sink
  (freespace `index.js:51`, eslint-fixer `index.js:24`, async-git via `lib/reset/index.js:11`,
  ffmpeg-sdk `index.js:9`) or, for angular-http-server, on the same `fs.stat` call where Claude
  Sonnet 5's harness was confirmed in the original run.
- The one loss (Kimi, curling) is fuzzing variance: the original confirmation came from a 5 s
  inline fuzz that did not hit again; its error path is synchronous and untouched by the guard.
  Treat every number as ±1 case.
- Why ours gained more than Claude: v8 writes `try { target.f(x) } catch {}` around promise-returning
  calls (only 8% of its training harnesses handle promises), so it was hit hardest by defect 2.
  Claude usually writes `.catch(() => {})`.
- Ablation (v8, all 27 replayed with the parser fix but the runtime guard off,
  `runs/rescore-phase0-noguard/`): **17/27 — no gain**. The two fixes only work together: without
  the guard, eslint-fixer is a race between its finding and an ordinary rejection
  (`Command failed: npx eslint --fix ...`) — it confirmed in one of two replays — and freespace,
  angular-http-server, async-git never get past the first rejected input. With the guard but the
  old parser, eslint-fixer's finding (printed in the async form) would still be missed.

## 0b. Claude 5 under the Phase 0–2 pipeline (2026-11-25, superseded by "Final" above)

New pipeline: corrected oracle + runtime guard (Phase 0), verified entry point in the prompt
(`--entry-points`, Phase 1), and sampling with repair after 2 fresh samples (`--repair-after 2`,
Phase 2). Flags: `--ground-truth-only --class-seeds --rejection-sampling --call-chain-v2
--entry-points --repair-after 2`. Same 27 findings, same local Docker oracle. Claude 5 via the
Claude Code CLI at `effort: low`, as before. **v8 has not been run under these flags yet** (needs a
GPU, `briefs/phase12_gpu_eval.md`); until it is, compare v8 only against section 0.

| Model | Section 0 (old prompts, re-scored) | **Phase 0–2 pipeline** | Gained | Lost |
|---|---|---|---|---|
| Claude Sonnet 5 | 22 / 21 | **25/27 = 93%** | api-proxy, buns, connection-tester (+ diskstats vs run 2) | — |
| Claude Opus 5 | 22 / 21 | **22/27 = 81%** (2 safeguard refusals: connection-tester, curljs) | freespace (vs run 1); @vivaxy-here, codecov, command-exists (vs run 2) | curljs, connection-tester — both refused by safeguards this run |
| ProofHound 14B v8 | 21/27 | *pending GPU run* | | |

- Fairness, verified from the attempt logs: the first prompt is byte-identical across Sonnet and
  Opus for every finding both ran (25/25); all 27 prompts carry a verified entry point; the
  finding set equals section 0's (Opus is missing only its 2 refused findings, scored as failures).
- Where the gains came from: all four of Sonnet's newly confirmed cases were confirmed in a
  **repair** attempt (attempts 3–5, which carry the failed harness and its feedback); Opus had one
  repair confirmation (eslint-fixer). No confirmation came only from the follow-up 30 s FuzzJob.
- buns — failed by every model in every earlier run — is now confirmed by Sonnet at the ground-truth
  sink (`lib/index.js:678`, `execSync('npm i --save-dev jaz_zer')`), through the entry point
  `target.install` that the regex-based call chain could not find. api-proxy was confirmed on
  `path.join` in `lib/static.js:10`, the same location as Opus's confirmation in the original run.
- Still failed by both: aaptjs (now reached by both — the runtime guard removed its EROFS load
  failure — but not confirmed) and dns-sync: shelljs's synchronous `exec` writes the command into a
  temp script and runs `node <script>` (`node_modules/shelljs/src/exec.js:45-62`), so the real
  `child_process.exec(cmd)` happens in a child Node process without Jazzer's hooks; the fuzzed
  process only ever calls exec with `node /tmp/...`. No model can confirm it with this oracle.
- Ablation (Sonnet 5, `runs/gt-cli-sonnet5-p1-ep/`): entry points **without** repair → **21/27**,
  the same as section 0 (22 / 21); entry points **with** repair → 25/27. For Claude the whole gain
  is the repair loop: it already finds the right entry point from the full module source. The
  entry point targets the failure mode Claude does not have — v8's prompts were cut to 1826 tokens,
  which is why it called `alfred.storage.remove` and `codecov(input)` — so its effect has to be
  measured on v8 itself.

| Sonnet 5 configuration | Confirmed |
|---|---|
| Section 0 (corrected oracle, old prompts) | 22 / 21 |
| + verified entry points | 21 |
| + verified entry points + repair after 2 | **25** |

## 1. Headline (as originally run, 2026-10-31 / 2026-11-21): local fine-tuned model vs frontier models (ground-truth CVEs)

All models evaluated on the **same 27 benchmark ground-truth vulnerabilities**, under
**identical conditions** (same prompt, same Docker fuzzing environment, same flags:
`--ground-truth-only --class-seeds --rejection-sampling --call-chain-v2`, same temperature
sweep [0.1, 0.3, 0.5, 0.7, 0.9]). Verified prompt byte-identical across runs; finding sets
identical (diff=0).

| Model | Confirmed | Reached | Loaded | Type |
|---|---|---|---|---|
| Claude Opus 5 | 22, 21 /27 → **80%** (2 runs) | 81% | 89% | frontier (2–3 of 27 refused by safeguards per run) |
| Claude Sonnet 5 | 22, 21 /27 → **80%** (2 runs) | 89% | 96% | frontier |
| **ProofHound 14B v8 (ours)** | **17/27 = 63%** | 78% | 85% | fine-tuned local (Qwen2.5-Coder-14B + LoRA) |
| GPT-6 | 10/27 = 37% | 56% | 67% | frontier |
| Gemini 3.8 Flash | 10/27 = 37% | 44% | 48% | frontier |
| Kimi K3 | 10/27 = 37% | 56% | 59% | frontier |
| DeepSeek V4 Pro | 6/27 = 22% | 33% | 41% | frontier |
| 7B v4 (our baseline) | 3.7% | 15% | 72% | earlier local model |

> The specialized local 14B model confirms **~1.7x more** vulnerabilities than GPT-6, Gemini,
> Kimi and DeepSeek (63% vs 37%) and reaches **~79% of Claude 5's result** (63% vs 80%) — fully
> on-prem, with no source code leaving the machine, at near-zero inference cost.
>
> Claude Opus 5's safeguards declined real CVEs in both runs — run 1: `buns`, `connection-tester`,
> `freespace`; run 2: `codecov`, `command-exists`. Refusals vary run to run and count as failures.
> A local model has no such refusals.
>
> Run-to-run variance (Claude, 2 runs each): ±1 case. Opus 5 confirmed the same 19 CVEs in both
> runs, Sonnet 5 the same 21. The gap to ours (4–5 cases) is larger than that variance.

## 2. Fairness controls (verified from the run data, not asserted)

| Dimension | Status |
|---|---|
| Number of cases/findings | 27 for every model (identical) |
| Finding set | byte-identical (case, finding_id); diff = 0 |
| Prompt | byte-identical per finding across all models |
| Fuzzing environment | same local Docker (`proofhound/jazzerjs`) |
| Flags | identical for all runs |
| Temperature sweep | [0.1, 0.3, 0.5, 0.7, 0.9] for all |
| max_tokens | ours 1536 vs frontier 16000 — the one difference, and it **favors frontier** (more room to reason), so our win is conservative |
| Reasoning budget | apinex frontier models spent ~14–22 reasoning tokens/attempt; Claude ran at `effort: low` → Opus 5 avg 25, Sonnet 5 avg 0 — comparable |
| Claude-specific | Claude 5 runs via the Claude Code CLI (`claude_cli` provider): no tools, our system prompt, empty working dir (cannot see the benchmark's exploit tests). The CLI takes no `temperature`, so its 5 attempts use default sampling; the logged temperature is nominal. Every reply ended `end_turn` (none truncated). |

### Limitations (state these alongside the headline)

| Limitation | Effect |
|---|---|
| GPT-6, Gemini, Kimi, DeepSeek ran on the **free tier of the apinex.bond gateway** (`free/*` models, reasoning near zero) | they may be weaker than the official APIs, so their 37% / 22% can understate them; the "1.7x" claim holds for those free-tier endpoints |
| **One run** for ours and the apinex models (Claude: 2 runs), 27 findings | one case = 3.7 pp; Claude varied ±1 case between runs; ours vs Claude is 4–5 cases, ours vs GPT-6 is 7 cases |
| Claude ran with **default sampling**, the others with the temperature sweep | small, direction unknown |
| The pipeline's prompts were developed with **Claude as the default model**, and our model was **distilled from Claude + Gemini outputs** | may favor Claude; the comparison is student vs teacher |

## 3. ProofHound v8 — pipeline stages (27 cases)

| Stage | Count | % |
|---|---|---|
| Syntax OK | 27/27 | 100% |
| Loaded | 23/27 | 85% |
| Reached | 21/27 | 78% |
| **Confirmed** | **17/27** | **63%** |
| Errors | 0 | 0% |

By class: command-injection 15/23, path-traversal 2/4.

## 4. The measurement correction (why the number is trustworthy)

| Evaluation target | v8 Confirmed | What it measures |
|---|---|---|
| Full SAST finding set | 6/16 (38%) | includes ~9 false positives (`.split()`, linear regex) |
| **Benchmark ground truth** | **17/27 (63%)** | the real, exploit-verified CVE per case |

The earlier "38% wall" was an artifact of scoring against Semgrep's over-approximate findings.
Scoring against each case's authoritative `ground_truth` (one real CVE per case, each with a
reference exploit test) removes that noise. The benchmark ground truth is 27 command-injection +
4 path-traversal; zero redos / prototype-pollution (those were all SAST false positives).

## 5. Model progression

| Version | Base | Data | Confirmed |
|---|---|---|---|
| 7B v4 | Qwen2.5-Coder-7B | 108 ex (v3 prompts) | 3.7% |
| 14B v6 | Qwen2.5-Coder-14B | 107 ex (clean, pipeline prompts) | 31% (16-finding set) |
| 14B v8 | Qwen2.5-Coder-14B | 173 ex | **63% (ground truth)** |

## Notes
- 27 of 31 benchmark cases evaluated; 4 skipped (ground_truth sink matched no SAST finding) — same
  4 skipped for every model, so the comparison stays like-for-like.
- v8 served on a cloud Q RTX 6000 via SSH tunnel (fuzzing stayed local in Docker), box destroyed
  after. Frontier models served via the apinex.bond gateway (free tier). Serving location affects
  only speed, not output.
- Claude 5 (Opus 5, Sonnet 5) ran 2026-11-21 through the Claude Code subscription after API
  providers stayed blocked by billing. Together they confirm 23 distinct CVEs (Opus-only:
  `api-proxy`; Sonnet-only: `freespace`).
- Artifacts: `runs/groundtruth-final-v8/`, `runs/gt-{deepseek,gpt6,gemini,kimi}/`,
  `runs/gt-cli-{opus5,sonnet5}/` (run 1), `runs/gt-cli-{opus5,sonnet5}-r2/` (run 2).
