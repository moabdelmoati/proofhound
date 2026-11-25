# Phase 1 + 2 GPU evaluation — entry points, prompt budget, sampling + repair

Measures the changes on branch `fix/phase0-oracle` that need the model to run. Phase 0 (oracle fix)
was measured without a GPU by replaying recorded harnesses: v8 17 → 21/27, Claude 5 unchanged
(22/21 per run) — see `runs/RESULTS_TABLE.md` section 0. The remaining v8 gap cases are
**alfred-workflow-nodejs, codecov** (wrong entry point; Phase 1 targets them) and **api-proxy**;
aaptjs, buns and dns-sync fail for every model.

## What each flag changes

| Flag / option | Phase | Changes | Expected to help |
|---|---|---|---|
| `sandbox.runtime_guard: true` (config default now) | 0 | oracle only | already measured |
| `--entry-points` | 1 | prompt: verified access path to the sink function | alfred, codecov |
| `serve_local.py --prompt-budget 6144` | 1 | server: stop cutting long prompts (trained budget 1826) | codecov, alfred, buns |
| `--repair-after 2` | 2 | attempts 3-5 repair the best harness with feedback | reach failures |

v8 never saw a repair prompt in training (0/173 examples), so `--repair-after` may help less for
v8 than for Claude — that is a result worth reporting either way.

## Before renting (do these first, all local)

1. Docker Desktop running; `docker images proofhound/jazzerjs` present. The entry-point probe and
   all fuzzing run **locally**; only the model is on the GPU.
2. The box must serve code from this branch (`chat_format.fit_user_prompt` and `--prompt-budget`
   live there): `deploy/serve_box_setup.sh` clones `BRANCH="distill/v4-cloud"`. Either push this
   branch and set `BRANCH`, or copy `training/serve/serve_local.py` and
   `src/proofhound/core/harness/chat_format.py` (+ `agent.py`, which it imports) onto the box after
   cloning. Pushing is the user's call.
3. Adapter: `models/harness-adapter-14b-v8/` (drop `extra_special_tokens` from its
   `tokenizer_config.json` on the box — the setup script does this).

## Runs (one box session; ~80 min per run at ~5 tok/s, so ~4 h ≈ $1 at $0.25/h)

All runs share: `--models local-harness --cases benchmark/cases --ground-truth-only --class-seeds
--rejection-sampling --call-chain-v2 --progress-every 1`.

| Run | Server | Extra flags | Output |
|---|---|---|---|
| R1 | default budget (1826) | `--entry-points` | `runs/gt-v8-p1-ep` |
| R2 | restart with `PROMPT_BUDGET=6144` | `--entry-points` | `runs/gt-v8-p1-ep-6k` |
| R3 | whichever of R1/R2 is better | `--entry-points --repair-after 2` | `runs/gt-v8-p2-repair` |

```
.venv/Scripts/python.exe -m proofhound.evaluation.compare --models local-harness \
    --cases benchmark/cases --ground-truth-only --class-seeds --rejection-sampling \
    --call-chain-v2 --progress-every 1 --entry-points --out runs/gt-v8-p1-ep
```

If time is short, run R1/R2 on the 6 informative cases only (alfred, codecov, api-proxy, buns,
dns-sync, aaptjs) by pointing `--cases` at a folder with just those; the other 21 already confirm.

**Destroy the box when the last run ends** (`scripts/vast_ctl.py destroy <id>`, then `show` to
confirm nothing is left). Kill the SSH tunnel.

## Fairness re-runs (no GPU)

Phase 1/2 change the prompt, so the comparison is only like-for-like if the other models get the
same flags. Claude Sonnet 5 via the CLI (`cli-sonnet5`, subscription usage) and the apinex free
models (`apinex-gpt6` etc.) with the final flag set:

```
.venv/Scripts/python.exe -m proofhound.evaluation.compare --models cli-sonnet5 \
    --cases benchmark/cases --ground-truth-only --class-seeds --rejection-sampling \
    --call-chain-v2 --entry-points [--repair-after 2] --out runs/gt-cli-sonnet5-p12
```

Report each change as its own row (ablation): oracle fix, + entry points, + prompt budget,
+ repair. One case = 3.7 pp; Claude varied ±1 case between identical runs.
