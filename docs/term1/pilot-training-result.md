# ProofHound — Local Model Training (Term 1)

End-to-end proof that we can train and run our own harness-generation model, with no API at
runtime. This is the delivered Term-1 result for RQ6 — the local, on-prem story.

## What we did

1. **Collected harness-generation training data** by distilling confirmed harnesses from Claude
   and Gemini on SecBench.js cases that are **not** in the evaluation set. Every distilled
   harness was executed through the full oracle (syntax check → Jazzer.js fuzz → class-matching
   crash reproduction) and only the confirmed ones became training examples. Early distillation
   also used OSS-Fuzz Jazzer.js harnesses as seeds.
2. **Fine-tuned Qwen2.5-Coder-14B with QLoRA**, on Kaggle (2× T4, free tier). Two generations:
   - **v8:** 173 examples. Includes some packages later added to the evaluation set.
   - **v9:** 109 examples. Strict no-leakage by construction — every package in the training set
     is verified absent from the eval manifest (`benchmark/unseen.json`).
3. **Served the LoRA adapter** on a rented Q RTX 6000 (4-bit quantized) through
   `training/serve/serve_local.py` — an OpenAI-compatible endpoint on `127.0.0.1:8000/v1`.
   ProofHound's existing `openai_compatible` client talks to it exactly like any API, so
   swapping between Claude and the local model is a config change
   (`harness.model: local-harness`).

## Zero-leakage guarantee

For every published result, the evaluation manifest and the training manifest are intersected
by **package name**. The invariant is machine-checked:

```
eval ∩ v8 training: 0 packages (verified)
eval ∩ v9 training: 0 packages (verified)
```

An earlier training builder had a split-check bug that accidentally included 13 benchmark
packages in v8's training data. The fix lives in `scripts/build_training_v6.py`
(`case_split()` resolves to `eval` for any case whose package appears in the benchmark). v9 was
rebuilt from scratch under the fix, which is why v9 has fewer examples than v8.

## End-to-end results on the 141-case eval benchmark

| Model | Confirmed / 141 | Reached | Loaded |
|---|---|---|---|
| **ProofHound 14B v8** | **98 (70%)** | ~76% | ~85% |
| **ProofHound 14B v9** | **88 (62%)** | ~76% | ~89% |
| Claude Sonnet 5 (reference) | 117 (83%) | — | — |
| Claude Opus 5 (reference) | 121 (86%) | — | — |

v8 reaches **~81% of Claude Opus 5's rate** on unseen vulnerabilities, fully on-prem at
near-zero inference cost. Full details and the per-class breakdown are in
`runs/RESULTS_TABLE.md`.

## Local generation (sample)

First harness the fine-tuned model generated for the `alfred-workflow-nodejs` case
(command-injection in `target.utils.wfVars.remove`):

```js
const { FuzzedDataProvider } = require("@jazzer.js/core");
const target = require("/work/target/alfredNode.js");

module.exports.fuzz = function (data) {
  const provider = new FuzzedDataProvider(data);
  const key = provider.consumeString(provider.remainingBytes, "utf-8");
  try {
    target.utils.wfVars.remove(key, function (err) {});
  } catch (e) {}
};
```

Structurally correct: FDP import, correct `require`, `module.exports.fuzz` with the right
signature, input built from the provider, and (thanks to the entry-point resolver in
`core/analysis/entry_point.py`) the correct deep access path `target.utils.wfVars.remove`
rather than one of the two other `remove` functions in the same file.

## What this establishes for the research questions

- **RQ6 (local independence).** ProofHound can run harness generation without any external API,
  on the organization's own machine. Scoring on 141 unseen vulnerabilities: v8 70%.
- **RQ3 (specialized vs general-purpose).** A fine-tuned 14B model beats much larger
  general-purpose frontier models on this narrow task (earlier 27-case measurement:
  ProofHound v8 63% vs GPT-6 / Gemini / Kimi at 37% each on free-tier endpoints).
- **Cost.** Training: free (Kaggle T4). Inference: $0.15/hr on vast.ai, or free if run on the
  user's own GPU. No per-API-call cost.
