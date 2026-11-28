# ProofHound — Base-Model Selection (Term 1, T1-A deliverable)

Choosing the open code base model our harness-generation agent is fine-tuned from with QLoRA.
The cascade uses **one** base model shared by all agents, each with its own LoRA adapter, to
keep training cheap.

## Requirements

- **Open weights**, permissive license (we redistribute adapters).
- Must QLoRA-fine-tune on **Kaggle free-tier GPUs** (2× Tesla T4, 30 GB VRAM effective).
- Must run inference on a **single mid-range cloud GPU** (Q RTX 6000 / RTX 3090, 24 GB,
  4-bit-quantized).
- Strong at **code**, especially JavaScript/TypeScript.
- Good **fill-in-the-middle / instruction** behaviour for harness generation.

## Candidates

| Model | Sizes | License | Notes |
|---|---|---|---|
| **Qwen2.5-Coder** | 0.5 / 1.5 / 3 / 7 / 14 / 32B | Apache-2.0 (coder line) | Leads open coding benchmarks in its size tiers; 14B-Instruct Apache-2.0; strong HumanEval. **Chosen.** |
| DeepSeek-Coder (V1 6.7B; V2-Lite) | 1.3 / 6.7B; V2-Lite 16B-MoE | permissive | V2 is 236B MoE — out of range; V2-Lite (~16B MoE) is heavier than our budget. V1 6.7B is a fallback. |
| StarCoder2 | 3 / 7 / 15B | BigCode OpenRAIL-M | Trained on The Stack v2; little recent head-to-head benchmark data. Secondary. |
| CodeLlama | 7 / 13 / 34B | Llama community | Older; generally behind Qwen2.5-Coder on code. Baseline only. |

## Decision and progression

Our progression — picked by measured confirmed-rate on real SecBench.js vulnerabilities, not by
public benchmark scores:

| Version | Base | Why |
|---|---|---|
| Early pilots | Qwen2.5-Coder-1.5B / 3B | Faster QLoRA iterations; established the training-and-serving pipeline. |
| Mid-term | Qwen2.5-Coder-7B | Fit a single free-tier Kaggle T4 (16 GB). |
| **Final** | **Qwen2.5-Coder-14B-Instruct** | Needs 2× T4 for training and ~11 GB on a quantized 24 GB GPU for inference; the measured step-up over 7B is significant on reach + confirmed rates. |

The 14B is the model reported in all headline results (v8: 70%, v9: 62% on 141 unseen CVEs).

## QLoRA settings

Final settings used for the 14B v8 and v9 adapters (Kaggle 2× T4, `training/train/kaggle_v9/`):

- 4-bit NF4 quantization, double quant, fp16 compute (bitsandbytes).
- LoRA rank 16, `alpha = 32`, dropout 0.05, `target_modules = q_proj k_proj v_proj o_proj`.
- 3 epochs, batch size 1 with gradient accumulation 8, lr 2e-4, max length 2048.
- Base checkpoint: `unsloth/Qwen2.5-Coder-14B-Instruct-bnb-4bit` (pre-quantized to save memory).

## Caveat and how we validated

We did **not** pick by public benchmark scores. The adapter was evaluated on a leak-free subset
of SecBench.js (141 cases from packages absent from the training data) and compared head-to-head
with Claude 5 (Sonnet and Opus) under identical oracle and fuzzing conditions. See
`runs/RESULTS_TABLE.md` for the full comparison.
