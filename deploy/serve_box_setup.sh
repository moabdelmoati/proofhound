#!/bin/bash
# One-shot setup for serving the ProofHound harness model on a fresh vast.ai GPU box.
# Run this ON the box (after the adapter has been copied to /root/adapter).
#
#   bash serve_box_setup.sh
#
# It clones the repo, installs the serving deps, fixes a tokenizer incompatibility,
# and starts serve_local.py in a detached tmux session named "serve" on port 8000.
# Tail /root/serve.log and wait for "model ready" before opening the SSH tunnel.
set -e

REPO_URL="https://github.com/moabdelmoati/proofhound.git"
BRANCH="distill/v4-cloud"
BASE="unsloth/Qwen2.5-Coder-14B-Instruct-bnb-4bit"
ADAPTER="/root/adapter"

echo "[1/5] cloning repo ($BRANCH)..."
cd /root
[ -d proofhound ] || git clone -q --depth 1 -b "$BRANCH" "$REPO_URL"
cd /root/proofhound

echo "[2/5] installing serving deps..."
pip install -q "transformers==4.47.1" peft bitsandbytes accelerate pydantic protobuf sentencepiece \
  kaggle tree-sitter tree-sitter-javascript tree-sitter-typescript tree-sitter-python 2>&1 | tail -1 || true
pip install -q -e . --no-deps 2>&1 | tail -1 || true

echo "[2b/5] fetching the adapter from Kaggle (box has fast, stable internet)..."
if [ ! -f /root/adapter/adapter_model.safetensors ]; then
  mkdir -p /root/.kaggle && cp /root/kaggle.json /root/.kaggle/kaggle.json 2>/dev/null || true
  chmod 600 /root/.kaggle/kaggle.json 2>/dev/null || true
  rm -rf /root/adapter_dl && mkdir -p /root/adapter_dl
  kaggle kernels output ebbrewqvqv/proofhound-harness-14b-v5 -p /root/adapter_dl 2>&1 | tail -2
  mkdir -p /root/adapter
  # flatten: the adapter files may sit in a nested folder
  find /root/adapter_dl -name adapter_config.json -printf '%h\n' | head -1 | while read d; do
    cp "$d"/* /root/adapter/ 2>/dev/null || true
  done
fi
ls -la /root/adapter/adapter_model.safetensors 2>/dev/null || { echo "ADAPTER MISSING"; exit 1; }

echo "[3/5] fixing adapter tokenizer_config (transformers rejects list extra_special_tokens)..."
python - <<'PY'
import json, pathlib
p = pathlib.Path("/root/adapter/tokenizer_config.json")
if p.exists():
    d = json.loads(p.read_text())
    if isinstance(d.get("extra_special_tokens"), list):
        d.pop("extra_special_tokens"); p.write_text(json.dumps(d)); print("  fixed")
    else:
        print("  ok")
PY

echo "[4/5] starting serve in tmux session 'serve'..."
cat > /root/run_serve.sh <<EOF
#!/bin/bash
cd /root/proofhound
export PYTHONPATH=/root/proofhound/src
export HF_HUB_ENABLE_HF_TRANSFER=0
exec python training/serve/serve_local.py \\
  --adapter $ADAPTER --base $BASE --device cuda --load-4bit --port 8000 ${PROMPT_BUDGET:+--prompt-budget $PROMPT_BUDGET}
EOF
chmod +x /root/run_serve.sh
tmux kill-session -t serve 2>/dev/null || true
tmux new-session -d -s serve 'bash /root/run_serve.sh > /root/serve.log 2>&1'

echo "[5/5] launched. The base model (~10GB) downloads on first load."
echo "  Watch:  tail -f /root/serve.log   (wait for: model ready)"
echo "  Check:  curl http://127.0.0.1:8000/v1/models"
