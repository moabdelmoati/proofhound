"""The one prompt format shared by training and serving the local harness model.

training/train/train_local.py and training/serve/serve_local.py both render [system, user] with
the tokenizer's chat template and the same system prompt the HarnessAgent sends, and fit
over-long prompts the same way, so the model is served exactly the kind of input it was trained
on. The assistant turn ends with <|im_end|>, which is also the stop token at generation time.
"""

import re

from proofhound.core.harness.agent import SINK_MARK
from proofhound.core.harness.agent import SYSTEM_PROMPT as SYSTEM

END_OF_TURN = "<|im_end|>"
METADATA_FILE = "proofhound_format.json"

# Qwen's ChatML, for base checkpoints whose tokenizer ships without a chat template.
_CHATML = (
    "{% for message in messages %}{{ '<|im_start|>' + message['role'] + '\n' + message['content']"
    " + '<|im_end|>' + '\n' }}{% endfor %}{% if add_generation_prompt %}"
    "{{ '<|im_start|>assistant\n' }}{% endif %}"
)

# Code blocks in HarnessAgent._prompt, shrunk in this order when a prompt is too long.
_SHRINKABLE = (
    re.compile(r"(Full module source[^\n]*\n```javascript\n)(.*?)(\n```)", re.DOTALL),
    re.compile(r"(Function source[^\n]*\n```javascript\n)(.*?)(\n```)", re.DOTALL),
)


def ensure_chat_template(tokenizer) -> None:
    if not tokenizer.chat_template:
        tokenizer.chat_template = _CHATML


def stop_token_ids(tokenizer) -> list[int]:
    ids = {tokenizer.convert_tokens_to_ids(END_OF_TURN)}
    if tokenizer.eos_token_id is not None:
        ids.add(tokenizer.eos_token_id)
    return sorted(i for i in ids if i is not None and i != tokenizer.unk_token_id)


def count_tokens(tokenizer, text: str) -> int:
    return len(tokenizer(text, add_special_tokens=False).input_ids)


def _compose(lines: list[str], keep: set[int]) -> str:
    """`lines` reduced to the indices in `keep`, each gap replaced by an omission marker."""
    out: list[str] = []
    skipped = 0
    for i, line in enumerate(lines):
        if i in keep:
            if skipped:
                out.append(f"// ... {skipped} lines omitted ...")
                skipped = 0
            out.append(line)
        else:
            skipped += 1
    if skipped:
        out.append(f"// ... {skipped} lines omitted ...")
    return "\n".join(out)


def _keep_head_tail(body: str, keep: int) -> str:
    """`keep` lines of `body`: its head and tail, and — when a line carries the SAST sink mark — a
    window around that line too, so shrinking a long function never cuts the sink out."""
    lines = body.splitlines()
    if keep >= len(lines):
        return body
    sink = next((i for i, line in enumerate(lines) if SINK_MARK in line), None)
    if sink is None:
        head, tail = keep - keep // 2, keep // 2
        return _compose(lines, set(range(head)) | set(range(len(lines) - tail, len(lines))))
    head, tail = max(1, keep // 4), keep // 4
    window = max(1, keep - head - tail)
    start = max(0, min(sink - window // 2, len(lines) - window))
    return _compose(
        lines,
        set(range(head)) | set(range(start, start + window)) | set(range(len(lines) - tail, len(lines))),
    )


_ANCHORS = (
    re.compile(r"\(line (\d+)\)"),                   # entry point / call chain steps
    re.compile(r"^Sink line: (\d+)", re.MULTILINE),
    re.compile(r"^Function source \(line (\d+) onward\)", re.MULTILINE),
)
_STRUCTURE = re.compile(r"\brequire\s*\(|^\s*import\b|\bexports\b")
MAX_FUNCTION_LINES = 200


def _function_range(lines: list[str], start: int) -> range:
    """Lines (0-based) of the function starting at index `start`, by brace matching. Braces inside
    strings or comments can throw it off; the range is capped, so the cost is a few extra lines."""
    depth, opened = 0, False
    for i in range(start, min(len(lines), start + MAX_FUNCTION_LINES)):
        for ch in lines[i]:
            if ch == "{":
                depth, opened = depth + 1, True
            elif ch == "}":
                depth -= 1
        if opened and depth <= 0:
            return range(start, i + 1)
    return range(start, min(len(lines), start + MAX_FUNCTION_LINES))


FOCUS_RADII = (None, 40, 20, 10, 4)  # whole functions first, then shrinking windows per anchor


def focus_module_source(prompt: str, body: str, radius: int | None = None) -> str:
    """The module source cut down to what a harness needs: the functions the prompt points at by
    line (sink, changed function, entry point and chain steps) plus every import/export line, with
    omission markers in between. With `radius`, only that many lines either side of each anchor
    are kept instead of whole functions. Returns `body` unchanged when the prompt names no line."""
    lines = body.splitlines()
    anchors = {int(m) - 1 for p in _ANCHORS for m in p.findall(prompt)}
    anchors = {a for a in anchors if 0 <= a < len(lines)}
    if not anchors:
        return body
    keep: set[int] = {i for i, line in enumerate(lines) if _STRUCTURE.search(line)}
    for a in anchors:
        if radius is None:
            keep.update(_function_range(lines, a))
        else:
            keep.update(range(max(0, a - radius), min(len(lines), a + radius + 1)))
    return _compose(lines, keep)


def fit_user_prompt(tokenizer, text: str, max_tokens: int) -> str:
    """Make the prompt fit `max_tokens`: first keep only the relevant parts of the module source
    (focus_module_source), then shrink the module/function source blocks keeping head and tail."""
    if count_tokens(tokenizer, text) <= max_tokens:
        return text
    module = _SHRINKABLE[0].search(text)
    if module:
        for radius in FOCUS_RADII:
            focused = focus_module_source(text, module.group(2), radius)
            candidate = text[:module.start(2)] + focused + text[module.end(2):]
            if count_tokens(tokenizer, candidate) <= max_tokens:
                return candidate
        text = candidate
    for pattern in _SHRINKABLE:
        match = pattern.search(text)
        if not match:
            continue
        lines = match.group(2).count("\n") + 1
        keep = lines
        while keep > 0:
            keep = int(keep * 0.7)
            body = _keep_head_tail(match.group(2), keep)
            candidate = text[:match.start(2)] + body + text[match.end(2):]
            if count_tokens(tokenizer, candidate) <= max_tokens:
                return candidate
        text = candidate
    ids = tokenizer(text, add_special_tokens=False).input_ids
    if len(ids) <= max_tokens:
        return text
    half = max_tokens // 2
    return (
        tokenizer.decode(ids[:half]) + "\n// ... prompt truncated ...\n"
        + tokenizer.decode(ids[len(ids) - (max_tokens - half) + 16:])
    )


def render_prompt(tokenizer, messages: list[dict], max_prompt_tokens: int) -> str:
    """Chat-template the request, fitting the last user message into the token budget."""
    ensure_chat_template(tokenizer)
    if not messages or messages[0]["role"] != "system":
        messages = [{"role": "system", "content": SYSTEM}, *messages]
    user_index = max(i for i, m in enumerate(messages) if m["role"] == "user")
    empty = [*messages[:user_index], {"role": "user", "content": ""}, *messages[user_index + 1:]]
    overhead = count_tokens(
        tokenizer, tokenizer.apply_chat_template(empty, tokenize=False, add_generation_prompt=True)
    )
    fitted = fit_user_prompt(
        tokenizer, messages[user_index]["content"], max(64, max_prompt_tokens - overhead)
    )
    final = [*messages[:user_index], {"role": "user", "content": fitted}, *messages[user_index + 1:]]
    return tokenizer.apply_chat_template(final, tokenize=False, add_generation_prompt=True)
