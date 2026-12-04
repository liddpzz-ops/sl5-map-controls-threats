#!/usr/bin/env python3
"""LLM mapping + critique runner for the SL5 control->threat pipeline.

One mapping call per control (prompt: prompts/mapping-prompt.txt), parsed
with the strict parser in sl5parse.py. A failed call/parse is RETRIED up to
--max-retries times and EVERY failure is appended to a JSONL retry log —
failures are never silently swallowed and invalid mappings are never
silently accepted (quote validation happens in the parser).

Critique pass (separate model/prompt, prompts/critique-prompt.txt) labels
each accepted mapping correct|doubtful|wrong. A mapping whose critique
call ultimately fails is recorded with label "unreviewed", never assumed
correct.

Stdlib only (urllib). OpenAI-compatible chat-completions endpoints.

Example (3-control smoke test):
  python3 mapping_run.py --controls AC-3(2),SR-13,PE-19(1) \
      --base-url http://127.0.0.1:8898 --model nvidia/nemotron-3-ultra-550b-a55b:free \
      --critique-base-url http://127.0.0.1:8899 \
      --critique-model deepseek/deepseek-v4.1-flash:free \
      --out ../results/test-3controls
"""
import argparse
import json
import os
import sys
import time
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sl5common import REPO, load_controls, load_vectors, vector_list_text  # noqa: E402
from sl5parse import ParseFailure, parse_critique_response, parse_mapping_response  # noqa: E402


def chat(base_url, model, prompt, temperature, max_tokens, timeout=300):
    """One chat-completion call. Returns (content, usage_dict).
    Raises on HTTP/transport errors."""
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/v1/chat/completions",
        data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    msg = data["choices"][0]["message"]
    content = msg.get("content")
    if content is None:
        raise ParseFailure("null_content (reasoning consumed the token budget?)")
    return content, data.get("usage", {})


class RetryLog:
    def __init__(self, path):
        self.path = path
        self.count = 0

    def log(self, kind, control_id, attempt, error):
        self.count += 1
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
               "kind": kind, "control_id": control_id,
               "attempt": attempt, "error": str(error)[:400]}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print(f"  [retry-log] {kind} {control_id} attempt {attempt}: "
              f"{str(error)[:120]}", flush=True)


def call_with_retries(fn, kind, control_id, retry_log, max_retries):
    """Run fn() until it succeeds or attempts are exhausted.
    Returns (value, attempts_used). Raises the last error when exhausted."""
    last = None
    for attempt in range(1, max_retries + 2):
        try:
            return fn(), attempt
        except Exception as e:  # HTTP errors, timeouts, ParseFailure
            last = e
            retry_log.log(kind, control_id, attempt, e)
    raise last


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--controls", default="",
                    help="comma-separated control IDs (default: all 60)")
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--temperature", type=float, default=0.2)
    ap.add_argument("--max-tokens", type=int, default=6000)
    ap.add_argument("--critique-base-url", default="")
    ap.add_argument("--critique-model", default="")
    ap.add_argument("--critique-temperature", type=float, default=0.0)
    ap.add_argument("--critique-max-tokens", type=int, default=2000)
    ap.add_argument("--max-retries", type=int, default=2,
                    help="retries AFTER the first attempt (default 2)")
    ap.add_argument("--out", required=True, help="output directory")
    ap.add_argument("--run-name", default="mapping")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    retry_log = RetryLog(os.path.join(args.out, f"{args.run_name}-retries.jsonl"))

    controls = load_controls()
    vectors = load_vectors()
    if args.controls:
        wanted = [c.strip() for c in args.controls.split(",") if c.strip()]
        by_id = {c["control_id"]: c for c in controls}
        missing = [w for w in wanted if w not in by_id]
        if missing:
            sys.exit(f"unknown control IDs: {missing}")
        controls = [by_id[w] for w in wanted]
    valid_vids = {v["vector_id"] for v in vectors}
    vec_by_id = {v["vector_id"]: v for v in vectors}

    with open(os.path.join(REPO, "prompts", "mapping-prompt.txt"), encoding="utf-8") as f:
        mapping_tpl = f.read()
    critique_tpl = ""
    if args.critique_base_url:
        with open(os.path.join(REPO, "prompts", "critique-prompt.txt"), encoding="utf-8") as f:
            critique_tpl = f.read()

    vlist = vector_list_text(vectors)
    results, failures = [], []
    usage_total = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    for control in controls:
        cid = control["control_id"]
        prompt = mapping_tpl.replace("{control_id}", cid) \
                            .replace("{control_text}", control["text"]) \
                            .replace("{vector_list}", vlist)
        print(f"[{cid}] mapping via {args.model} ...", flush=True)
        raw_holder = {}

        def do_mapping():
            content, usage = chat(args.base_url, args.model, prompt,
                                  args.temperature, args.max_tokens)
            raw_holder["raw"] = content
            raw_holder["usage"] = usage
            return parse_mapping_response(content, control, valid_vids)

        try:
            (result, rejections), attempts = call_with_retries(
                do_mapping, "mapping", cid, retry_log, args.max_retries)
        except Exception as e:
            print(f"[{cid}] FAILED after retries: {e}", flush=True)
            failures.append({"control_id": cid, "error": str(e)[:400]})
            continue

        for k in usage_total:
            usage_total[k] += int(raw_holder.get("usage", {}).get(k, 0) or 0)
        result["raw_response"] = raw_holder.get("raw", "")
        result["parse_rejections"] = rejections
        result["attempts"] = attempts
        print(f"[{cid}] {len(result['mappings'])} mappings accepted, "
              f"{len(rejections)} rejected by parser", flush=True)

        # critique pass
        if args.critique_base_url:
            for m in result["mappings"]:
                v = vec_by_id[m["vector_id"]]
                cprompt = critique_tpl.replace("{control_id}", cid) \
                    .replace("{vector_id}", v["vector_id"]) \
                    .replace("{vector_name}", v["name"]) \
                    .replace("{vector_category}", v["category"]) \
                    .replace("{vector_description}", v["description"]) \
                    .replace("{strength}", m["strength"]) \
                    .replace("{quote}", m["quote"]) \
                    .replace("{rationale}", m["rationale"])

                def do_critique():
                    content, usage = chat(args.critique_base_url,
                                          args.critique_model, cprompt,
                                          args.critique_temperature,
                                          args.critique_max_tokens)
                    for k in usage_total:
                        usage_total[k] += int(usage.get(k, 0) or 0)
                    return parse_critique_response(content)

                try:
                    crit, _ = call_with_retries(
                        do_critique, "critique", f"{cid}/{m['vector_id']}",
                        retry_log, args.max_retries)
                    m["critique_label"] = crit["label"]
                    m["critique_reason"] = crit["reason"]
                except Exception as e:
                    m["critique_label"] = "unreviewed"
                    m["critique_reason"] = f"critique call failed: {str(e)[:200]}"
                print(f"  critique {cid} x {m['vector_id']}: "
                      f"{m['critique_label']}", flush=True)
        results.append(result)

    out_json = os.path.join(args.out, f"{args.run_name}.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1, ensure_ascii=False)
    meta = {
        "run_name": args.run_name,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mapping_model": args.model, "mapping_base_url": args.base_url,
        "critique_model": args.critique_model or None,
        "temperature": args.temperature,
        "controls_done": len(results), "controls_failed": failures,
        "mappings_total": sum(len(r["mappings"]) for r in results),
        "usage_total": usage_total,
        "retries_logged": retry_log.count,
    }
    with open(os.path.join(args.out, f"{args.run_name}-meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=1, ensure_ascii=False)
    print(json.dumps(meta, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
