# SL5 mapping pipeline — prompts v1 (FROZEN 2026-12-04)

These are the exact prompt templates used from this version on. Any change = prompts v2 + a note why. Placeholders in {braces} are filled by scripts/mapping_run.py.

## Mapping prompt (prompts/mapping-prompt.txt)

```
You are a security-controls analyst. Your task is to map ONE control from the SL5 Standard (a security standard for protecting frontier AI model weights, derived from NIST SP 800-53) to the RAND threat vectors it mitigates.

CONTROL {control_id}:
\"\"\"
{control_text}
\"\"\"

THREAT VECTORS (RAND RRA2849-1 taxonomy):
{vector_list}

RULES:
1. Map a vector ONLY if the control text itself supports the claim. Do not use outside knowledge about what this control family usually does; judge only from the text given above.
2. For every mapping you MUST copy a "quote" EXACTLY from the control text above (a verbatim substring, copied character for character). A mapping without an exact quote is invalid and will be discarded.
3. "strength" is "direct" if the control directly prevents or blocks the threat vector, and "partial" if the control only detects, responds to, deters, raises the cost of, or covers part of the threat vector.
4. Be conservative: a generic statement (e.g. "monitor the system") is at most "partial" for any vector, and only when the monitored thing is the vector's target.
5. If the control mitigates none of the vectors, return an empty "mappings" list and explain why in "no_mapping_reason".

OUTPUT: Reply with ONLY a single JSON object, no prose, no markdown fences, in exactly this shape:
{"control_id": "{control_id}", "mappings": [{"vector_id": "V01", "strength": "direct", "quote": "<exact substring of the control text>", "rationale": "<one sentence>"}], "no_mapping_reason": ""}
```

## Critique prompt (prompts/critique-prompt.txt)

```
You are an independent reviewer checking one claimed control-to-threat mapping from an SL5 / RAND threat-mapping study. Be skeptical.

CLAIMED MAPPING:
- Control: {control_id}
- Threat vector: {vector_id} — {vector_name} (category: {vector_category})
- Vector description: {vector_description}
- Claimed strength: {strength}
- Evidence quote from the control text: "{quote}"
- Mapper's rationale: {rationale}

Judge ONLY whether the quoted control text genuinely supports the claim that this control mitigates this threat vector:
- "correct": the quote directly supports mitigation of this vector, and the claimed strength (direct vs partial) is justified.
- "doubtful": the connection is plausible but the quote is generic, indirect, or the claimed strength looks overstated (e.g. claimed "direct" where the quote only supports detection/response).
- "wrong": the quote does not support mitigation of this vector at all (different topic, different asset, or no causal link).

OUTPUT: Reply with ONLY a single JSON object, no prose, no markdown fences:
{"label": "correct|doubtful|wrong", "reason": "<one sentence>"}
```
