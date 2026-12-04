"""Strict parsers for LLM mapping / critique responses.

Design rule (anti-fabrication): a mapping is accepted ONLY if it parses as
JSON, matches the schema, references a real vector, and its "quote" is a
verbatim substring of the control text. Every rejection is returned to the
caller with a machine-readable reason so the runner can LOG it and retry —
nothing is silently dropped and nothing invalid is silently accepted.
"""
import json

VALID_STRENGTHS = ("direct", "partial")
VALID_LABELS = ("correct", "doubtful", "wrong")


class ParseFailure(Exception):
    """Raised when a response cannot be parsed into the required schema."""


def _extract_json(raw):
    """Return the parsed JSON object or raise ParseFailure.

    Accepts a bare JSON object, or one wrapped in markdown fences / prose:
    in that case the outermost {...} span is tried. Anything else fails.
    """
    if raw is None:
        raise ParseFailure("empty_response")
    text = raw.strip()
    if not text:
        raise ParseFailure("empty_response")
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
        raise ParseFailure("json_not_an_object")
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        raise ParseFailure("no_json_object_found")
    try:
        obj = json.loads(text[start:end + 1])
    except json.JSONDecodeError as e:
        raise ParseFailure(f"json_decode_error: {e}")
    if not isinstance(obj, dict):
        raise ParseFailure("json_not_an_object")
    return obj


def parse_mapping_response(raw, control, valid_vector_ids):
    """Parse one mapping response.

    Returns (result, rejections):
      result     = {"control_id":..., "mappings":[accepted...],
                    "no_mapping_reason":...}
      rejections = [{"vector_id":..., "reason":...}, ...] for every mapping
                   the model claimed but that failed validation.
    Raises ParseFailure if the response as a whole is unusable (caller is
    expected to log the failure and retry the call).
    """
    from sl5common import quote_in_text

    obj = _extract_json(raw)
    if obj.get("control_id") != control["control_id"]:
        raise ParseFailure(
            f"control_id_mismatch: got {obj.get('control_id')!r}, "
            f"want {control['control_id']!r}")
    mappings = obj.get("mappings")
    if not isinstance(mappings, list):
        raise ParseFailure("mappings_not_a_list")

    accepted, rejections, seen = [], [], set()
    for m in mappings:
        if not isinstance(m, dict):
            rejections.append({"vector_id": None, "reason": "mapping_not_an_object"})
            continue
        vid = m.get("vector_id")
        if vid not in valid_vector_ids:
            rejections.append({"vector_id": vid, "reason": "unknown_vector_id"})
            continue
        if vid in seen:
            rejections.append({"vector_id": vid, "reason": "duplicate_vector"})
            continue
        if m.get("strength") not in VALID_STRENGTHS:
            rejections.append({"vector_id": vid,
                               "reason": f"invalid_strength: {m.get('strength')!r}"})
            continue
        quote = m.get("quote")
        if not quote or not isinstance(quote, str):
            rejections.append({"vector_id": vid, "reason": "missing_quote"})
            continue
        if not quote_in_text(quote, control["text"]):
            rejections.append({"vector_id": vid, "reason": "quote_not_in_control_text"})
            continue
        seen.add(vid)
        accepted.append({
            "vector_id": vid,
            "strength": m["strength"],
            "quote": quote,
            "rationale": str(m.get("rationale", ""))[:500],
        })
    result = {
        "control_id": control["control_id"],
        "mappings": accepted,
        "no_mapping_reason": str(obj.get("no_mapping_reason", ""))[:500],
    }
    return result, rejections


def parse_critique_response(raw):
    """Parse one critique response -> {"label":..., "reason":...}.
    Raises ParseFailure on any schema violation."""
    obj = _extract_json(raw)
    label = obj.get("label")
    if label not in VALID_LABELS:
        raise ParseFailure(f"invalid_label: {label!r}")
    return {"label": label, "reason": str(obj.get("reason", ""))[:500]}
