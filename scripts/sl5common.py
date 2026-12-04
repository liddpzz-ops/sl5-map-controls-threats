"""Shared data loading for the SL5 control->threat mapping pipeline.

Stdlib only. Data lives in ../data relative to this repo.
"""
import csv
import json
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(REPO, "data")


def load_controls():
    with open(os.path.join(DATA, "sl5-controls.json"), encoding="utf-8") as f:
        controls = json.load(f)
    return controls  # list of {control_id, family, text}


def load_vectors():
    with open(os.path.join(DATA, "rand-vectors.csv"), encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))  # {vector_id, category, name, description}


def vector_list_text(vectors):
    """Compact vector list embedded in the mapping prompt."""
    lines = []
    for v in vectors:
        lines.append(f"{v['vector_id']} [{v['category']}] {v['name']}: {v['description']}")
    return "\n".join(lines)


def normalize_ws(s):
    return re.sub(r"\s+", " ", s or "").strip()


def quote_in_text(quote, control_text):
    """A quote is valid iff it is a verbatim substring of the control text
    after whitespace normalization on both sides (line-wrap differences in
    the source CSV must not invalidate a genuinely copied quote)."""
    return normalize_ws(quote) in normalize_ws(control_text)
