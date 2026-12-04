#!/usr/bin/env python3
"""Non-LLM keyword baseline for the SL5 control->threat mapping.

Method: TF-IDF cosine similarity (stdlib only) between each control text
and each threat vector's name+description, over the joint corpus of
60 controls + 38 vectors. Fixed thresholds, frozen after a one-time
distribution diagnostic (see --diagnose):

  score >= DIRECT_MIN  -> "direct"
  score >= PARTIAL_MIN -> "partial"
  otherwise            -> no mapping

For every accepted pair the "quote" is the control sentence with the
highest TF-IDF overlap with that vector, so the baseline output uses the
exact same schema as the LLM mapping output and precision/coverage can be
compared apples-to-apples.

Outputs (../results/):
  baseline.json        per-control results in the mapping schema (+score)
  baseline.csv         long format: control_id,vector_id,strength,score,quote
  baseline-matrix.csv  60 x 38 matrix, D / P / blank
"""
import csv
import json
import math
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sl5common import REPO, load_controls, load_vectors  # noqa: E402

PARTIAL_MIN = 0.10   # frozen 2026-12-04 after --diagnose (see README)
DIRECT_MIN = 0.22    # frozen 2026-12-04 after --diagnose (see README)

STOPWORDS = set("""
the a an and or of to in for on with by is are be as at from that this it its
shall organization defined assignment organization-defined within when not no
system systems information security control controls based use used using uses
""".split())

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9\-]{2,}")


def tokenize(text):
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS]


def tfidf_vectors(docs):
    """docs: list of token lists -> list of {token: tfidf} dicts."""
    n = len(docs)
    df = Counter()
    for toks in docs:
        df.update(set(toks))
    idf = {t: math.log((n + 1) / (c + 1)) + 1.0 for t, c in df.items()}
    out = []
    for toks in docs:
        tf = Counter(toks)
        total = max(len(toks), 1)
        out.append({t: (c / total) * idf[t] for t, c in tf.items()})
    return out


def cosine(a, b):
    if not a or not b:
        return 0.0
    dot = sum(w * b.get(t, 0.0) for t, w in a.items())
    na = math.sqrt(sum(w * w for w in a.values()))
    nb = math.sqrt(sum(w * w for w in b.values()))
    return dot / (na * nb) if na and nb else 0.0


def split_sentences(text):
    parts = re.split(r"(?<=[.;])\s+|\n+", text)
    return [p.strip() for p in parts if len(p.strip()) >= 25]


def best_sentence(control_text, vector_tfidf, idf_hint=None):
    sents = split_sentences(control_text)
    if not sents:
        return control_text.strip()[:200]
    sent_vecs = tfidf_vectors([tokenize(s) for s in sents] +
                              [tokenize(" ".join(vector_tfidf.keys()))])
    # score each sentence against the vector's token set with plain overlap
    # weighted by the vector tfidf weights (cheap and deterministic)
    best, best_score = sents[0], -1.0
    for s in sents:
        toks = set(tokenize(s))
        score = sum(vector_tfidf.get(t, 0.0) for t in toks)
        if score > best_score:
            best, best_score = s, score
    return best


def main():
    diagnose = "--diagnose" in sys.argv
    controls = load_controls()
    vectors = load_vectors()

    control_docs = [tokenize(c["text"]) for c in controls]
    vector_docs = [tokenize(v["name"] + " " + v["description"] + " " + v["category"])
                   for v in vectors]
    all_vecs = tfidf_vectors(control_docs + vector_docs)
    cvecs = all_vecs[:len(controls)]
    vvecs = all_vecs[len(controls):]

    scores = {}  # (ci, vi) -> score
    for ci in range(len(controls)):
        for vi in range(len(vectors)):
            scores[(ci, vi)] = cosine(cvecs[ci], vvecs[vi])

    if diagnose:
        vals = sorted(scores.values())
        m = len(vals)
        for q in (0.50, 0.75, 0.90, 0.95, 0.975, 0.99):
            print(f"p{int(q*100)}: {vals[int(q*m)]:.4f}")
        print("max:", f"{vals[-1]:.4f}")
        print("pairs >= 0.05:", sum(1 for v in vals if v >= 0.05))
        print("pairs >= 0.10:", sum(1 for v in vals if v >= 0.10))
        print("pairs >= 0.15:", sum(1 for v in vals if v >= 0.15))
        print("pairs >= 0.22:", sum(1 for v in vals if v >= 0.22))
        print("pairs >= 0.30:", sum(1 for v in vals if v >= 0.30))
        return

    results = []
    matrix = {c["control_id"]: {v["vector_id"]: "" for v in vectors} for c in controls}
    for ci, control in enumerate(controls):
        mappings = []
        for vi, vector in enumerate(vectors):
            s = scores[(ci, vi)]
            if s >= DIRECT_MIN:
                strength = "direct"
            elif s >= PARTIAL_MIN:
                strength = "partial"
            else:
                continue
            quote = best_sentence(control["text"], vvecs[vi])
            mappings.append({
                "vector_id": vector["vector_id"],
                "strength": strength,
                "quote": quote,
                "rationale": f"keyword baseline: TF-IDF cosine {s:.3f}",
                "score": round(s, 4),
            })
            matrix[control["control_id"]][vector["vector_id"]] = \
                "D" if strength == "direct" else "P"
        mappings.sort(key=lambda m: -m["score"])
        results.append({
            "control_id": control["control_id"],
            "mappings": mappings,
            "no_mapping_reason": "" if mappings else
                f"no vector reached the keyword threshold {PARTIAL_MIN}",
        })

    outdir = os.path.join(REPO, "results")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "baseline.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1, ensure_ascii=False)
    with open(os.path.join(outdir, "baseline.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["control_id", "vector_id", "strength", "score", "quote"])
        for r in results:
            for m in r["mappings"]:
                w.writerow([r["control_id"], m["vector_id"], m["strength"],
                            m["score"], m["quote"]])
    vids = [v["vector_id"] for v in vectors]
    with open(os.path.join(outdir, "baseline-matrix.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["control_id"] + vids)
        for c in controls:
            w.writerow([c["control_id"]] + [matrix[c["control_id"]][v] for v in vids])

    filled = sum(len(r["mappings"]) for r in results)
    direct = sum(1 for r in results for m in r["mappings"] if m["strength"] == "direct")
    covered_vectors = {m["vector_id"] for r in results for m in r["mappings"]}
    print(f"baseline done: {filled} cells filled "
          f"({direct} direct, {filled - direct} partial), "
          f"{len(covered_vectors)}/38 vectors covered, "
          f"{sum(1 for r in results if r['mappings'])}/60 controls with >=1 mapping")


if __name__ == "__main__":
    main()
