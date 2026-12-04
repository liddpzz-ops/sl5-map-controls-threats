# Map the Controls to the Threats — SL5 Standard × RAND Threat Vectors

**Project:** Apart Research SL5 Sprint (Track 2), 4–6 December 2026
**Author:** Lidi Panggalih (solo), UIN Saifuddin Zuhri Purwokerto
**Status:** work in progress — submission closes 7 Dec 2026, 18:59 WIB.

## Research question

How completely do the 60 controls of the SL5 Standard (v0.1.3, a security
standard for protecting frontier AI model weights) cover the 38 threat
vectors in the RAND RRA2849-1 taxonomy — and where are the real gaps?

## Method (summary)

1. **Freeze** the two input datasets (hashes below) before any run.
2. **LLM mapping:** one call per control; the model must justify every
   claimed mapping with a *verbatim quote* from the control text
   (schema in `prompts/mapping-prompt.txt`).
3. **Strict parsing:** a mapping is accepted only if its quote is a real
   substring of the control text; every rejection is logged, and failed
   calls are retried with the failure recorded (`scripts/sl5parse.py`).
4. **Independent critique:** a second model labels each mapping
   `correct | doubtful | wrong` (`prompts/critique-prompt.txt`).
5. **Hand-check:** a human verifies all gaps, all `doubtful`/`wrong`
   mappings, all mappings of the 3 paraphrased controls, and a random 20%
   sample of the rest (`results/handcheck.csv` at submission time).
6. **Repeatability:** the mapping run is repeated 3×; agreement is reported.
7. **Keyword baseline:** a non-LLM TF-IDF baseline over the same
   60 × 38 grid, same output schema, so the LLM's added value is measured,
   not assumed (`scripts/baseline_keyword.py`; thresholds frozen after a
   one-time distribution diagnostic: partial ≥ 0.10 ≈ p97, direct ≥ 0.22).

Metrics (exact definitions are in the report): category coverage,
precision@hand-check, 3-run agreement, delta vs. keyword baseline.

## Models used

| Role | Model | Access | First verified |
|---|---|---|---|
| Mapping | `nvidia/nemotron-3-ultra-550b-a55b:free` | Kilo gateway (free tier) | 2026-12-04 |
| Critique | `deepseek/deepseek-v4.1-flash:free` | Sandbase (free tier) | 2026-12-03 |

Prompt versions are frozen in `prompts-v1.md`; the exact templates the
runner reads live in `prompts/`.

## Reproduce

```bash
cd scripts
python3 baseline_keyword.py            # non-LLM baseline -> ../results/
python3 mapping_run.py --controls "AC-3(2),SR-13,PE-19(1)" \
    --base-url http://127.0.0.1:8898 --model nvidia/nemotron-3-ultra-550b-a55b:free \
    --critique-base-url http://127.0.0.1:8899 \
    --critique-model deepseek/deepseek-v4.1-flash:free \
    --out ../results/test-3controls --run-name test3
```

All scripts are Python 3 standard library only.

## Preexisting material (not produced during the sprint)

Datasets extracted 2026-11-15, frozen before the sprint, SHA-256:

- `data/sl5-controls.csv` — `3d483e09c211b00d17123b94e004e1176219c0e0aa3dd57fe6296bd1edfacba6`
- `data/sl5-controls.json` — `28de3905ee267577a214b9a8e15ed89311e2869bef5d02a76d3ff382a85f63e3`
- `data/rand-vectors.csv` — `a68d998e494d22245f247b42e28d808cb200d9f61c471d58a783a2f42d4e72ef`

Known data caveats: 3 controls are changelog paraphrases, not verbatim
standard text (AC-3(2), PM-12, SA-4); 4 controls contain unassigned
parameters (PS-2, PS-6, PE-2(3), SC-29). Both caveats are handled
explicitly in the hand-check protocol and the report's Limitations section.

## Layout

- `data/` — frozen input datasets (preexisting, see above)
- `prompts/` — exact prompt templates used by the runner
- `prompts-v1.md` — frozen prompt version record
- `scripts/` — pipeline code (stdlib only)
- `results/` — baseline outputs, run outputs, retry logs, run metadata
