# How ScamShield trains itself

ScamShield has two parts that work together:

1. **The rule engine** (`core/`). Hand-written, explainable signals. This is the main decision maker and takes about 1 ms per message.
2. **A small learned model** (`core/learned_model.py`, weights in `core/model/learned_weights.json`). A logistic regression over word pairs, evaluated in pure Python in about 0.1 ms. It is advisory: it can lift a message the rules rated LOW RISK up to SUSPICIOUS when it is very confident (default 95%). It never lowers a score and never produces HIGH RISK by itself.

## The nightly loop (`.github/workflows/self-train.yml`, runs `scripts/selftrain.py`)

1. Score the rules on every labelled set in `eval/manifest.json` plus anything dropped into `eval/inbox/`.
2. Record each new set's **first-run accuracy** once. It is never overwritten, so the honest number stays visible.
3. Generate a fresh seeded **synthetic** set (`eval/synth.py`) and score it. Synthetic data is template-made, so it is a robustness check, not a claim about real-world accuracy.
4. Write `eval/failure_report.md`: missed scams, false positives, and vocabulary that repeats across misses. The workflow keeps one GitHub issue up to date with it. Failure patterns are for a person (or a later assistant) to turn into new rules.
5. Train a candidate model. Sets marked `fresh_heldout` are **never** trained on.
6. **Gate.** A candidate is published only if all of this holds:
   - at the chosen threshold it adds **zero** false positives on the curated sets, tested leave-one-set-out (each set is scored by a model that never saw it);
   - on `fresh_heldout` sets it catches more scams than rules alone with **zero** added false positives;
   - it beats the currently published model on those sets.
7. If the gate passes, the workflow opens a PR with the new weights and the status page. **It never merges.** If it fails, nothing changes and the report is a workflow artifact.

## Keeping the numbers honest

- `tuned` sets had their failures used to improve the rules, so their current score is optimistic. `fresh_heldout` sets have not been trained on or tuned against.
- To grow the held-out data, add a labelled JSON file (same format as `tests/scam_blind_cases_*.json`) to `eval/inbox/` in a PR. After its failures have been analysed, change its status to `tuned` in the manifest. Its first-run number stays.
- The synthetic generator and the model can only reflect what is in the data. A small dataset is the main limit on accuracy, so more hand-written real-world messages help the most.
- Current numbers: `docs/STATUS.md` (auto-generated).

## Run it yourself

    pip install -r requirements.txt -r requirements-train.txt httpx pytest
    python scripts/selftrain.py          # dry run, prints the report
    python scripts/selftrain.py --write  # writes status, report, and weights if the gate passes
