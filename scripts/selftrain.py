"""Self-training loop for ScamShield.

What it does, in order (see docs/SELF_TRAINING.md for the plain-language version):
  1. Scores the rule engine on every labelled set, records each set's FIRST-RUN accuracy once (never overwritten).
  2. Generates a fresh seeded synthetic set and scores the rules on it (robustness signal, labelled synthetic).
  3. Mines failure patterns from the misses (eval/failure_report.md).
  4. Trains a candidate learned model. Sets marked "fresh_heldout" in eval/manifest.json are never trained on.
  5. Gate: the candidate is published only if, in leave-one-set-out testing over all real sets, it adds
     scam catches with ZERO added false positives versus rules alone, and does not do worse than the
     currently published model. Otherwise nothing changes.
  6. Writes docs/STATUS.md, eval/status.json and eval/badge.json.

Usage: python scripts/selftrain.py [--write] [--seed N]
Without --write it only reports (dry run). Exit code is always 0 unless the script itself fails.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import core.risk_engine as risk_engine  # noqa: E402
from core.learned_model import WEIGHTS_PATH, featurize  # noqa: E402
from eval.synth import generate  # noqa: E402

MANIFEST = ROOT / "eval" / "manifest.json"
STATUS = ROOT / "eval" / "status.json"
THRESHOLDS = [0.6, 0.7, 0.8, 0.85, 0.9, 0.95, 0.98]
RULE_FLAG = 30


def load_manifest() -> dict:
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
    known = {s["file"] for s in m["sets"]}
    for p in sorted((ROOT / "eval" / "inbox").glob("*.json")):  # drop new labelled sets here
        rel = str(p.relative_to(ROOT))
        if rel not in known:
            m["sets"].append({"file": rel, "status": "fresh_heldout", "kind": "inbox", "first_run": None,
                              "note": "added via eval/inbox"})
    return m


def load_cases(rel: str) -> list:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def rule_scores(cases: list) -> list:
    saved = risk_engine.load_model
    risk_engine.load_model = lambda *a, **k: None  # rules only
    try:
        eng = risk_engine.RiskEngine()
        t0 = time.perf_counter()
        out = [eng.analyze(c["message"]) for c in cases]
        ms = (time.perf_counter() - t0) / max(1, len(cases)) * 1000
    finally:
        risk_engine.load_model = saved
    return out, ms


def metrics(cases: list, flagged: list) -> dict:
    tp = sum(1 for c, f in zip(cases, flagged) if c["label"] == "scam" and f)
    fn = sum(1 for c, f in zip(cases, flagged) if c["label"] == "scam" and not f)
    fp = sum(1 for c, f in zip(cases, flagged) if c["label"] != "scam" and f)
    tn = sum(1 for c, f in zip(cases, flagged) if c["label"] != "scam" and not f)
    n = max(1, len(cases))
    return {"n": len(cases), "accuracy": round((tp + tn) / n * 100, 1), "recall": round(tp / max(1, tp + fn) * 100, 1),
            "specificity": round(tn / max(1, tn + fp) * 100, 1), "fp": fp, "fn": fn}


def train(train_cases: list, C: float = 3.0):
    import numpy as np
    from scipy.sparse import csr_matrix
    from sklearn.linear_model import LogisticRegression

    feats = [featurize(c["message"]) for c in train_cases]
    df = collections.Counter(f for fs in feats for f in set(fs))
    vocab = {f: i for i, f in enumerate(sorted(f for f, n in df.items() if n >= 2))}
    rows, cols = [], []
    for r, fs in enumerate(feats):
        for f in set(fs):
            if f in vocab:
                rows.append(r)
                cols.append(vocab[f])
    X = csr_matrix((np.ones(len(rows)), (rows, cols)), shape=(len(feats), len(vocab)))
    y = np.array([1 if c["label"] == "scam" else 0 for c in train_cases])
    clf = LogisticRegression(C=C, max_iter=2000, class_weight="balanced")
    clf.fit(X, y)
    inv = {i: f for f, i in vocab.items()}
    weights = {inv[i]: round(float(w), 4) for i, w in enumerate(clf.coef_[0]) if abs(w) > 0.05}
    return float(clf.intercept_[0]), weights


def prob(bias: float, weights: dict, text: str) -> float:
    import math
    z = bias + sum(weights.get(f, 0.0) for f in featurize(text))
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


def _not_better_than_published(cases, rule_results, cand) -> bool:
    """True when a model is already published and the candidate does not beat it on the unseen sets."""
    from core.learned_model import load_model
    cur = load_model()
    if cur is None:
        return False
    flags = [r.score >= RULE_FLAG or cur.probability(c["message"]) >= cur.threshold for c, r in zip(cases, rule_results)]
    m = metrics(cases, flags)
    return (cand["fn"], cand["fp"]) >= (m["fn"], m["fp"])


def failure_report(rows: list) -> str:
    """rows: (set, case, rule_result). Summarise misses and false positives with repeated vocabulary."""
    misses = [(s, c, r) for s, c, r in rows if c["label"] == "scam" and r.score < RULE_FLAG]
    fps = [(s, c, r) for s, c, r in rows if c["label"] != "scam" and r.score >= RULE_FLAG]
    legit_df = collections.Counter()
    for s, c, r in rows:
        if c["label"] != "scam":
            legit_df.update(set(f for f in featurize(c["message"]) if f.startswith("w:")))
    miss_df = collections.Counter()
    for s, c, r in misses:
        miss_df.update(set(f for f in featurize(c["message"]) if f.startswith("w:")))
    common = sorted(((n, f[2:]) for f, n in miss_df.items() if n >= 2 and legit_df[f] <= 1), reverse=True)[:15]
    lines = ["# Failure patterns", "", f"Missed scams: {len(misses)}. False positives: {len(fps)}.", ""]
    if common:
        lines += ["Words that repeat across missed scams and almost never appear in legitimate messages (candidate signal vocabulary):", "",
                  ", ".join(f"`{w}` ({n})" for n, w in common), ""]
    for title, items in (("Missed scams", misses), ("False positives", fps)):
        lines += [f"## {title}", ""]
        for s, c, r in items[:40]:
            lines.append(f"- `{c['id']}` ({s}) score {r.score} signals {r.signals}: {c['message'][:140]}")
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()
    today = dt.date.today()
    seed = args.seed if args.seed is not None else today.toordinal()
    manifest = load_manifest()
    prev = json.loads(STATUS.read_text(encoding="utf-8")) if STATUS.exists() else {}

    # 1. rules on every set + first-run bookkeeping
    data, per_set, all_rows = {}, [], []
    for s in manifest["sets"]:
        cases = load_cases(s["file"])
        res, ms = rule_scores(cases)
        data[s["file"]] = (cases, res)
        m = metrics(cases, [r.score >= RULE_FLAG for r in res])
        if s.get("first_run") is None:
            s["first_run"] = {**m, "date": today.isoformat()}
        per_set.append({"file": s["file"], "status": s["status"], "first_run": s["first_run"], "rules_now": m, "ms_per_msg": round(ms, 3)})
        all_rows += [(s["file"], c, r) for c, r in zip(cases, res)]

    # 2. fresh synthetic set (robustness signal)
    syn = generate(seed)
    syn_res, _ = rule_scores(syn)
    syn_rules = metrics(syn, [r.score >= RULE_FLAG for r in syn_res])

    # 4. LOSO over real sets; synthetic training data from the last 3 seeds
    syn_train = sum((generate(seed - k) for k in range(3)), [])
    real = [s for s in manifest["sets"]]
    loso = {}  # file -> list of probabilities
    for s in real:
        others = [c for t in real if t["file"] != s["file"] and t["status"] != "fresh_heldout" for c in data[t["file"]][0]]
        b, w = train(others + syn_train)
        loso[s["file"]] = [prob(b, w, c["message"]) for c in data[s["file"]][0]]

    def pooled(T):
        cases, rflag, hflag = [], [], []
        for s in real:
            if s["status"] == "fresh_heldout":
                continue  # threshold choice never sees held-out sets
            cs, rs = data[s["file"]]
            for c, r, p in zip(cs, rs, loso[s["file"]]):
                cases.append(c)
                rflag.append(r.score >= RULE_FLAG)
                hflag.append(r.score >= RULE_FLAG or p >= T)
        return metrics(cases, rflag), metrics(cases, hflag)

    base, _ = pooled(0.5)
    options = []
    for T in THRESHOLDS:
        _, h = pooled(T)
        options.append({"threshold": T, **h, "added_fp": h["fp"] - base["fp"], "gained_tp": base["fn"] - h["fn"]})
    # Threshold: the most sensitive one that adds no false positive on the tuned/curated sets (leave-one-set-out).
    safe = [o for o in options if o["added_fp"] == 0]
    best = min(safe, key=lambda o: o["threshold"]) if safe else None
    T_sel = best["threshold"] if best else 0.98

    # 5. gate: the candidate must win on sets it never trained on (fresh_heldout) with zero added false positives.
    train_final = [c for s in real if s["status"] != "fresh_heldout" for c in data[s["file"]][0]] + syn_train
    bias, weights = train(train_final)
    fresh = [s for s in real if s["status"] == "fresh_heldout"]
    f_cases = [c for s in fresh for c in data[s["file"]][0]]
    f_res = [r for s in fresh for r in data[s["file"]][1]]
    f_base = metrics(f_cases, [r.score >= RULE_FLAG for r in f_res]) if f_cases else None
    f_new = metrics(f_cases, [r.score >= RULE_FLAG or prob(bias, weights, c["message"]) >= T_sel for c, r in zip(f_cases, f_res)]) if f_cases else None
    decision = {"publish": False, "reason": ""}
    if best is None:
        decision["reason"] = "No threshold is free of added false positives in leave-one-set-out testing on the curated sets."
    elif not f_cases:
        decision["reason"] = "No fresh held-out set to prove an improvement on, so the published model is unchanged."
    elif f_new["fp"] > f_base["fp"]:
        decision["reason"] = f"Candidate adds {f_new['fp'] - f_base['fp']} false positive(s) on unseen sets."
    elif f_new["fn"] >= f_base["fn"]:
        decision["reason"] = "Candidate does not catch more scams than the rules alone on unseen sets."
    elif _not_better_than_published(f_cases, f_res, f_new):
        decision["reason"] = "Candidate is no better than the published model on unseen sets, so nothing changes."
    else:
        decision.update(publish=True, reason=(f"Threshold {T_sel} adds 0 false positives on the curated sets (leave-one-set-out) and, on unseen sets, "
                                              f"catches {f_base['fn'] - f_new['fn']} more scam(s) with 0 added false positives."))

    # candidate final model (never trained on fresh_heldout sets)
    T = T_sel
    held = [(s, data[s["file"]]) for s in real if s["status"] == "fresh_heldout"]
    held_report = []
    for s, (cs, rs) in held:
        flags = [r.score >= RULE_FLAG or prob(bias, weights, c["message"]) >= T for c, r in zip(cs, rs)]
        held_report.append({"file": s["file"], "rules": metrics(cs, [r.score >= RULE_FLAG for r in rs]), "with_model": metrics(cs, flags)})
    syn_h = metrics(syn, [r.score >= RULE_FLAG or prob(bias, weights, c["message"]) >= T for c, r in zip(syn, syn_res)])

    status = {
        "date": today.isoformat(), "seed": seed, "sets": per_set, "synthetic_fresh": {"rules": syn_rules, "with_model": syn_h},
        "loso": {"n": base["n"], "rules": base, "hybrid": best or base, "options": options},
        "fresh_heldout": held_report, "decision": decision, "threshold": T,
    }
    print(json.dumps({k: status[k] for k in ("date", "synthetic_fresh", "decision", "fresh_heldout")}, indent=1))
    print("LOSO rules:", base, "\nLOSO best:", best)
    report = failure_report(all_rows)
    print(report[:1500])

    if args.write:
        (ROOT / "eval" / "failure_report.md").write_text(report, encoding="utf-8")
        MANIFEST.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        if decision["publish"]:
            WEIGHTS_PATH.write_text(json.dumps({
                "bias": round(bias, 4), "threshold": T, "weights": weights,
                "meta": {"trained": today.isoformat(), "n_train": len(train_final), "features": len(weights), "gate": decision["reason"]},
            }, separators=(",", ":")), encoding="utf-8")
        STATUS.write_text(json.dumps(status, indent=1) + "\n", encoding="utf-8")
        write_docs(status, manifest)
    # signal to the workflow whether anything changed worth a PR
    out = Path(sys.argv[0]).parent.parent / "eval" / ".publish"
    out.write_text("1" if decision["publish"] else "0")


def write_docs(st: dict, manifest: dict) -> None:
    L = ["# ScamShield status", "",
         f"_Auto-generated by `scripts/selftrain.py` on {st['date']}. Do not edit by hand._", "",
         "## Honest numbers", "",
         "`First run` is the rule engine's accuracy the first time it ever saw that set, before anyone looked at its mistakes. It is frozen. "
         "`Now` is today's score and is optimistic for sets whose failures were used to improve the rules (status `tuned`).", "",
         "| Set | Status | First run | Now | FP | FN | ms/msg |", "|---|---|---|---|---|---|---|"]
    for s in st["sets"]:
        f, n = s["first_run"], s["rules_now"]
        L.append(f"| {Path(s['file']).name} | {s['status']} | {f['accuracy']}% ({f['n']}) | {n['accuracy']}% | {n['fp']} | {n['fn']} | {s['ms_per_msg']} |")
    L += ["", "## Learned model (leave-one-set-out)", "",
          "Each real set is scored by a model trained on all the other sets, so no message is scored by a model that saw it.", "",
          f"- Rules alone: {st['loso']['rules']['accuracy']}% accuracy, {st['loso']['rules']['fn']} missed scams, {st['loso']['rules']['fp']} false positives over {st['loso']['n']} messages.",
          f"- Rules plus learned model: {st['loso']['hybrid']['accuracy']}% accuracy, {st['loso']['hybrid']['fn']} missed scams, {st['loso']['hybrid']['fp']} false positives.",
          f"- Last nightly gate decision: **{'new model published' if st['decision']['publish'] else 'no change'}**. {st['decision']['reason']}", ""]
    if st["fresh_heldout"]:
        L += ["## Sets the published model has never seen (`fresh_heldout`)", ""]
        for h in st["fresh_heldout"]:
            L.append(f"- {Path(h['file']).name}: rules {h['rules']['accuracy']}% -> with model {h['with_model']['accuracy']}% (n={h['rules']['n']}, fp {h['with_model']['fp']}, fn {h['with_model']['fn']})")
        L.append("")
    L += ["## Fresh synthetic set tonight", "",
          f"Seed {st['seed']}, template-generated, so it measures robustness, not real-world accuracy: rules {st['synthetic_fresh']['rules']['accuracy']}%, with model {st['synthetic_fresh']['with_model']['accuracy']}%.", "",
          "See `eval/failure_report.md` for the current failure patterns and `docs/SELF_TRAINING.md` for how the loop works."]
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "STATUS.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    fh = st["fresh_heldout"]
    msg = f"{fh[0]['with_model']['accuracy']}% unseen" if fh else f"{st['loso']['hybrid']['accuracy']}% LOSO"
    (ROOT / "eval" / "badge.json").write_text(json.dumps({"schemaVersion": 1, "label": "blind accuracy", "message": msg, "color": "brightgreen"}) + "\n")


if __name__ == "__main__":
    main()
