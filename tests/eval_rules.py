"""Rules-only evaluation over labelled JSON sets (no network, no AI).

Usage: python tests/eval_rules.py [set.json ...] [--misses] [--threshold N]
A message counts as flagged when the rule score is >= threshold (default 30).
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.risk_engine import RiskEngine  # noqa: E402


def evaluate(path: Path, threshold: int = 30, show: bool = False) -> dict:
    cases = json.loads(path.read_text(encoding="utf-8"))
    engine = RiskEngine()
    tp = tn = fp = fn = 0
    misses = []
    started = time.perf_counter()
    for case in cases:
        result = engine.analyze(case["message"])
        flagged = result.score >= threshold
        scam = case["label"] == "scam"
        if scam and flagged:
            tp += 1
        elif scam:
            fn += 1
            misses.append(("MISS", case, result))
        elif flagged:
            fp += 1
            misses.append(("FALSE+", case, result))
        else:
            tn += 1
    elapsed = time.perf_counter() - started
    total = len(cases)
    if show:
        for kind, case, result in misses:
            print(f"  {kind} {case['id']} score={result.score} {result.signals}: {case['message'][:110]}")
    return {
        "set": path.name,
        "n": total,
        "accuracy": round((tp + tn) / total * 100, 1),
        "scam_recall": round(tp / max(1, tp + fn) * 100, 1),
        "legit_specificity": round(tn / max(1, tn + fp) * 100, 1),
        "fp": fp,
        "fn": fn,
        "ms_per_msg": round(elapsed / total * 1000, 3),
    }


def main(argv: list[str]) -> None:
    show = "--misses" in argv
    threshold = 30
    if "--threshold" in argv:
        threshold = int(argv[argv.index("--threshold") + 1])
    paths = [Path(a) for a in argv if a.endswith(".json")]
    if not paths:
        paths = sorted((ROOT / "tests").glob("scam_*cases*.json"))
    for path in paths:
        print(json.dumps(evaluate(path, threshold, show)))


if __name__ == "__main__":
    main(sys.argv[1:])
