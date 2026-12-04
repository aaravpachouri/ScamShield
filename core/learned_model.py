"""Small learned scam classifier (logistic regression over word n-grams).

It is trained by scripts/selftrain.py, shipped as plain JSON (core/model/learned_weights.json)
and evaluated here in pure Python, so there is no extra runtime dependency and inference
takes well under a millisecond. It is advisory: the rule engine stays the primary decision
maker, and the model can only lift a LOW RISK message to SUSPICIOUS when it is very confident.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

from core.text_normalizer import normalize_text

WEIGHTS_PATH = Path(__file__).parent / "model" / "learned_weights.json"
_TOKEN = re.compile(r"[a-z\u0900-\u097f]+|\d+|[₹$@%]")
_URL = re.compile(r"(?:https?://|www\.)\S+|\b[\w-]+(?:\.[\w-]+)*\.(?:com|in|top|xyz|club|cc|live|shop|net|co|apk|work|online|site|info)\b\S*", re.I)


def featurize(text: str) -> List[str]:
    """Binary feature names for a message. Must stay identical between training and inference."""
    t = normalize_text(text or "").lower()
    feats: List[str] = []
    if _URL.search(t):
        feats.append("<url>")
    t = _URL.sub(" ", t)
    tokens = []
    for tok in _TOKEN.findall(t):
        tokens.append("<num>" if tok.isdigit() else tok)
    feats.extend(f"w:{tok}" for tok in set(tokens))
    feats.extend(f"b:{a}_{b}" for a, b in set(zip(tokens, tokens[1:])))
    return feats


class LearnedModel:
    def __init__(self, bias: float, weights: Dict[str, float], threshold: float, meta: Optional[dict] = None):
        self.bias = bias
        self.weights = weights
        self.threshold = threshold
        self.meta = meta or {}

    def probability(self, text: str) -> float:
        z = self.bias
        w = self.weights
        for f in featurize(text):
            z += w.get(f, 0.0)
        if z >= 0:
            return 1.0 / (1.0 + math.exp(-z))
        e = math.exp(z)
        return e / (1.0 + e)


@lru_cache(maxsize=1)
def load_model(path: Optional[str] = None) -> Optional[LearnedModel]:
    p = Path(path) if path else WEIGHTS_PATH
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return LearnedModel(float(data["bias"]), {k: float(v) for k, v in data["weights"].items()},
                            float(data["threshold"]), data.get("meta"))
    except (ValueError, KeyError, OSError):
        return None
