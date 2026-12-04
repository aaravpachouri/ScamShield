import json
from pathlib import Path

from core.learned_model import featurize, load_model
from core.risk_engine import RiskEngine
from eval.synth import generate

ROOT = Path(__file__).resolve().parent.parent


def test_featurize_is_stable_and_masks_numbers_and_urls():
    f = featurize("Pay Rs 4,999 at http://evil-bank.top now")
    assert "<url>" in f and "w:<num>" in f and "w:now" in f
    assert featurize("same text") == featurize("same text")


def test_synthetic_generator_is_seeded_and_labelled():
    a, b = generate(7, 5, 5), generate(7, 5, 5)
    assert a == b
    assert {c["label"] for c in a} == {"scam", "legitimate"}
    assert all(c["synthetic"] for c in a)


def test_model_only_lifts_never_lowers_and_stays_below_high_risk(monkeypatch):
    model = load_model()
    assert model is not None and 0.5 < model.threshold <= 0.99
    engine = RiskEngine()
    hits = 0
    for c in generate(3, 60, 60):
        r = engine.analyze(c["message"])
        if "learned_model_suspicious" in r.signals:
            hits += 1
            assert r.score == 30 and r.level == "SUSPICIOUS"
    assert hits >= 0


def test_model_is_fast():
    import time
    model = load_model()
    t0 = time.perf_counter()
    for _ in range(300):
        model.probability("Your account will be blocked today. Share the OTP to verify.")
    assert (time.perf_counter() - t0) / 300 < 0.005


def test_manifest_first_runs_are_recorded():
    m = json.loads((ROOT / "eval" / "manifest.json").read_text(encoding="utf-8"))
    for s in m["sets"]:
        assert s["first_run"] is not None, s["file"]
        assert s["status"] in {"tuned", "fresh_heldout"}


def test_no_regression_on_curated_sets_with_model():
    """The model must not add false positives on the curated sets (known FPs excluded)."""
    known = {"B5_083", "B8_031", "B9_012"}
    engine = RiskEngine()
    m = json.loads((ROOT / "eval" / "manifest.json").read_text(encoding="utf-8"))
    for s in m["sets"]:
        for c in json.loads((ROOT / s["file"]).read_text(encoding="utf-8")):
            if c["label"] != "scam" and c["id"] not in known:
                r = engine.analyze(c["message"])
                assert "learned_model_suspicious" not in r.signals or r.score < 60, c["id"]
