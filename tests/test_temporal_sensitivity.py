"""Tests de la proposition de sensibilite temporelle de B (ml/temporal_sensitivity.py).

Donnees ARTIFICIELLES (ml/smoke_data.py:make_protocol_b_rows), sorties dans des dossiers
temporaires de pytest. Seuls deux points sont testes, comme demande :
1. la suppression effective des composantes temporelles (et d'elles seules) ;
2. la comparabilite des deux configurations avec le protocole B original.
"""
import copy
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.protocol_b import run_protocol_b  # noqa: E402
from ml.smoke_data import PROTOCOL_B_DATA_ORIGIN, make_protocol_b_rows  # noqa: E402
from ml.temporal_sensitivity import (  # noqa: E402
    NO_TIME,
    ORIGINAL,
    TIME_FEATURES,
    ReferenceMismatch,
    run_sensitivity,
)


def _run(tmp_path, rows=None, **kw):
    return run_sensitivity(rows if rows is not None else make_protocol_b_rows(),
                           out_dir=tmp_path / "b_temporal_ARTIFICIEL", data_origin=PROTOCOL_B_DATA_ORIGIN,
                           allow_validation_ambiguity=True, **kw)


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return _run(tmp_path_factory.mktemp("b_temporal"))


def _names(model):
    return [str(n) for n in model.named_steps["features"].get_feature_names_out()]


def _shift(ts: str, delta: timedelta) -> str:
    dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z") + delta
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}+0000"


# --------------------------------------------------------------------------- 1. suppression du temps
def test_exactly_the_four_time_features_are_removed(result):
    orig, no_time = _names(result["models"][ORIGINAL]), _names(result["models"][NO_TIME])
    assert [n for n in orig if n not in no_time] == list(TIME_FEATURES)
    assert no_time == [n for n in orig if n not in TIME_FEATURES]
    assert not any(n.startswith("time__") for n in no_time)
    assert result["models"][NO_TIME].named_steps["features"].named_transformers_["time"] == "drop"


def test_variant_ignores_timestamps_but_not_the_other_columns(tmp_path, result):
    """Decaler toutes les heures (+3 j 5 h 17 min) ne change rien a B_sans_temps."""
    rows = make_protocol_b_rows()
    for r in rows:
        r["timestamp"] = _shift(r["timestamp"], timedelta(days=3, hours=5, minutes=17))
    shifted = _run(tmp_path, rows)
    p0, p1 = result["predictions"], shifted["predictions"]
    assert list(p0["alert_id"]) == list(p1["alert_id"])
    np.testing.assert_array_equal(p0[f"rf_label_{NO_TIME}"], p1[f"rf_label_{NO_TIME}"])
    np.testing.assert_array_equal(p0[f"rf_proba_{NO_TIME}"], p1[f"rf_proba_{NO_TIME}"])
    # Controle : la meme transformation est bien vue par B_original (le temps y est lu).
    X = result["test"][["timestamp", "rule_description", "rule_groups", "command_line"]]
    Xs = shifted["test"][["timestamp", "rule_description", "rule_groups", "command_line"]]
    feats = result["models"][ORIGINAL].named_steps["features"]
    assert not np.array_equal(feats.transform(X), feats.transform(Xs))


# --------------------------------------------------------------------------- 2. comparabilite
def test_same_rows_labels_partitions_seed_and_hyperparameters(result):
    cfg, m = result["config"], result["metrics"]
    assert cfg["comparability"]["rf_params_identical"] is True
    assert result["models"][ORIGINAL].named_steps["rf"].get_params() == \
        result["models"][NO_TIME].named_steps["rf"].get_params()
    assert cfg["random_seed"] == 42 and cfg["validation_used"] is False and cfg["model_exported"] is False
    assert cfg["train_campaigns"] == [1, 2] and cfg["test_campaigns"] == [3]
    assert set(result["train"]["campaign"]) == {1, 2} and set(result["test"]["campaign"]) == {3}
    assert 99 not in set(result["train"]["campaign"]) | set(result["test"]["campaign"])
    supports = [{c: v["support_test"] for c, v in m["configs"][k]["per_class"].items()} for k in (ORIGINAL, NO_TIME)]
    assert supports[0] == supports[1]
    preds = pd.read_csv(Path(result["report_path"]).parent / "predictions_test.csv", dtype={"alert_id": str})
    assert {f"rf_label_{ORIGINAL}", f"rf_label_{NO_TIME}"} <= set(preds.columns)   # memes lignes, un fichier
    assert list(preds["alert_id"]) == list(result["test"]["alert_id"].astype(str))


def test_original_config_reproduces_protocol_b_and_expb_is_checked(tmp_path, result):
    exp_b = tmp_path / "expB_ARTIFICIEL"
    ref = run_protocol_b(make_protocol_b_rows(), out_dir=exp_b, model_path=tmp_path / "rf_b_ARTIFICIEL.joblib",
                         data_origin=PROTOCOL_B_DATA_ORIGIN, allow_validation_ambiguity=True)
    np.testing.assert_array_equal(ref["model"].predict_proba(result["test"][["timestamp", "rule_description",
                                                                             "rule_groups", "command_line"]]),
                                  result["models"][ORIGINAL].predict_proba(
                                      result["test"][["timestamp", "rule_description", "rule_groups",
                                                      "command_line"]]))
    checked = _run(tmp_path / "ok", exp_b=exp_b)
    assert checked["config"]["reference_expB"]["status"] == "verifiee"
    pred = pd.read_csv(exp_b / "predictions_test.csv", dtype={"alert_id": str})
    pred.loc[0, "rf_label"] = "benign" if pred.loc[0, "rf_label"] == "attack" else "attack"
    pred.to_csv(exp_b / "predictions_test.csv", index=False)
    with pytest.raises(ReferenceMismatch, match="reproduit pas"):
        _run(tmp_path / "ko", exp_b=exp_b)


def test_validation_rows_are_never_used(tmp_path, result):
    rows = copy.deepcopy(make_protocol_b_rows())
    for r in rows:
        if r["campaign"] == 99:
            r["command_line"] = "motpresentuniquementdansv"
            r["timestamp"] = _shift(r["timestamp"], timedelta(hours=7))
    other = _run(tmp_path, rows)
    for k in (ORIGINAL, NO_TIME):
        assert other["metrics"]["configs"][k] == result["metrics"]["configs"][k]
        assert "tfidf=motpresentuniquementdansv" not in _names(other["models"][k])
    assert json.loads((Path(other["report_path"]).parent / "config.json").read_text(encoding="utf-8"))[
        "validation_used"] is False
