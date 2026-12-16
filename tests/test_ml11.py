"""Tests ML-11 (protocole A sans rule_level) sur donnees ARTIFICIELLES.

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/test_ml11.py -v
Sorties dans des dossiers temporaires de pytest uniquement. Ces tests verifient le CODE.
"""
import json
import shutil
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.ml11 import (  # noqa: E402
    INTERPRETATION_NOTE,
    IncompatibleSplitError,
    main,
    rebuild_split,
    run_ml11,
)
from ml.protocol_a import fit_evaluate, run_protocol_a, select_protocol_a  # noqa: E402
from ml.smoke_data import PROTOCOL_A_DATA_ORIGIN, make_protocol_a_rows  # noqa: E402

ORIGIN = PROTOCOL_A_DATA_ORIGIN


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    base = tmp_path_factory.mktemp("ml11")
    a = run_protocol_a(make_protocol_a_rows(), out_dir=base / "expA_ARTIFICIEL", data_origin=ORIGIN)
    b = run_ml11(make_protocol_a_rows(), exp_a=base / "expA_ARTIFICIEL", out_dir=base / "ml11_ARTIFICIEL",
                 data_origin=ORIGIN)
    return {"base": base, "A": a, "ML11": b}


def _copy_exp_a(runs, tmp_path) -> Path:
    dst = tmp_path / "expA_copie"
    shutil.copytree(runs["base"] / "expA_ARTIFICIEL", dst)
    return dst


def _ml11(exp_a, tmp_path, rows=None):
    return run_ml11(rows if rows is not None else make_protocol_a_rows(), exp_a=exp_a,
                    out_dir=tmp_path / "ml11_ARTIFICIEL", data_origin=ORIGIN)


# --------------------------------------------------------------------------- meme decoupage
def test_same_rows_same_order_as_protocol_a(runs):
    a, b = runs["A"], runs["ML11"]
    assert list(b["train"]["alert_id"]) == list(a["train"]["alert_id"])   # ordre = memes plis
    assert list(b["test"]["alert_id"]) == list(a["test"]["alert_id"])


def test_only_rule_level_differs(runs):
    a, b = runs["A"], runs["ML11"]
    assert b["config"]["differences_vs_A"]["features_removed"] == ["rule_level__rule_level"] or \
        all("rule_level" in f for f in b["config"]["differences_vs_A"]["features_removed"])
    assert b["config"]["differences_vs_A"]["features_added"] == []
    assert not any("rule_level" in f for f in b["config"]["feature_names"])
    assert set(a["config"]["feature_names"]) - set(b["config"]["feature_names"]) == \
        {f for f in a["config"]["feature_names"] if "rule_level" in f}
    assert "rule_level" not in b["config"]["input_columns"]
    shared = b["config"]["shared_parameters"]
    assert shared["smote.k_neighbors"] == a["config"]["smote"]["k_neighbors"]
    assert shared["split.random_state"] == a["config"]["split"]["random_state"]


def test_control_with_rule_level_reproduces_protocol_a_exactly(runs):
    """Meme chemin de code avec include_rule_level=True -> exactement les resultats de A.

    Prouve que la seule difference entre A et ML-11 est la variable rule_level.
    """
    a = runs["A"]
    usable, _ = select_protocol_a(pd.DataFrame(make_protocol_a_rows()))
    split = pd.read_csv(runs["base"] / "expA_ARTIFICIEL" / "split_assignment.csv", dtype=str)
    train, test = rebuild_split(usable, split, random_state=42)
    ctrl = fit_evaluate(train, test, include_rule_level=True, random_state=42)
    for m, scores in ctrl["cv_report"].items():
        assert scores == a["metrics"]["cross_validation"][m]
    np.testing.assert_array_equal(ctrl["proba"], a["model"].predict_proba(a["test"][ctrl["input_columns"]]))


def test_outputs_and_interpretation(runs):
    out = runs["ML11"]["out_dir"]
    assert sorted(p.name for p in out.iterdir()) == \
        ["comparison_with_A.json", "config.json", "metrics.json", "predictions_test.csv",
         "ruleLevel_ablation.md"]
    cmp_ = json.loads((out / "comparison_with_A.json").read_text(encoding="utf-8"))
    assert cmp_["interpretation"] == INTERPRETATION_NOTE
    assert "ni le melange d'une meme execution" in INTERPRETATION_NOTE
    assert "derivee des regles" in INTERPRETATION_NOTE
    cfg = runs["ML11"]["config"]
    assert cfg["model_exported"] is False and cfg["artificial_data"] is True and cfg["banner"]
    assert set(cfg["reference_protocol_a"]["files_sha256"]) == {"config.json", "metrics.json",
                                                                "split_assignment.csv"}
    diag = runs["ML11"]["metrics"]["rule_description_a1_class"]
    assert 0.0 <= diag["test_rows_predictable_by_description_lookup"] <= 1.0


def test_deterministic(runs, tmp_path):
    again = _ml11(runs["base"] / "expA_ARTIFICIEL", tmp_path)
    assert again["metrics"]["cross_validation"] == runs["ML11"]["metrics"]["cross_validation"]
    assert again["metrics"]["test"] == runs["ML11"]["metrics"]["test"]


# --------------------------------------------------------------------------- refus
def _edit_split(exp_a: Path, fn) -> None:
    path = exp_a / "split_assignment.csv"
    df = pd.read_csv(path, dtype=str)
    fn(df).to_csv(path, index=False)


@pytest.mark.parametrize("case,match", [
    ("missing_alert", "absente"),
    ("extra_alert", "absente"),
    ("duplicate_alert", "en double"),
    ("bad_value", "inattendues"),
    ("moved_alert", "differe"),
    ("reordered_train", "differe"),
])
def test_incompatible_split_is_refused(runs, tmp_path, case, match):
    exp_a = _copy_exp_a(runs, tmp_path)

    def edit(df):
        if case == "missing_alert":
            return df.iloc[1:]
        if case == "extra_alert":
            return pd.concat([df, pd.DataFrame([{"alert_id": "1797999999.999999", "split": "train"}])])
        if case == "duplicate_alert":
            return pd.concat([df, df[df["split"] == "test"].iloc[:1].assign(split="train")])
        if case == "bad_value":
            return df.assign(split=df["split"].replace({"test": "validation"}))
        if case == "moved_alert":
            i = df.index[df["split"] == "test"][0]
            df.loc[i, "split"] = "train"
            return df
        tr, te = df[df["split"] == "train"], df[df["split"] == "test"]
        return pd.concat([tr.iloc[::-1], te])
    _edit_split(exp_a, edit)
    with pytest.raises(IncompatibleSplitError, match=match):
        _ml11(exp_a, tmp_path)


def test_different_data_is_refused(runs, tmp_path):
    rows = make_protocol_a_rows()
    rows[0]["command_line"] = (rows[0]["command_line"] or "") + " modifie"
    with pytest.raises(IncompatibleSplitError, match="empreinte"):
        _ml11(runs["base"] / "expA_ARTIFICIEL", tmp_path, rows)


@pytest.mark.parametrize("key,value,match", [
    (("smote", "k_neighbors"), 3, "smote.k_neighbors"),
    (("cross_validation", "n_splits"), 5, "n_splits"),
    (("random_forest", "n_estimators"), 50, "n_estimators"),
    (("include_rule_level",), False, "pas une configuration du protocole A"),
])
def test_different_parameters_are_refused(runs, tmp_path, key, value, match):
    exp_a = _copy_exp_a(runs, tmp_path)
    path = exp_a / "config.json"
    cfg = json.loads(path.read_text(encoding="utf-8"))
    target = cfg
    for k in key[:-1]:
        target = target[k]
    target[key[-1]] = value
    path.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(IncompatibleSplitError, match=match):
        _ml11(exp_a, tmp_path)


def test_missing_exp_a_is_refused(tmp_path):
    with pytest.raises(IncompatibleSplitError, match="absent"):
        _ml11(tmp_path / "rien", tmp_path)


# --------------------------------------------------------------------------- garde-fous
def test_artificial_cannot_write_in_results(runs):
    target = ROOT / "results" / "_garde_fou_ARTIFICIEL_ML11"
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        run_ml11(make_protocol_a_rows(), exp_a=runs["base"] / "expA_ARTIFICIEL", out_dir=target,
                 data_origin=ORIGIN)
    assert not target.exists()


def test_run_command_refuses_artificial_file(tmp_path):
    path = tmp_path / "ARTIFICIEL.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in make_protocol_a_rows()), encoding="utf-8")
    with pytest.raises(SystemExit, match="artificial"):
        main(["run", "--data", str(path), "--exp-a", str(tmp_path), "--out-dir", str(tmp_path / "o")])


# --------------------------------------------------------------------------- rapport ruleLevel_ablation.md
def test_ablation_report_is_written_with_provenance_and_limits(runs):
    report = runs["ML11"]["report_path"]
    assert report.name == "ruleLevel_ablation.md" and report.exists()
    text = report.read_text(encoding="utf-8")
    assert "DONNÉES ARTIFICIELLES" in text                        # banniere en tete et en fin
    for section in ("## Provenance", "## Validation croisée", "## Test", "## Diagnostics", "## Lecture et limites"):
        assert section in text
    assert runs["ML11"]["config"]["data_rows_sha256"] in text
    assert "ne prouve pas une détection indépendante" in text


def test_paired_fold_differences_match_cv_means(runs):
    cmp_ = runs["ML11"]["comparison"]
    for m, p in cmp_["cv_paired_fold_differences"].items():
        assert p["n_folds"] == 10 and len(p["per_fold"]) == 10
        assert p["folds_ml11_lower"] + p["folds_equal"] + p["folds_ml11_higher"] == 10
        assert p["mean"] == pytest.approx(cmp_["cv_mean"][m]["ML-11_minus_A"])


def test_artificial_report_cannot_go_to_results(runs, tmp_path):
    target = ROOT / "results" / "ruleLevel_ablation.md"
    existed = target.exists()
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        run_ml11(make_protocol_a_rows(), exp_a=runs["base"] / "expA_ARTIFICIEL",
                 out_dir=tmp_path / "ml11_ARTIFICIEL", data_origin=ORIGIN, report_path=target)
    assert target.exists() == existed
