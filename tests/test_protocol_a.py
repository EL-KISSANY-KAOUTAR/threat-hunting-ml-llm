"""Tests ML-04 : protocole A sur donnees ARTIFICIELLES (ml/smoke_data.py:make_protocol_a_rows).

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/test_protocol_a.py -v
Sorties dans des dossiers temporaires de pytest uniquement. Ces tests verifient le CODE ;
ils ne disent rien des performances reelles.
"""
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.model_selection import StratifiedKFold, cross_validate

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.features import INPUT_COLUMNS  # noqa: E402
from ml.protocol_a import (  # noqa: E402
    ARTIFICIAL_BANNER,
    CLASSES,
    CV_FOLDS,
    InsufficientDataError,
    build_protocol_a_pipeline,
    main,
    run_protocol_a,
    select_protocol_a,
    split_protocol_a,
)
from ml.protocol_b import ValidationReservationAmbiguity  # noqa: E402
from ml.smoke_data import PROTOCOL_A_DATA_ORIGIN, make_protocol_a_rows  # noqa: E402

X_COLS = list(INPUT_COLUMNS) + ["rule_level"]


def _run(tmp_path, rows=None):
    return run_protocol_a(rows if rows is not None else make_protocol_a_rows(),
                          out_dir=tmp_path / "expA_ARTIFICIEL", data_origin=PROTOCOL_A_DATA_ORIGIN)


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return _run(tmp_path_factory.mktemp("protocol_a"))


# --------------------------------------------------------------------------- selection
def test_unlabeled_kept_and_validation_excluded(result):
    sel = result["metrics"]["selection"]
    used = pd.concat([result["train"], result["test"]])
    assert "unlabeled" in set(used["label_gt"])            # cible a1_class, pas label_gt
    assert sel["rows_used_by_label_gt"]["unlabeled"] == 8
    assert 99 not in set(used["campaign"].dropna())
    assert "validation" not in set(used["split"])
    assert sel["excluded_validation_reserved"] == 3 and sel["rows_used"] == 80
    assert sel["label_gt_used"] is False


@pytest.mark.parametrize("case", ["c99_without_validation", "validation_outside_c99"])
def test_validation_ambiguity_blocks(case):
    rows = make_protocol_a_rows()
    if case == "c99_without_validation":
        next(r for r in rows if r["campaign"] == 99)["split"] = "train"
    else:
        rows[0]["split"] = "validation"
    with pytest.raises(ValidationReservationAmbiguity, match="bloquee"):
        select_protocol_a(pd.DataFrame(rows))


def test_a1_class_inconsistent_with_rule_level_is_refused():
    rows = make_protocol_a_rows()
    rows[0]["a1_class"] = "high"     # rule_level 3 -> devrait etre low
    with pytest.raises(ValueError, match="seuils de C3"):
        select_protocol_a(pd.DataFrame(rows))


# --------------------------------------------------------------------------- decoupage
def test_stratified_80_20_and_disjoint_alerts(result):
    tr, te = result["train"], result["test"]
    assert (len(tr), len(te)) == (64, 16)
    assert not set(tr["alert_id"]) & set(te["alert_id"])
    assert dict(Counter(te["a1_class"])) == {"low": 8, "medium": 5, "high": 3}


def test_split_assignment_file_is_reusable_for_ml11(result):
    split = pd.read_csv(result["out_dir"] / "split_assignment.csv", dtype=str)
    assert set(split.loc[split["split"] == "test", "alert_id"]) == set(result["test"]["alert_id"])
    usable, _ = select_protocol_a(pd.DataFrame(make_protocol_a_rows()))
    _, te2 = split_protocol_a(usable)
    assert set(te2["alert_id"]) == set(result["test"]["alert_id"])   # meme graine -> meme decoupage


def test_deterministic(tmp_path, result):
    again = _run(tmp_path)
    assert again["metrics"]["cross_validation"] == result["metrics"]["cross_validation"]
    np.testing.assert_array_equal(again["model"].predict_proba(result["test"][X_COLS]),
                                  result["model"].predict_proba(result["test"][X_COLS]))


# --------------------------------------------------------------------------- pipeline par pli
def test_preprocessing_and_smote_fitted_on_each_fold_train_only(result):
    train = result["train"].copy()
    word = "motuniquedansunseulpliartificiel"
    idx = int(train.index[train["command_line"].notna()][0])
    train.loc[idx, "command_line"] = f"{train.loc[idx, 'command_line']} {word}"
    X, y = train[X_COLS], train["a1_class"]
    skf = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=42)
    cv = cross_validate(build_protocol_a_pipeline(), X, y, cv=skf, return_estimator=True,
                        return_indices=True, scoring="f1_macro")
    seen_in_val = 0
    for est, tr_idx, val_idx in zip(cv["estimator"], cv["indices"]["train"], cv["indices"]["test"]):
        vocab = est.named_steps["features"].named_transformers_["cmd"].vectorizer_.vocabulary_
        # Pretraitement : le mot n'est appris que si la ligne est dans l'entrainement du pli.
        assert (word in vocab) == (idx in set(tr_idx))
        seen_in_val += idx in set(val_idx)
        # SMOTE : quantites calculees sur l'entrainement du pli seulement.
        counts = Counter(np.asarray(y)[tr_idx])
        top = max(counts.values())
        expected = {c: top - n for c, n in counts.items() if n < top}
        assert est.named_steps["smote"].sampling_strategy_ == expected
    assert seen_in_val == 1


def test_smote_not_applied_to_test(result):
    m = result["metrics"]
    assert m["support_train_after_smote"] == {"low": 32, "medium": 32, "high": 32}
    assert sum(m["test"]["per_class"][c]["support_test"] for c in CLASSES) == len(result["test"]) == 16


def test_smote_count_uses_clone_and_never_refits_model_step(tmp_path, monkeypatch):
    """ML-08 1.4 (relecture E4, 16/12) : le comptage apres SMOTE passe par un clone ;
    l'etape SMOTE du modele n'est ajustee qu'une fois (par model.fit), et le modele
    obtenu est identique a un pipeline ajuste seul sur les memes 80 %."""
    from imblearn.over_sampling import SMOTE
    calls = []
    original = SMOTE.fit_resample

    def spy(self, X, y, **kw):
        calls.append(self)                       # l'objet, pas id() : un id peut etre reutilise
        return original(self, X, y, **kw)

    monkeypatch.setattr(SMOTE, "fit_resample", spy)
    res = _run(tmp_path)
    model_step = res["model"].named_steps["smote"]
    assert sum(c is model_step for c in calls) == 1     # model.fit uniquement
    assert len(calls) == CV_FOLDS + 2            # 10 plis (clones), model.fit, clone de comptage
    monkeypatch.undo()
    ref = build_protocol_a_pipeline().fit(res["train"][X_COLS], res["train"]["a1_class"])
    np.testing.assert_array_equal(ref.predict_proba(res["test"][X_COLS]),
                                  res["model"].predict_proba(res["test"][X_COLS]))
    assert res["metrics"]["support_train_after_smote"] == {"low": 32, "medium": 32, "high": 32}


def test_rule_level_included(result):
    assert result["config"]["include_rule_level"] is True
    assert any("rule_level" in n for n in result["config"]["feature_names"])
    # Parametre interne prepare pour ML-11 : meme pipeline sans rule_level.
    p = build_protocol_a_pipeline(include_rule_level=False).fit(result["train"][X_COLS],
                                                                result["train"]["a1_class"])
    assert not any("rule_level" in n for n in p.named_steps["features"].get_feature_names_out())


# --------------------------------------------------------------------------- effectifs
def test_too_few_rows_for_10_folds_is_explained(tmp_path):
    rows = make_protocol_a_rows()
    high = [r for r in rows if r["a1_class"] == "high" and r["campaign"] != 99]
    drop = {r["alert_id"] for r in high[8:]}            # 8 high -> 6 en entrainement
    with pytest.raises(InsufficientDataError, match="10 plis impossible"):
        _run(tmp_path, [r for r in rows if r["alert_id"] not in drop])


def test_missing_class_is_not_silently_dropped(tmp_path):
    rows = [r for r in make_protocol_a_rows() if r["a1_class"] != "high"]
    with pytest.raises(InsufficientDataError, match="pas reduit automatiquement"):
        _run(tmp_path, rows)


# --------------------------------------------------------------------------- sorties / garde-fous
def test_outputs_marked_artificial_and_no_model_exported(result):
    out = result["out_dir"]
    assert sorted(p.name for p in out.iterdir()) == \
        ["config.json", "metrics.json", "predictions_test.csv", "split_assignment.csv"]
    cfg = json.loads((out / "config.json").read_text(encoding="utf-8"))
    assert cfg["banner"] == ARTIFICIAL_BANNER and cfg["artificial_data"] is True
    assert cfg["model_exported"] is False
    assert "imbalanced-learn" in cfg["versions"]
    lk = result["metrics"]["leakage_transparency"]
    assert lk["a1_class_derived_from_rule_level"] and lk["rule_level_in_features"]


def test_artificial_cannot_write_in_results(tmp_path):
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        run_protocol_a(make_protocol_a_rows(), out_dir=ROOT / "results" / "_garde_fou_ARTIFICIEL_A",
                       data_origin=PROTOCOL_A_DATA_ORIGIN)
    assert not (ROOT / "results" / "_garde_fou_ARTIFICIEL_A").exists()


def test_artificial_protocol_b_cannot_write_in_results(tmp_path):
    from ml.protocol_b import run_protocol_b
    from ml.smoke_data import make_protocol_b_rows
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        run_protocol_b(make_protocol_b_rows(), out_dir=ROOT / "results" / "_garde_fou_ARTIFICIEL_B",
                       model_path=tmp_path / "m.joblib", data_origin="test",
                       allow_validation_ambiguity=True)
    assert not (ROOT / "results" / "_garde_fou_ARTIFICIEL_B").exists()


def test_run_command_refuses_artificial_file(tmp_path):
    path = tmp_path / "ARTIFICIEL.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in make_protocol_a_rows()), encoding="utf-8")
    with pytest.raises(SystemExit, match="artificial"):
        main(["run", "--data", str(path), "--out-dir", str(tmp_path / "o")])
