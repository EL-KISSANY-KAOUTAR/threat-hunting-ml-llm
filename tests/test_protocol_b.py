"""Tests ML-05 : protocole B sur donnees ARTIFICIELLES (ml/smoke_data.py:make_protocol_b_rows).

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/test_protocol_b.py -v
Toutes les sorties vont dans des dossiers temporaires de pytest (jamais dans models/ ni results/).
Ces tests verifient le CODE ; ils ne disent rien des performances reelles.
"""
import copy
import csv
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.features import build_feature_pipeline  # noqa: E402
from ml.protocol_b import (  # noqa: E402
    ARTIFICIAL_BANNER,
    ValidationReservationAmbiguity,
    assign_protocol_b,
    is_artificial,
    load_c3_file,
    main,
    normalize_campaigns,
    run_protocol_b,
)
from ml.smoke_data import (  # noqa: E402
    PROTOCOL_B_DATA_ORIGIN,
    TEST_ONLY_WORD,
    make_protocol_b_rows,
    make_smoke_rows,
)


def _run(tmp_path, rows=None, **kw):
    return run_protocol_b(rows if rows is not None else make_protocol_b_rows(),
                          out_dir=tmp_path / "expB_ARTIFICIEL",
                          model_path=tmp_path / "rf_b_ARTIFICIEL.joblib",
                          data_origin=PROTOCOL_B_DATA_ORIGIN, allow_validation_ambiguity=True, **kw)


@pytest.fixture(scope="module")
def result(tmp_path_factory):
    return _run(tmp_path_factory.mktemp("protocol_b"))


# --------------------------------------------------------------------------- affectation
def test_train_is_campaigns_1_2_and_test_is_campaign_3(result):
    assert set(result["train"]["campaign"]) == {1, 2}
    assert set(result["test"]["campaign"]) == {3}


def test_unlabeled_and_validation_never_in_train_or_test(result):
    used = pd.concat([result["train"], result["test"]])
    assert (used["label_gt"] != "unlabeled").all()
    assert 99 not in set(used["campaign"])
    assert "validation" not in set(used["split"])
    sel = result["metrics"]["selection"]
    assert sel["excluded_unlabeled"] == 3
    # 2 lignes de campagne 99 + 1 ligne split=validation en campagne 2
    assert sel["excluded_validation_reserved"] == 3
    assert sel["excluded_validation_by_campaign"] == {"2": 1, "99": 2}
    assert (sel["rows_train"], sel["rows_test"]) == (15, 8)


def test_split_inconsistencies_are_reported_not_hidden(result):
    sel = result["metrics"]["selection"]
    text = " | ".join(sel["warnings"])
    assert "campagne 99 sans split=validation" in text
    assert "split=validation hors campagne 99" in text
    assert sel["split_disagreements"] == {"split=train->test": 1}
    # la ligne split=train de campagne 3 est bien en TEST (affectation par campagne)
    assert "train" in set(result["test"]["split"])


def test_alerts_and_runs_are_disjoint(result):
    tr, te = result["train"], result["test"]
    assert not set(tr["alert_id"]) & set(te["alert_id"])
    assert not set(tr["run_id"]) & set(te["run_id"])


def test_run_in_two_campaigns_is_refused():
    rows = make_protocol_b_rows()
    test_row = next(r for r in rows if r["campaign"] == 3 and r["label_gt"] == "attack")
    test_row["run_id"] = "ART-B-R1A"   # meme execution que la campagne 1
    with pytest.raises(ValueError, match="plusieurs campagnes"):
        assign_protocol_b(pd.DataFrame(rows), allow_validation_ambiguity=True)


def test_unknown_campaign_is_refused():
    rows = make_protocol_b_rows()
    r = next(r for r in rows if r["campaign"] == 3)
    r["campaign"], r["run_id"] = 4, "ART-B-R4"
    with pytest.raises(ValueError, match="campagne non prevue"):
        assign_protocol_b(pd.DataFrame(rows), allow_validation_ambiguity=True)


@pytest.mark.parametrize("train_c,test_c,msg", [
    ((1, 2), (2, 3), "communes"),
    ((1, 99), (3,), "validation V"),
    ((1, 2), (), "au moins"),
])
def test_bad_campaign_configuration_is_refused(train_c, test_c, msg):
    with pytest.raises(ValueError, match=msg):
        assign_protocol_b(pd.DataFrame(make_protocol_b_rows()), train_campaigns=train_c,
                          test_campaigns=test_c, allow_validation_ambiguity=True)


def test_missing_class_in_test_is_refused(tmp_path):
    rows = [r for r in make_protocol_b_rows() if not (r["campaign"] == 3 and r["label_gt"] == "benign")]
    with pytest.raises(ValueError, match="test insuffisant"):
        _run(tmp_path, rows)


def _clean_rows():
    """Lignes artificielles SANS ambiguite de validation (le desaccord split=train reste)."""
    rows = make_protocol_b_rows()
    for r in rows:
        if r["campaign"] == 99:
            r["split"] = "validation"
        elif r["split"] == "validation":
            r["split"] = "unassigned"
    return rows


@pytest.mark.parametrize("case", ["c99_without_validation", "validation_outside_c99"])
def test_validation_ambiguity_blocks_by_default(case):
    rows = _clean_rows()
    if case == "c99_without_validation":
        next(r for r in rows if r["campaign"] == 99)["split"] = "test"
    else:
        next(r for r in rows if r["campaign"] == 2 and r["label_gt"] == "attack")["split"] = "validation"
    with pytest.raises(ValidationReservationAmbiguity, match="bloquee"):
        assign_protocol_b(pd.DataFrame(rows))


def test_split_disagreement_alone_does_not_block():
    _, test, sel = assign_protocol_b(pd.DataFrame(_clean_rows()))
    assert sel["split_disagreements"] == {"split=train->test": 1}
    assert len(sel["warnings"]) == 1 and len(test) == 8


def test_ambiguity_override_refused_for_real_data(tmp_path):
    rows = _clean_rows()
    for r in rows:   # retire le marqueur : se presente comme des donnees reelles
        r["rule_description"] = r["rule_description"].replace("[ARTIFICIEL] ", "")
    assert not is_artificial(rows)
    with pytest.raises(ValueError, match="reserve aux donnees artificielles"):
        run_protocol_b(rows, out_dir=tmp_path / "o", model_path=tmp_path / "m.joblib",
                       data_origin="test", allow_validation_ambiguity=True)


# --------------------------------------------------------------------------- type de campaign
def test_campaign_float_from_parquet_is_converted_and_counted():
    rows = make_protocol_b_rows()
    for r in rows:
        if r["campaign"] is not None:
            r["campaign"] = float(r["campaign"])
    report = normalize_campaigns(rows)
    assert report["types_seen"] == {"NoneType": 3, "float": 26}
    assert report["converted_float_to_int"] == 26
    assert all(isinstance(r["campaign"], int) for r in rows if r["campaign"] is not None)


@pytest.mark.parametrize("bad", [1.5, "3", True])
def test_campaign_bad_type_is_refused(bad):
    rows = make_protocol_b_rows()
    rows[0]["campaign"] = bad
    with pytest.raises(ValueError, match="n'est pas un entier"):
        normalize_campaigns(rows)


# --------------------------------------------------------------------------- modele
def test_rule_level_not_used(result):
    assert result["metadata"]["include_rule_level"] is False
    assert not any("rule_level" in n for n in result["metadata"]["feature_names"])
    assert "rule_level" not in result["metadata"]["inference_input_columns"]


def test_preprocessing_fitted_on_train_only(result):
    model = result["model"]
    vocab = model.named_steps["features"].named_transformers_["cmd"].vectorizer_.vocabulary_
    assert TEST_ONLY_WORD not in vocab
    expected = build_feature_pipeline(include_rule_level=False).fit(result["train"])
    assert list(model.named_steps["features"].get_feature_names_out()) == \
        list(expected.get_feature_names_out())


def test_deterministic_with_same_seed(tmp_path, result):
    again = _run(tmp_path)
    X = result["test"]
    np.testing.assert_array_equal(result["model"].predict_proba(X), again["model"].predict_proba(X))


def test_outputs_written_and_marked_artificial(result):
    out = Path(result["metadata"]["results_dir"])
    for name in ("config.json", "metrics.json", "predictions_test.csv"):
        assert (out / name).exists()
    cfg = json.loads((out / "config.json").read_text(encoding="utf-8"))
    assert cfg["artificial_data"] is True and cfg["banner"] == ARTIFICIAL_BANNER
    assert cfg["protocol"] == "B" and cfg["split_column_used_for_assignment"] is False
    card = result["model_path"].with_name("rf_b_ARTIFICIEL.card.md").read_text(encoding="utf-8")
    assert ARTIFICIAL_BANNER in card
    preds = pd.read_csv(out / "predictions_test.csv")
    assert len(preds) == 8 and set(preds["campaign"]) == {3}


# --------------------------------------------------------------------------- garde-fous
@pytest.mark.parametrize("model_name", ["rf_v1.joblib", "sub/rf_v1_test.joblib"])
def test_artificial_data_cannot_write_rf_v1(tmp_path, model_name):
    with pytest.raises(ValueError, match="rf_v1"):
        run_protocol_b(make_protocol_b_rows(), out_dir=tmp_path / "o",
                       model_path=tmp_path / model_name, data_origin="test")


def test_artificial_data_cannot_write_in_models_dir(tmp_path):
    target = ROOT / "models" / "rf_b_ARTIFICIEL.joblib"
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        run_protocol_b(make_protocol_b_rows(), out_dir=tmp_path / "o",
                       model_path=target, data_origin="test")
    assert not target.exists()


def test_run_command_refuses_artificial_file(tmp_path):
    path = tmp_path / "ARTIFICIEL.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in make_protocol_b_rows()), encoding="utf-8")
    with pytest.raises(SystemExit, match="artificial"):
        main(["run", "--data", str(path), "--out-dir", str(tmp_path / "o"),
              "--model-out", str(tmp_path / "m.joblib")])


def test_is_artificial():
    assert is_artificial(make_protocol_b_rows())
    assert not is_artificial([{"rule_description": "Windows Logon Success"}])


# --------------------------------------------------------------------------- lecture fichier
def test_csv_roundtrip_gives_same_selection(tmp_path, result):
    rows = make_protocol_b_rows()
    path = tmp_path / "ARTIFICIEL_c3.csv"
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        for r in rows:
            w.writerow({k: ";".join(v) if isinstance(v, list) else ("" if v is None else v)
                        for k, v in r.items()})
    loaded = load_c3_file(path)
    assert [r["campaign"] for r in loaded] == [r["campaign"] for r in rows]
    _, _, sel = assign_protocol_b(pd.DataFrame(loaded), allow_validation_ambiguity=True)
    assert sel == result["metrics"]["selection"]


# --------------------------------------------------------------------------- service E4 / C4
def test_worker_loads_model_and_writes_valid_c4(result):
    from jsonschema import Draft202012Validator

    sys.path.insert(0, str(ROOT / "tools"))
    import validate
    from ml.worker import SklearnModel, build_c4

    model = SklearnModel(result["model_path"])
    assert model.version == "rf_b_ARTIFICIEL" and model.include_rule_level is False
    schema = Draft202012Validator(validate.load_schema("C4"))
    alerts = sorted((ROOT / "fixtures" / "c1_alerts").glob("*.json"))
    assert alerts
    for p in alerts:
        doc = build_c4(json.loads(p.read_text(encoding="utf-8")), model, "benign")
        assert doc["status"] == "done", doc
        assert not list(schema.iter_errors(doc))


# --------------------------------------------------------------------------- non-regression
def test_smoke_rows_unchanged():
    """make_smoke_rows ne doit pas changer (empreinte documentee dans le journal des preuves)."""
    from ml.train import data_fingerprint
    assert data_fingerprint(make_smoke_rows()) == \
        "67531e0ec6b862ea46f094df7d1f24e5d721011ea7a2db04384699051032ef92"
    assert copy.deepcopy(make_smoke_rows()) == make_smoke_rows()


def test_model_file_loads_with_joblib(result):
    model = joblib.load(result["model_path"])
    assert list(model.classes_) == ["attack", "benign"]


def test_results_dir_is_portable_inside_repo(tmp_path):
    """results_dir des metadonnees : relatif a la racine du depot s'il s'y trouve, absolu sinon."""
    from ml.protocol_b import ROOT, portable_path
    assert portable_path(ROOT / "results" / "expB") == "results/expB"
    assert portable_path(tmp_path / "expB") == str(tmp_path / "expB")
