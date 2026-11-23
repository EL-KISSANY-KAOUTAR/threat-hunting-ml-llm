"""Tests ML-02 : banc Random Forest, smoke test sur donnees ARTIFICIELLES.

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/ -v
Toutes les sorties sont ecrites dans un dossier temporaire (jamais dans models/).
"""
import copy
import json
import subprocess
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.features import build_feature_pipeline  # noqa: E402
from ml.smoke_data import TEST_ONLY_WORD, make_smoke_rows  # noqa: E402
from ml.train import (  # noqa: E402
    N_ESTIMATORS,
    RANDOM_SEED,
    SMOKE_BANNER,
    check_c3_rows,
    predict_label_and_proba,
    run_smoke,
    select_rows,
    train_and_evaluate,
)


@pytest.fixture(scope="module")
def smoke(tmp_path_factory):
    return run_smoke(tmp_path_factory.mktemp("smoke"))


def smoke_frame():
    return pd.DataFrame(make_smoke_rows())


def test_jeu_artificiel_conforme_a_c3_et_identifie():
    rows = make_smoke_rows()
    check_c3_rows(rows)  # leve une erreur si une ligne viole C3
    assert all(r["rule_description"].startswith("[ARTIFICIEL]") for r in rows)
    assert make_smoke_rows() == rows  # deterministe


# --------------------------------------------------------------------------- selection
def test_unlabeled_exclues_et_jamais_converties():
    df = smoke_frame()
    train, test, report = select_rows(df, "label_gt")
    assert report["excluded_unlabeled"] == (df["label_gt"] == "unlabeled").sum() == 3
    assert report["excluded_unlabeled_by_split"] == {"test": 1, "train": 2}
    assert "unlabeled" not in set(train["label_gt"]) | set(test["label_gt"])
    # Le nombre de benign est exactement celui des lignes benign d'origine.
    for part, split in ((train, "train"), (test, "test")):
        src = df[(df["split"] == split) & (df["label_gt"] == "benign")]
        assert (part["label_gt"] == "benign").sum() == len(src)


def test_validation_et_unassigned_ignorees_sans_reaffectation():
    train, test, report = select_rows(smoke_frame(), "label_gt")
    assert report["ignored_other_splits"] == {"unassigned": 1, "validation": 1}
    assert set(train["split"]) == {"train"} and set(test["split"]) == {"test"}
    assert report["rows_train"] == len(train) == 16
    assert report["rows_test"] == len(test) == 8


# --------------------------------------------------------------------------- refus
def _rows_without(label, split):
    return [r for r in make_smoke_rows() if not (r["label_gt"] == label and r["split"] == split)]


def test_refus_si_train_sans_les_deux_classes(tmp_path):
    with pytest.raises(ValueError, match=r"train insuffisant.*\['benign'\]"):
        train_and_evaluate(_rows_without("benign", "train"), target="label_gt",
                           include_rule_level=False, out_dir=tmp_path,
                           model_version="t", data_origin="ARTIFICIEL")
    assert not (tmp_path / "t.joblib").exists()


def test_refus_si_test_sans_les_deux_classes(tmp_path):
    with pytest.raises(ValueError, match=r"test insuffisant.*\['attack'\]"):
        train_and_evaluate(_rows_without("attack", "test"), target="label_gt",
                           include_rule_level=False, out_dir=tmp_path,
                           model_version="t", data_origin="ARTIFICIEL")


def test_refus_si_aucune_ligne_etiquetee(tmp_path):
    rows = [r for r in make_smoke_rows() if r["label_gt"] == "unlabeled"]
    with pytest.raises(ValueError, match="train vide"):
        train_and_evaluate(rows, target="label_gt", include_rule_level=False,
                           out_dir=tmp_path, model_version="t", data_origin="ARTIFICIEL")


def test_refus_si_ligne_non_conforme_a_c3(tmp_path):
    rows = make_smoke_rows()
    rows[0] = {**rows[0], "label_gt": "benin"}  # [ARTIFICIEL] valeur hors contrat
    with pytest.raises(ValueError, match="contrat C3"):
        train_and_evaluate(rows, target="label_gt", include_rule_level=False,
                           out_dir=tmp_path, model_version="t", data_origin="ARTIFICIEL")


def test_refus_cible_non_prise_en_charge():
    with pytest.raises(ValueError, match="cible non prise en charge"):
        select_rows(smoke_frame(), "a1_class")


# --------------------------------------------------------------------------- entrainement
def test_entrainement_et_prediction(smoke):
    model = smoke["model"]
    _, test, _ = select_rows(smoke_frame(), "label_gt")
    labels, proba = predict_label_and_proba(model, test)
    assert len(labels) == len(proba) == len(test)
    assert set(labels) <= {"attack", "benign"}
    rf = model.named_steps["rf"]
    assert rf.n_estimators == N_ESTIMATORS == 100
    assert rf.random_state == RANDOM_SEED
    assert "level__rule_level" not in smoke["metadata"]["feature_names"]


def test_le_pipeline_n_apprend_que_sur_train(smoke):
    train, _, _ = select_rows(smoke_frame(), "label_gt")
    names = smoke["metadata"]["feature_names"]
    expected = build_feature_pipeline(include_rule_level=False).fit(train)
    assert names == list(expected.named_steps["features"].get_feature_names_out())
    assert not any(TEST_ONLY_WORD in n for n in names)
    assert smoke["model"].named_steps["rf"].n_features_in_ == len(names)


def test_resultats_reproductibles(tmp_path):
    a = run_smoke(tmp_path / "a")
    b = run_smoke(tmp_path / "b")
    _, test, _ = select_rows(smoke_frame(), "label_gt")
    np.testing.assert_array_equal(a["model"].predict_proba(test), b["model"].predict_proba(test))
    assert a["metadata"]["data_sha256"] == b["metadata"]["data_sha256"]


# --------------------------------------------------------------------------- rf_proba
def test_rf_proba_est_la_probabilite_de_la_classe_predite(smoke):
    model = smoke["model"]
    _, test, _ = select_rows(smoke_frame(), "label_gt")
    labels, rf_proba = predict_label_and_proba(model, test)
    full = model.predict_proba(test)
    classes = list(model.classes_)
    np.testing.assert_array_equal(labels, model.predict(test))
    for i, label in enumerate(labels):
        assert rf_proba[i] == full[i, classes.index(label)] == full[i].max()


def test_rf_proba_suit_l_ordre_reel_de_classes_():
    """[ARTIFICIEL] modele factice dont attack est la PREMIERE colonne inverse."""
    class FakeModel:
        classes_ = np.array(["benign", "attack"])

        def predict_proba(self, X):
            return np.array([[0.2, 0.8], [0.7, 0.3]])

    labels, proba = predict_label_and_proba(FakeModel(), None)
    assert labels.tolist() == ["attack", "benign"]
    assert proba.tolist() == [0.8, 0.7]


# --------------------------------------------------------------------------- sorties
def test_metriques_produites(smoke, tmp_path_factory):
    path = smoke["model_path"].with_name("rf_smoke.metrics.json")
    m = json.loads(path.read_text(encoding="utf-8"))
    assert m == smoke["metrics"]
    assert m["banner"] == SMOKE_BANNER
    assert m["class_order"] == ["attack", "benign"]
    for c in ("attack", "benign"):
        assert set(m["per_class"][c]) == {"precision", "recall", "f1", "support_test"}
        assert m["per_class"][c]["support_test"] == 4
    assert m["support_train"] == {"attack": 8, "benign": 8}
    cm = np.array(m["confusion_matrix"]["values"])
    assert cm.shape == (2, 2) and cm.sum() == 8
    assert m["selection"]["excluded_unlabeled"] == 3


def test_metadonnees_produites(smoke):
    path = smoke["model_path"].with_name("rf_smoke.metadata.json")
    meta = json.loads(path.read_text(encoding="utf-8"))
    assert meta["banner"] == SMOKE_BANNER
    assert meta["target"] == "label_gt"
    assert meta["classes_"] == list(smoke["model"].classes_)
    assert meta["include_rule_level"] is False
    assert meta["random_seed"] == 42 and meta["rf_params"]["n_estimators"] == 100
    assert meta["inference_input_columns"] == ["timestamp", "rule_description",
                                               "rule_groups", "command_line"]
    assert set(meta["versions"]) == {"python", "scikit-learn", "pandas", "numpy", "scipy", "joblib"}
    assert meta["data_origin"].startswith("ARTIFICIEL")
    assert len(meta["data_sha256"]) == 64 and len(meta["model_sha256"]) == 64
    assert meta["feature_names"]


# --------------------------------------------------------------------------- rechargement
def test_rechargement_meme_processus(smoke):
    _, test, _ = select_rows(smoke_frame(), "label_gt")
    reloaded = joblib.load(smoke["model_path"])
    a = predict_label_and_proba(smoke["model"], test)
    b = predict_label_and_proba(reloaded, test)
    np.testing.assert_array_equal(a[0], b[0])
    np.testing.assert_array_equal(a[1], b[1])


def test_rechargement_dans_un_nouveau_processus(smoke, tmp_path):
    """Simule le service de E4 : nouvel interpreteur, entree C3 SANS etiquettes."""
    _, test, _ = select_rows(smoke_frame(), "label_gt")
    columns = smoke["metadata"]["inference_input_columns"]
    rows = copy.deepcopy(test[columns].to_dict(orient="records"))
    rows_path = tmp_path / "rows.json"
    rows_path.write_text(json.dumps(rows), encoding="utf-8")
    code = (
        "import json, joblib, pandas as pd; "
        f"m = joblib.load(r'{smoke['model_path']}'); "
        f"X = pd.DataFrame(json.load(open(r'{rows_path}', encoding='utf-8'))); "
        "p = m.predict_proba(X); i = p.argmax(1); "
        "print(json.dumps({'classes': list(map(str, m.classes_)), "
        "'labels': [str(m.classes_[k]) for k in i], "
        "'proba': [float(p[n, k]) for n, k in enumerate(i)]}))"
    )
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True,
                         text=True, check=True)
    got = json.loads(out.stdout)
    labels, proba = predict_label_and_proba(smoke["model"], test)
    assert got["classes"] == smoke["metadata"]["classes_"]
    assert got["labels"] == labels.tolist()
    assert got["proba"] == proba.tolist()
