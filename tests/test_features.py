"""Tests ML-01 : pipeline de caracteristiques sur des lignes C3.

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/ -v

Donnees utilisees :
- fixtures/c3_dataset_example.csv (Sara, DATA-01), lue avec tools/validate.py
  comme pour les tests de contrats ;
- quelques lignes ARTIFICIELLES construites ici (fonction ``artificial_row``),
  marquees "[ARTIFICIEL]" : elles servent seulement a tester le code.
Aucune vraie etiquette n'est creee : les tests ne lisent jamais label_gt.
"""
import subprocess
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from ml.features import (  # noqa: E402
    FORBIDDEN_COLUMNS,
    build_feature_pipeline,
    feature_names,
)
from validate import load_documents, load_schema, validate  # noqa: E402

C3_FIXTURE = ROOT / "fixtures" / "c3_dataset_example.csv"


# --------------------------------------------------------------------------- donnees
def c3_fixture() -> pd.DataFrame:
    """Les 3 lignes de la fixture C3 (1 synthetique + 2 reelles unlabeled)."""
    docs = [d for _, d in load_documents(C3_FIXTURE, load_schema("C3"))]
    return pd.DataFrame(docs)


def artificial_row(**overrides) -> dict:
    """[ARTIFICIEL] ligne conforme a C3, uniquement pour les tests."""
    row = {
        "alert_id": "1799999999.000001",
        "timestamp": "2026-11-26T10:00:00.000+0000",
        "agent_name": "SOC-ENDPOINT",
        "rule_id": "999999",
        "rule_level": 5,
        "rule_description": "[ARTIFICIEL] description de test",
        "rule_groups": ["windows"],
        "mitre_ids": [],
        "event_id": None,
        "command_line": None,
        "image": None,
        "parent_image": None,
        "user": None,
        "run_id": None,
        "campaign": None,
        "label_gt": "unlabeled",
        "a1_class": "low",
        "split": "unassigned",
    }
    row.update(overrides)
    return row


def frame(*rows: dict) -> pd.DataFrame:
    return pd.DataFrame(list(rows))


def fitted(include_rule_level=True, data=None):
    pipe = build_feature_pipeline(include_rule_level=include_rule_level)
    pipe.fit(c3_fixture() if data is None else data)
    return pipe


def columns_with_prefix(pipe, prefix):
    return [i for i, n in enumerate(feature_names(pipe)) if n.startswith(prefix)]


def test_la_fixture_c3_utilisee_respecte_le_contrat():
    n, errors = validate("C3", [C3_FIXTURE])
    assert n == 3 and errors == []


# --------------------------------------------------------------------------- 1. temps UTC
def test_composantes_temporelles_de_la_fixture():
    pipe = fitted()
    X = pipe.transform(c3_fixture())
    names = feature_names(pipe)
    got = X[:, [names.index(f"time__{c}") for c in ("month", "day", "hour", "minute")]]
    # 2026-11-26T10:03:12+0000 ; 2026-11-21T19:39:03.600+0000 ; 2026-11-21T19:41:29.270+0000
    assert got.tolist() == [[11, 26, 10, 3], [11, 21, 19, 39], [11, 21, 19, 41]]


def test_les_fuseaux_sont_convertis_en_utc():
    data = frame(
        artificial_row(timestamp="2026-12-31T23:30:00-02:00"),  # = 2027-01-01 01:30 UTC
        artificial_row(timestamp="2026-11-26T00:15:00+01:00"),  # = 2026-11-25 23:15 UTC
        artificial_row(timestamp="2026-11-26T10:03:12Z"),
    )
    pipe = fitted(data=data)
    names = feature_names(pipe)
    X = pipe.transform(data)
    got = X[:, [names.index(f"time__{c}") for c in ("month", "day", "hour", "minute")]]
    assert got.tolist() == [[1, 1, 1, 30], [11, 25, 23, 15], [11, 26, 10, 3]]


# --------------------------------------------------------------------------- 2. commandes nulles
def test_commande_nulle_donne_une_ligne_tfidf_a_zero():
    pipe = fitted()
    X = pipe.transform(c3_fixture())
    tfidf = columns_with_prefix(pipe, "cmd__")
    assert tfidf, "la ligne synthetique a une commande : un vocabulaire doit etre appris"
    assert X[0, tfidf].sum() > 0           # ligne avec commande
    assert np.all(X[1:, tfidf] == 0)        # lignes reelles sans commande (null)


def test_corpus_d_entrainement_entierement_vide():
    train = frame(artificial_row(command_line=None), artificial_row(command_line=""))
    pipe = fitted(data=train)
    cmd = pipe.named_steps["features"].named_transformers_["cmd"]
    assert cmd.vocabulary_empty_ is True
    assert columns_with_prefix(pipe, "cmd__") == []
    test = frame(artificial_row(command_line="[ARTIFICIEL] powershell -enc AAAA"))
    X_train, X_test = pipe.transform(train), pipe.transform(test)
    assert X_train.shape[1] == X_test.shape[1] == len(feature_names(pipe))


# --------------------------------------------------------------------------- 3. inconnus
def test_description_et_groupes_inconnus_ignores():
    pipe = fitted()
    test = frame(artificial_row(
        rule_description="[ARTIFICIEL] description jamais vue",
        rule_groups=["windows", "ARTIFICIEL_groupe_inconnu"],
    ))
    X = pipe.transform(test)
    names = feature_names(pipe)
    desc = columns_with_prefix(pipe, "description__")
    assert np.all(X[0, desc] == 0)
    groups = {names[i]: X[0, i] for i in columns_with_prefix(pipe, "groups__")}
    assert groups["groups__group=windows"] == 1
    assert sum(groups.values()) == 1
    assert not any("inconnu" in n for n in names)


def test_plusieurs_groupes_par_alerte():
    pipe = fitted()
    X = pipe.transform(c3_fixture())
    names = feature_names(pipe)
    row0 = {names[i] for i in columns_with_prefix(pipe, "groups__") if X[0, i] == 1}
    assert row0 == {"groups__group=sysmon", "groups__group=sysmon_eid1_detections",
                    "groups__group=windows"}


def test_groupes_en_chaine_refuses():
    data = frame(artificial_row(rule_groups="windows;sysmon"))
    with pytest.raises(TypeError, match="liste"):
        build_feature_pipeline(include_rule_level=False).fit(data)


# --------------------------------------------------------------------------- 4. rule_level
def test_option_rule_level():
    with_level = fitted(include_rule_level=True)
    without = fitted(include_rule_level=False)
    assert "level__rule_level" in feature_names(with_level)
    assert not any("rule_level" in n for n in feature_names(without))
    assert len(feature_names(with_level)) == len(feature_names(without)) + 1
    X = with_level.transform(c3_fixture())
    assert X[:, feature_names(with_level).index("level__rule_level")].tolist() == [12, 3, 5]


def test_option_rule_level_obligatoire_et_booleenne():
    with pytest.raises(TypeError):
        build_feature_pipeline()  # pas de valeur par defaut
    with pytest.raises(TypeError):
        build_feature_pipeline(include_rule_level="oui")


def test_sans_rule_level_la_colonne_n_est_meme_pas_lue():
    data = c3_fixture().drop(columns=["rule_level"])
    pipe = fitted(include_rule_level=False, data=data)
    assert pipe.transform(data).shape[0] == 3


# --------------------------------------------------------------------------- 5. colonnes interdites
def test_colonnes_interdites_absentes_et_sans_effet():
    data = c3_fixture()
    pipe = fitted(data=data)
    for name in feature_names(pipe):
        assert not any(col in name for col in FORBIDDEN_COLUMNS), name
    # [ARTIFICIEL] on modifie toutes les colonnes interdites : la sortie ne bouge pas.
    altered = data.copy()
    altered["label_gt"] = ["benign", "attack", "attack"]
    altered["a1_class"] = ["low", "high", "high"]
    altered["split"] = ["test", "train", "validation"]
    altered["run_id"] = ["R-999", "R-998", "R-997"]
    altered["campaign"] = [99, 2, 3]
    altered["alert_id"] = ["1.1", "2.2", "3.3"]
    np.testing.assert_array_equal(pipe.transform(data), pipe.transform(altered))
    # Et elles peuvent etre absentes.
    np.testing.assert_array_equal(pipe.transform(data),
                                  pipe.transform(data.drop(columns=list(FORBIDDEN_COLUMNS))))


def test_aucune_ligne_filtree_unlabeled_conserve():
    data = c3_fixture()
    assert (data["label_gt"] == "unlabeled").sum() == 2
    pipe = fitted(data=data)
    assert pipe.transform(data).shape[0] == len(data) == 3
    assert data["label_gt"].tolist() == ["attack", "unlabeled", "unlabeled"]  # non modifie


# --------------------------------------------------------------------------- 6. pas de fuite
def test_transform_n_apprend_rien():
    """Test « entrainement seulement » : le vocabulaire vient du seul jeu d'entrainement."""
    pipe = fitted()
    before = feature_names(pipe)
    cmd = pipe.named_steps["features"].named_transformers_["cmd"]
    idf_before = cmd.vectorizer_.idf_.copy()
    test = frame(artificial_row(
        rule_description="[ARTIFICIEL] categorie vue seulement en test",
        rule_groups=["ARTIFICIEL_groupe_test"],
        command_line="[ARTIFICIEL] motseulemententest",  # aucun mot connu a l'entrainement
    ))
    X = pipe.transform(test)
    assert feature_names(pipe) == before
    assert "motseulemententest" not in cmd.vectorizer_.vocabulary_
    np.testing.assert_array_equal(cmd.vectorizer_.idf_, idf_before)
    assert np.all(X[0, columns_with_prefix(pipe, "cmd__")] == 0)
    assert np.all(X[0, columns_with_prefix(pipe, "groups__")] == 0)
    assert np.all(X[0, columns_with_prefix(pipe, "description__")] == 0)


# --------------------------------------------------------------------------- 7. meme largeur
@pytest.mark.parametrize("include_rule_level", [True, False])
def test_meme_nombre_de_colonnes_en_train_et_en_test(include_rule_level):
    train = c3_fixture()
    test = frame(
        artificial_row(command_line="[ARTIFICIEL] cmd.exe /c whoami"),
        artificial_row(rule_groups=[], command_line=None),
    )
    pipe = fitted(include_rule_level, data=train)
    X_train, X_test = pipe.transform(train), pipe.transform(test)
    assert isinstance(X_train, np.ndarray) and isinstance(X_test, np.ndarray)
    assert X_train.shape[1] == X_test.shape[1] == len(feature_names(pipe))


# --------------------------------------------------------------------------- 8. sauvegarde
def test_sauvegarde_et_rechargement(tmp_path):
    pipe = fitted()
    data = c3_fixture()
    path = tmp_path / "features_ml01.joblib"
    joblib.dump(pipe, path)
    reloaded = joblib.load(path)
    np.testing.assert_array_equal(pipe.transform(data), reloaded.transform(data))
    assert feature_names(reloaded) == feature_names(pipe)


def test_rechargement_dans_un_nouveau_processus(tmp_path):
    """Simule le service : un autre interpreteur, qui ne connait que ml.features."""
    path = tmp_path / "features_ml01.joblib"
    joblib.dump(fitted(), path)
    code = (
        "import joblib, pandas as pd; "
        f"p = joblib.load(r'{path}'); "
        "row = {'timestamp': '2026-11-21T19:39:03.600+0000', 'rule_level': 3, "
        "'rule_description': 'Windows Logon Success', 'rule_groups': ['windows'], "
        "'command_line': None}; "
        "print(p.transform(pd.DataFrame([row])).shape)"
    )
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True,
                         text=True, check=True)
    assert out.stdout.strip() == f"(1, {len(feature_names(fitted()))})"
