"""Tests des contrats : les exemples valides passent, les exemples invalides echouent.

Lancer depuis la racine du depot :  python -m pytest tests/ -v
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from validate import validate  # noqa: E402

FIX = ROOT / "fixtures"


def test_c1_vraies_alertes_et_synthetique_valides():
    files = sorted((FIX / "c1_alerts").glob("*.json"))
    assert len(files) == 5
    n, errors = validate("C1", files)
    assert n == 5
    assert errors == []


def test_c1_alerte_mal_formee_rejetee():
    n, errors = validate("C1", [FIX / "c1_alerts" / "invalid" / "06_invalid_missing_level_bad_timestamp.json"])
    messages = " ".join(m for _, m in errors)
    assert "level" in messages        # rule.level manquant
    assert "timestamp" in messages    # mauvais format d'heure
    assert "id" in messages           # identifiant invalide


def test_c2_exemple_valide():
    n, errors = validate("C2", [FIX / "c2_ground_truth_example.csv"])
    assert n == 3 and errors == []


def test_c2_heure_locale_technique_manquante_et_fin_avant_debut_rejetees():
    n, errors = validate("C2", [FIX / "invalid" / "c2_ground_truth_invalid.csv"])
    messages = " ".join(m for _, m in errors)
    assert "start_utc" in messages             # +01:00 refuse : il faut l'UTC
    assert "mitre_id" in messages              # attaque sans technique
    assert "posterieur" in messages            # fin avant debut


def test_c3_exemple_valide():
    n, errors = validate("C3", [FIX / "c3_dataset_example.csv"])
    assert n == 3 and errors == []


def test_c4_exemples_valides():
    n, errors = validate("C4", [FIX / "c4_ml_alert_examples.jsonl"])
    assert n == 3 and errors == []


def test_c5_exemples_valides():
    n, errors = validate("C5", [FIX / "c5_copilot_response_examples.jsonl"])
    assert n == 2 and errors == []


def test_les_alertes_reelles_de_l_indexeur_sont_acceptees_telles_quelles(tmp_path):
    """Une reponse de recherche brute de l'indexeur (hits.hits[]._source) est lue directement."""
    import json

    docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((FIX / "c1_alerts").glob("*.json"))]
    response = {"hits": {"total": {"value": len(docs)}, "hits": [{"_source": d} for d in docs]}}
    f = tmp_path / "reponse_indexeur.json"
    f.write_text(json.dumps(response), encoding="utf-8")
    n, errors = validate("C1", [f])
    assert n == 5 and errors == []


# --------------------------------------------------------------------------- v1.1 (26/11/2026)
def test_c4_v1_1_statut_incoherent_rejete():
    """pending avec un verdict, done sans verdict, error routee vers le copilote : refuses."""
    n, errors = validate("C4", [FIX / "invalid" / "c4_invalid_v1_1.jsonl"])
    bad_lines = {label for label, _ in errors}
    assert n == 3
    assert len(bad_lines) == 3                 # les 3 lignes sont rejetees
    messages = " ".join(m for _, m in errors)
    assert "rf_label" in messages              # pending avec rf_label / done sans rf_label
    assert "route_to_copilot" in messages      # error avec route_to_copilot = true


def test_c5_v1_1_un_seul_guide_par_alerte():
    n, errors = validate("C5", [FIX / "invalid" / "c5_duplicate_alert_id.jsonl"])
    assert n == 2
    assert any("double" in m for _, m in errors)
