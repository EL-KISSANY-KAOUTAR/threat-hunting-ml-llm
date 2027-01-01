"""Tests ML-07 (methodes non supervisees). Lancer : python -m pytest tests/test_unsupervised.py -v"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

pd = pytest.importorskip("pandas")
pytest.importorskip("sklearn")

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("unsupervised", ROOT / "ml" / "unsupervised.py")
uns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uns)


def c3_rows():
    """Petit jeu C3 artificiel : 3 familles d'alertes normales repetees + 2 alertes rares."""
    rows = []
    for i in range(6):
        rows.append({"alert_id": f"1.{i}", "timestamp": f"2026-12-01T10:{i:02d}:00Z", "agent_name": "SOC-ENDPOINT",
                     "rule_description": "Windows Logon Success", "rule_groups": ["windows", "authentication_success"],
                     "command_line": None, "label_gt": "benign"})
    for i in range(6):
        rows.append({"alert_id": f"2.{i}", "timestamp": f"2026-12-01T10:{i:02d}:30Z", "agent_name": "ubuntu2204",
                     "rule_description": "PAM: Login session opened.", "rule_groups": ["pam", "syslog"],
                     "command_line": None, "label_gt": "unlabeled"})
    for i in range(5):
        rows.append({"alert_id": f"3.{i}", "timestamp": f"2026-12-01T10:{i:02d}:45Z", "agent_name": "ubuntu2204",
                     "rule_description": "sshd: Attempt to login using a non-existent user",
                     "rule_groups": ["syslog", "sshd", "authentication_failed"],
                     "command_line": None, "label_gt": "attack"})
    rows.append({"alert_id": "9.1", "timestamp": "2026-12-01T03:17:00Z", "agent_name": "SOC-ENDPOINT",
                 "rule_description": "Powershell process spawned with encoded command",
                 "rule_groups": ["windows", "sysmon"], "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
                 "label_gt": "attack"})
    rows.append({"alert_id": "9.2", "timestamp": "2026-12-01T23:59:00Z", "agent_name": "SOC-ENDPOINT",
                 "rule_description": "Windows update installed", "rule_groups": ["windows", "update"],
                 "command_line": "wuauclt.exe /detectnow", "label_gt": "benign"})
    return pd.DataFrame(rows)


def test_les_trois_methodes_tournent_et_les_parametres_sont_consignes():
    out, summary = uns.analyse(c3_rows())
    assert len(out) == 19
    assert {"dbscan_cluster", "dbscan_noise", "kmeans_cluster", "iforest_anomaly", "iforest_score"} <= set(out.columns)
    assert summary["params"]["dbscan"] == {"eps": 0.3, "min_samples": 3, "metric": "euclidean"}
    assert summary["params"]["isolation_forest"]["contamination"] == 0.01
    assert summary["params"]["features"].endswith("include_rule_level=False)")
    assert summary["kmeans"]["k_chosen"] in summary["kmeans"]["silhouette_by_k"]


def test_les_etiquettes_ne_changent_rien_aux_regroupements():
    """label_gt sert seulement au recouvrement final, jamais aux caracteristiques."""
    df = c3_rows()
    out1, _ = uns.analyse(df)
    df2 = df.copy()
    df2["label_gt"] = "unlabeled"
    df2["run_id"] = "R-999"
    df2["campaign"] = 3
    out2, _ = uns.analyse(df2)
    for col in ("dbscan_cluster", "kmeans_cluster", "iforest_anomaly", "iforest_score"):
        assert list(out1[col]) == list(out2[col]), col


def test_resultats_reproductibles():
    a, _ = uns.analyse(c3_rows())
    b, _ = uns.analyse(c3_rows())
    assert a.equals(b)


def test_recouvrement_exclut_les_lignes_unlabeled():
    flags = [True, True, False, True, False]
    labels = ["attack", "unlabeled", "attack", "benign", "benign"]
    r = uns.overlap(flags, labels)
    assert r["anomalies"] == 3 and r["anomalies_unlabeled"] == 1
    assert r["attacks_total"] == 2 and r["attacks_flagged"] == 1
    assert r["share_of_attacks_flagged"] == 0.5
    assert r["share_of_labelled_anomalies_that_are_attacks"] == 0.5  # 1 attaque sur 2 anomalies etiquetees


def test_recouvrement_sans_attaque_etiquetee():
    r = uns.overlap([True, False], ["unlabeled", "unlabeled"])
    assert r["attacks_total"] == 0 and r["share_of_attacks_flagged"] is None


def test_un_point_de_bruit_n_est_pas_automatiquement_une_attaque():
    """La mise a jour Windows est rare (donc candidate au bruit) mais etiquetee benign."""
    out, summary = uns.analyse(c3_rows())
    by_id = out.set_index("alert_id")
    assert bool(by_id.loc["9.2", "dbscan_noise"]) is True          # rare et pourtant normale (benign)
    brute_force = out[out["alert_id"].str.startswith("3.")]
    assert not brute_force["dbscan_noise"].any()                   # attaque repetee -> groupe dense, PAS du bruit
    assert "pas une preuve d'attaque" in summary["warning"]


def test_trop_peu_d_alertes_refuse():
    with pytest.raises(ValueError):
        uns.analyse(c3_rows().head(2))


def test_lecture_csv_avec_listes_en_texte(tmp_path):
    df = c3_rows()
    df["rule_groups"] = df["rule_groups"].apply(json.dumps)
    path = tmp_path / "c3.csv"
    df.to_csv(path, index=False)
    loaded = uns.load_c3(path)
    assert loaded["rule_groups"].iloc[0] == ["windows", "authentication_success"]


def test_ecriture_des_resultats(tmp_path):
    path = tmp_path / "c3.jsonl"
    c3_rows().to_json(path, orient="records", lines=True)
    assert uns.main(["--c3", str(path), "--out", str(tmp_path / "res")]) == 0
    summary = json.loads((tmp_path / "res" / "summary.json").read_text(encoding="utf-8"))
    assert summary["n_alerts"] == 19 and len(summary["source_sha256"]) == 64
    assert (tmp_path / "res" / "assignments.csv").exists() and (tmp_path / "res" / "summary.md").exists()


def test_lecture_parquet_listes_remises_en_vraies_listes(tmp_path):
    """pyarrow rend rule_groups sous forme de tableau numpy : le script doit les remettre en listes."""
    pytest.importorskip("pyarrow")
    path = tmp_path / "c3.parquet"
    c3_rows().to_parquet(path, index=False)
    loaded = uns.load_c3(path)
    first = loaded["rule_groups"].iloc[0]
    assert isinstance(first, list) and first == ["windows", "authentication_success"]
    out, summary = uns.analyse(loaded)
    assert summary["n_alerts"] == 19


def test_sensibilite_de_eps_consignee_et_coherente():
    """Demande de E3 : verifier la pertinence de eps = 0,3 apres normalisation."""
    _, summary = uns.analyse(c3_rows())
    s = summary["dbscan"]["eps_sensitivity"]
    assert s["k"] == 3
    assert set(s["k_distance_percentiles"]) == {"p10", "p25", "p50", "p75", "p90"}
    assert 0.0 <= s["share_of_alerts_with_k_distance_le_eps"] <= 1.0
    row = next(g for g in s["grid"] if g["eps"] == 0.3)
    # la ligne eps = 0,3 de la grille doit redonner exactement le resultat principal
    assert row["n_clusters"] == summary["dbscan"]["n_clusters"]
    assert row["n_noise"] == summary["dbscan"]["overlap_noise_vs_attack"]["anomalies"]
    noises = [g["n_noise"] for g in s["grid"]]
    assert noises == sorted(noises, reverse=True)  # plus eps est grand, moins il y a de bruit


def test_sensibilite_de_eps_n_utilise_pas_les_etiquettes():
    df = c3_rows()
    _, s1 = uns.analyse(df)
    df2 = df.copy()
    df2["label_gt"] = "unlabeled"
    _, s2 = uns.analyse(df2)
    a, b = s1["dbscan"]["eps_sensitivity"], s2["dbscan"]["eps_sensitivity"]
    assert a["k_distance_percentiles"] == b["k_distance_percentiles"]
    assert [g["n_noise"] for g in a["grid"]] == [g["n_noise"] for g in b["grid"]]


def test_validation_v_exclue_et_comptee():
    """La campagne V (99) ou split=validation n'est jamais analysee par ML-07 (reservee a ML-09 / ML-10)."""
    df = c3_rows()
    df["campaign"] = None
    df["split"] = "unassigned"
    v = c3_rows().head(4).copy()
    v["alert_id"] = [f"V.{i}" for i in range(4)]
    v["campaign"] = 99
    v["split"] = "validation"
    w = c3_rows().head(1).copy()
    w["alert_id"] = ["V.split"]
    w["campaign"] = None
    w["split"] = "validation"   # marque seulement par split : exclue aussi
    out, summary = uns.analyse(pd.concat([df, v, w], ignore_index=True))
    assert summary["excluded_validation_v"] == 5
    assert summary["n_alerts"] == 19
    assert not out["alert_id"].astype(str).str.startswith("V.").any()


def test_sans_colonnes_campaign_ni_split_rien_n_est_exclu():
    out, summary = uns.analyse(c3_rows())
    assert summary["excluded_validation_v"] == 0 and len(out) == 19
