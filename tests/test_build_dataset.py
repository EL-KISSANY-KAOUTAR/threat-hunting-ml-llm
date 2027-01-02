"""Tests de DATA-07 (tools/build_dataset.py)."""
import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_dataset as bd  # noqa: E402
import validate  # noqa: E402

FIX = ROOT / "fixtures"
C1_DIR = FIX / "c1_alerts"
GT = FIX / "c2_ground_truth_example.csv"


def load(name):
    return json.loads((C1_DIR / name).read_text(encoding="utf-8"))


def test_ligne_c3_attack_identique_a_l_exemple():
    """L'alerte synthetique 05 (10:03:12, SOC-ENDPOINT) tombe dans R-001 -> attack."""
    row = bd.c1_to_c3_row(load("05_synthetic_powershell_encoded_high.json"), bd.load_ground_truth(GT))
    with (FIX / "c3_dataset_example.csv").open(encoding="utf-8") as f:
        expected = next(csv.DictReader(f))
    assert row["label_gt"] == "attack" and row["run_id"] == "R-001" and row["campaign"] == 1
    assert row["a1_class"] == "high" and row["split"] == "unassigned"
    assert row["command_line"] == expected["command_line"]
    assert row["image"] == expected["image"] and row["user"] == expected["user"]
    assert row["rule_groups"] == expected["rule_groups"].split(";")


def test_hors_fenetre_unlabeled():
    row = bd.c1_to_c3_row(load("02_win_logon_success_4624.json"), bd.load_ground_truth(GT))
    assert row["label_gt"] == "unlabeled" and row["run_id"] is None and row["campaign"] is None


def test_mauvais_host_pas_d_etiquette():
    """Bonne heure mais autre machine : pas d'etiquette (host doit egaler agent.name)."""
    alert = load("05_synthetic_powershell_encoded_high.json")
    alert["agent"]["name"] = "AUTRE-PC"
    assert bd.c1_to_c3_row(alert, bd.load_ground_truth(GT))["label_gt"] == "unlabeled"


def test_attack_prioritaire_sur_benign():
    runs = [
        bd.Run("R-900", 1, "SOC-ENDPOINT", bd.parse_utc("2026-11-26T10:00:00Z"), bd.parse_utc("2026-11-26T11:00:00Z"), "benign"),
        bd.Run("R-101", 1, "SOC-ENDPOINT", bd.parse_utc("2026-11-26T10:02:00Z"), bd.parse_utc("2026-11-26T10:05:00Z"), "attack"),
    ]
    row = bd.c1_to_c3_row(load("05_synthetic_powershell_encoded_high.json"), runs)
    assert row["run_id"] == "R-101" and row["label_gt"] == "attack"


def test_campagne_99_validation():
    runs = [bd.Run("R-150", 99, "SOC-ENDPOINT", bd.parse_utc("2026-11-26T10:00:00Z"), bd.parse_utc("2026-11-26T10:10:00Z"), "attack")]
    assert bd.c1_to_c3_row(load("05_synthetic_powershell_encoded_high.json"), runs)["split"] == "validation"


def test_sans_mitre_et_linux():
    row = bd.c1_to_c3_row(load("04_win_system_error_no_mitre.json"))
    assert row["mitre_ids"] == []
    linux = bd.c1_to_c3_row(load("01_linux_pam_session_opened.json"))
    assert linux["event_id"] is None and linux["user"] == "ubuntu"


def test_antislash_normalises():
    row = bd.c1_to_c3_row(load("03_win_sysmon_eid1_cmd_onedrive.json"))
    assert "\\\\" not in row["image"] and row["image"] == "C:\\Windows\\System32\\conhost.exe"


def test_champ_obligatoire_manquant():
    alert = load("02_win_logon_success_4624.json")
    del alert["rule"]["level"]
    with pytest.raises(ValueError):
        bd.c1_to_c3_row(alert)


def test_seuils_a1_class():
    assert [bd.a1_class(x) for x in (0, 6, 7, 11, 12, 15)] == ["low", "low", "medium", "medium", "high", "high"]


@pytest.mark.parametrize("suffix", [".csv", ".parquet"])
def test_bout_en_bout_valide_c3(tmp_path, suffix):
    if suffix == ".parquet":
        pytest.importorskip("pyarrow")
        pytest.importorskip("pandas")
    alerts = sorted(p for p in C1_DIR.glob("*.json"))
    # une alerte en double pour verifier le dedoublonnage
    alerts.append(C1_DIR / "02_win_logon_success_4624.json")
    out = tmp_path / f"dataset{suffix}"
    assert bd.main(["--alerts", *map(str, alerts), "--ground-truth", str(GT), "--out", str(out)]) == 0
    n, errors = validate.validate("C3", [out])
    assert n == 5 and errors == []
    card = (tmp_path / "dataset_card.md").read_text(encoding="utf-8")
    assert "SHA-256" in card and "doublons d'alert_id retires : 1" in card


def test_export_indexeur_non_json(tmp_path):
    bad = tmp_path / "Unauthorized.json"
    bad.write_text("Unauthorized", encoding="utf-8")
    with pytest.raises(SystemExit):
        bd.load_alerts([bad])


def test_campagne_v_dans_un_fichier_separe(tmp_path):
    pytest.importorskip("pyarrow")
    gt = tmp_path / "gt.csv"
    gt.write_text(
        "run_id,campaign,scenario_id,mitre_id,host,start_utc,end_utc,kind,operator,notes\n"
        "R-001,1,S03,T1059.001,SOC-ENDPOINT,2026-11-26T10:02:00Z,2026-11-26T10:05:00Z,attack,E1,\n"
        "R-150,99,S06,T1110.001,ubuntu2204,2026-11-21T18:50:00Z,2026-11-21T18:55:00Z,attack,E1,\n",
        encoding="utf-8")
    out, val = tmp_path / "v1.parquet", tmp_path / "v1_V.parquet"
    alerts = [str(p) for p in sorted(C1_DIR.glob("*.json"))]
    assert bd.main(["--alerts", *alerts, "--ground-truth", str(gt), "--out", str(out),
                    "--validation-out", str(val)]) == 0
    import pandas as pd
    train, valid = pd.read_parquet(out), pd.read_parquet(val)
    assert len(train) + len(valid) == 5
    assert set(valid["split"]) == {"validation"} and (valid["campaign"] == 99).all()
    assert "validation" not in set(train["split"])
    assert validate.validate("C3", [out])[1] == [] and validate.validate("C3", [val])[1] == []
    assert (tmp_path / "v1_V_card.md").exists()


def test_validation_out_identique_refuse(tmp_path):
    out = tmp_path / "x.csv"
    assert bd.main(["--alerts", str(C1_DIR / "01_linux_pam_session_opened.json"),
                    "--out", str(out), "--validation-out", str(out)]) == 1
