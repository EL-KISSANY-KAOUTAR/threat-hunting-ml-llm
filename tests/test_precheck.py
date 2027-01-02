"""Tests du controle prealable (ml/precheck.py) sur donnees ARTIFICIELLES ecrites en fichiers temporaires.

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/test_precheck.py -v
Pour tester le chemin « jeu propre », les marqueurs [ARTIFICIEL] sont retires dans une
copie temporaire : ce sont toujours des lignes inventees (ml/smoke_data.py).
"""
import csv
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.precheck import main, precheck  # noqa: E402
from ml.smoke_data import make_protocol_a_rows, make_protocol_b_rows  # noqa: E402

C3_COLUMNS = ["alert_id", "timestamp", "agent_name", "rule_id", "rule_level", "rule_description",
              "rule_groups", "mitre_ids", "event_id", "command_line", "image", "parent_image", "user",
              "run_id", "campaign", "label_gt", "a1_class", "split"]
C2_COLUMNS = ["run_id", "campaign", "scenario_id", "mitre_id", "host", "start_utc", "end_utc", "kind",
              "operator", "notes"]


def write_c3_csv(rows, path: Path, *, bom: bool = False) -> Path:
    """Format de livraison documente : UTF-8 sans BOM, listes separees par ';', vide = null."""
    def cell(v):
        if v is None:
            return ""
        if isinstance(v, list):
            return ";".join(v)
        return str(v)
    with path.open("w", newline="", encoding="utf-8-sig" if bom else "utf-8") as f:
        w = csv.writer(f)
        w.writerow(C3_COLUMNS)
        for r in rows:
            w.writerow([cell(r[c]) for c in C3_COLUMNS])
    return path


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+0000")


def clean_rows():
    """Lignes du protocole A sans marqueur artificiel, horodatages uniques, run_id au format C2.

    Une execution = (campagne, etiquette, machine) ; les fenetres ne se chevauchent pas.
    Campagnes 1-3 : 26-28 nov ; unlabeled : 25 nov ; validation V (99) : 29 nov.
    """
    rows = make_protocol_a_rows()
    run_ids: dict = {}
    for i, r in enumerate(rows):
        r["rule_description"] = r["rule_description"].replace("[ARTIFICIEL] ", "")
        day = {None: 25, 99: 29}.get(r["campaign"], 25 + (r["campaign"] or 0))
        r["timestamp"] = _iso(datetime(2026, 11, day, 8, tzinfo=timezone.utc) + timedelta(minutes=i))
        if r["run_id"] is not None:
            key = (r["campaign"], r["label_gt"], r["agent_name"])
            r["run_id"] = run_ids.setdefault(key, f"R-{100 + len(run_ids):03d}")
    return rows


def ground_truth_for(rows, path: Path, *, v_day: int = 29) -> Path:
    runs: dict = {}
    for r in rows:
        if r["run_id"] is None:
            continue
        ts = datetime.strptime(r["timestamp"], "%Y-%m-%dT%H:%M:%S.000+0000").replace(tzinfo=timezone.utc)
        if r["campaign"] == 99:
            ts = ts.replace(day=v_day)
        g = runs.setdefault(r["run_id"], {"run": r, "start": ts, "end": ts})
        g["start"], g["end"] = min(g["start"], ts), max(g["end"], ts)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(C2_COLUMNS)
        for rid, g in sorted(runs.items()):
            r, attack = g["run"], g["run"]["label_gt"] == "attack"
            w.writerow([rid, r["campaign"], "S01" if attack else "B01", "T1059.001" if attack else "",
                        r["agent_name"], (g["start"] - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        (g["end"] + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        r["label_gt"], "test", ""])
    return path


def _levels(result) -> dict:
    return {c["id"]: c["level"] for c in result["checks"]}


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --------------------------------------------------------------------------- chemin propre
@pytest.fixture
def clean(tmp_path):
    rows = clean_rows()
    data = write_c3_csv(rows, tmp_path / "dataset_v1.csv")
    gt = ground_truth_for(rows, tmp_path / "ground_truth.csv")
    return rows, data, gt


def test_clean_dataset_is_ready_and_no_model_is_trained(clean, monkeypatch):
    from imblearn.over_sampling import SMOTE
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction.text import TfidfVectorizer

    def forbidden(*a, **k):
        raise AssertionError("le controle prealable ne doit rien ajuster")
    monkeypatch.setattr(RandomForestClassifier, "fit", forbidden)
    monkeypatch.setattr(SMOTE, "fit_resample", forbidden)
    monkeypatch.setattr(TfidfVectorizer, "fit", forbidden)
    monkeypatch.setattr(TfidfVectorizer, "fit_transform", forbidden)
    _, data, gt = clean
    result = precheck(data, expected_sha256=_sha(data), ground_truth=gt)
    assert result["model_trained"] is False
    bad = [c for c in result["checks"] if c["level"] not in ("OK", "INFO")]
    assert bad == [] and result["status"] == "PRET"


def test_sizes_are_reported_after_split_and_in_folds(clean):
    _, data, gt = clean
    checks = {c["id"]: c for c in precheck(data, expected_sha256=_sha(data), ground_truth=gt)["checks"]}
    a = checks["a.sizes"]["detail"]
    assert a["train_par_classe"] == {"low": 32, "medium": 20, "high": 12}
    assert a["test_par_classe"] == {"low": 8, "medium": 5, "high": 3}
    assert set(a["min_par_classe_dans_entrainement_des_plis"]) == {"low", "medium", "high"}
    assert all(v >= 1 for v in a["min_par_classe_dans_evaluation_des_plis"].values())
    b = checks["b.sizes"]["detail"]
    assert b["train_par_classe"]["attack"] > 0 and b["test_par_classe"]["benign"] > 0
    assert b["unlabeled_exclues"] == 8 and b["validation_exclues"] == 3


# --------------------------------------------------------------------------- fichier
def test_bom_is_blocking(tmp_path):
    data = write_c3_csv(clean_rows(), tmp_path / "bom.csv", bom=True)
    assert _levels(precheck(data))["file.bom"] == "BLOQUANT"


@pytest.mark.parametrize("given,level", [(None, "A_VERIFIER"), ("0" * 64, "BLOQUANT"), ("same", "OK")])
def test_expected_hash(clean, given, level):
    _, data, _ = clean
    expected = _sha(data) if given == "same" else given
    assert _levels(precheck(data, expected_sha256=expected))["file.sha256"] == level


def test_duplicate_alert_id_is_blocking(tmp_path):
    rows = clean_rows()
    rows[1]["alert_id"] = rows[0]["alert_id"]
    result = precheck(write_c3_csv(rows, tmp_path / "d.csv"))
    assert _levels(result)["c3.alert_id_duplicates"] == "BLOQUANT" and result["status"] == "BLOQUE"


def test_artificial_rows_are_blocking(tmp_path):
    result = precheck(write_c3_csv(make_protocol_a_rows(), tmp_path / "a.csv"))
    assert _levels(result)["data.artificial"] == "BLOQUANT"


# --------------------------------------------------------------------------- coherence
def test_run_in_two_campaigns_is_blocking(tmp_path):
    rows = clean_rows()
    r1 = next(r for r in rows if r["campaign"] == 1 and r["label_gt"] == "benign")
    r2 = next(r for r in rows if r["campaign"] == 2 and r["label_gt"] == "benign")
    r2["run_id"] = r1["run_id"]
    assert _levels(precheck(write_c3_csv(rows, tmp_path / "r.csv")))["runs.single_campaign"] == "BLOQUANT"


def test_validation_ambiguity_is_blocking(tmp_path):
    result = precheck(write_c3_csv(make_protocol_b_rows(), tmp_path / "b.csv"))
    lv = _levels(result)
    assert lv["v.reservation"] == "BLOQUANT" and lv["b.sizes"] == "BLOQUANT"


def test_ground_truth_mismatch_is_blocking(clean, tmp_path):
    rows, _, gt = clean
    attack = next(r for r in rows if r["label_gt"] == "attack" and r["campaign"] == 1)
    attack["campaign"] = 2                       # contredit C2 et sa propre execution
    data = write_c3_csv(rows, tmp_path / "m.csv")
    lv = _levels(precheck(data, ground_truth=gt))
    assert lv["gt.campaign"] == "BLOQUANT" and lv["runs.single_campaign"] == "BLOQUANT"


# --------------------------------------------------------------------------- provenance de V
def test_unlabeled_provenance_cannot_be_proven_without_ground_truth(clean):
    _, data, _ = clean
    checks = {c["id"]: c for c in precheck(data)["checks"]}
    v = checks["v.unlabeled_provenance"]
    assert v["level"] == "A_VERIFIER" and "NE PEUT PAS" in v["title"]
    assert "preuve_manquante" in v["detail"]


def test_unlabeled_inside_v_period_is_blocking(tmp_path):
    rows = clean_rows()
    gt = ground_truth_for(rows, tmp_path / "gt.csv", v_day=25)   # V placee le jour des unlabeled
    # La fenetre V doit couvrir les horodatages unlabeled du 25 : on l'elargit a la journee.
    lines = gt.read_text(encoding="utf-8").splitlines()
    fixed = [lines[0]] + [
        ",".join(p[:5] + ["2026-11-25T00:00:00Z", "2026-11-25T23:59:00Z"] + p[7:]) if p[1] == "99" else ln
        for ln in lines[1:] for p in [ln.split(",")]]
    gt.write_text("\n".join(fixed) + "\n", encoding="utf-8")
    data = write_c3_csv(rows, tmp_path / "v.csv")
    lv = _levels(precheck(data, ground_truth=gt))
    assert lv["v.unlabeled_provenance"] == "BLOQUANT"


# --------------------------------------------------------------------------- effectifs
def test_too_few_rows_for_protocol_a_is_blocking(tmp_path):
    rows = clean_rows()
    high = [r for r in rows if r["a1_class"] == "high" and r["campaign"] != 99]
    drop = {r["alert_id"] for r in high[8:]}
    checks = {c["id"]: c for c in precheck(write_c3_csv([r for r in rows if r["alert_id"] not in drop],
                                                        tmp_path / "s.csv"))["checks"]}
    assert checks["a.sizes"]["level"] == "BLOQUANT" and "10 plis" in checks["a.sizes"]["detail"]


def test_missing_class_in_protocol_b_test_is_blocking(tmp_path):
    rows = [r for r in clean_rows() if not (r["campaign"] == 3 and r["label_gt"] == "benign")]
    assert _levels(precheck(write_c3_csv(rows, tmp_path / "b.csv")))["b.sizes"] == "BLOQUANT"


# --------------------------------------------------------------------------- CLI
def test_cli_writes_report_and_exit_codes(clean, tmp_path):
    _, data, gt = clean
    out = tmp_path / "rapport.json"
    assert main(["--data", str(data), "--expected-sha256", _sha(data), "--ground-truth", str(gt),
                 "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["status"] == "PRET"
    assert main(["--data", str(data)]) == 2                      # preuves manquantes
    assert main(["--data", str(tmp_path / "absent.csv")]) == 1


# --------------------------------------------------------------------------- contraintes de donnees
# Regression ciblee (relecture E4 du 16/12/2026) : chevauchements contradictoires sur une meme
# machine, contamination du jeu principal par V, unlabeled pendant V (V livree a part comme avec
# DATA-07 --validation-out), run_id partages entre partitions incompatibles.

def _widen_window(gt: Path, run_id: str, cover: str) -> None:
    """Elargit la fenetre C2 de `run_id` pour couvrir celle de `cover` (sans sortir ses alertes)."""
    lines = gt.read_text(encoding="utf-8").splitlines()
    parts = {ln.split(",")[0]: ln.split(",") for ln in lines[1:]}
    a, b = parts[run_id], parts[cover]
    a[5], a[6] = min(a[5], b[5]), max(a[6], b[6])
    gt.write_text("\n".join([lines[0]] + [",".join(parts[ln.split(",")[0]]) for ln in lines[1:]]) + "\n",
                  encoding="utf-8")


def _blocked_ids(result, skip: str) -> list:
    """Meme regle que la fonction elig de ml/README.md (sequence de reprise)."""
    prefixes = skip.split(",")
    return [c["id"] for c in result["checks"] if c["level"] in ("BLOQUANT", "A_VERIFIER")
            and not any(c["id"].startswith(p) for p in prefixes)]


@pytest.mark.parametrize("run_id,cover", [
    ("R-100", "R-106"),     # campagne 1, SOC-ENDPOINT : benign couvre une attaque
    ("R-110", "R-102"),     # V (99) couvre une execution de la campagne 3 sur la meme machine
])
def test_overlapping_windows_on_same_host_block_a_and_b(clean, run_id, cover):
    _, data, gt = clean
    _widen_window(gt, run_id, cover)
    result = precheck(data, expected_sha256=_sha(data), ground_truth=gt)
    checks = {c["id"]: c for c in result["checks"]}
    assert checks["gt.overlaps"]["level"] == "A_VERIFIER"
    assert any(run_id in o and cover in o for o in checks["gt.overlaps"]["detail"])
    assert checks["gt.window"]["level"] == "OK"            # seul le chevauchement est en cause
    assert result["status"] != "PRET"
    assert "gt.overlaps" in _blocked_ids(result, "a.,v.unlabeled_provenance")      # B non eligible
    assert "gt.overlaps" in _blocked_ids(result, "b.")                             # A non eligible


def test_same_windows_on_different_hosts_are_not_an_overlap(clean):
    _, data, gt = clean
    _widen_window(gt, "R-103", "R-106")       # ubuntu2204 vs SOC-ENDPOINT : pas de contradiction
    assert _levels(precheck(data, expected_sha256=_sha(data), ground_truth=gt))["gt.overlaps"] == "OK"


def test_run_with_attack_and_benign_rows_is_flagged(clean, tmp_path):
    rows, _, gt = clean
    next(r for r in rows if r["run_id"] == "R-100")["label_gt"] = "attack"
    data = write_c3_csv(rows, tmp_path / "l.csv")
    assert _levels(precheck(data))["runs.single_label"] == "A_VERIFIER"
    lv = _levels(precheck(data, ground_truth=gt))
    assert lv["runs.single_label"] == "A_VERIFIER" and lv["gt.label"] == "BLOQUANT"


def test_v_run_relabeled_as_test_campaign_needs_ground_truth_to_be_caught(clean, tmp_path):
    rows, _, gt = clean
    for r in rows:
        if r["run_id"] == "R-111":                  # execution V deplacee dans la campagne de test
            r["campaign"], r["split"] = 3, "unassigned"
    data = write_c3_csv(rows, tmp_path / "c.csv")
    without = _levels(precheck(data))
    assert without["v.reservation"] == "OK"         # invisible sans C2 ...
    assert without["gt.provided"] == "A_VERIFIER"   # ... d'ou l'exigence de C2 pour etre eligible
    assert _levels(precheck(data, ground_truth=gt))["gt.campaign"] == "BLOQUANT"


@pytest.mark.parametrize("v_day,level", [(25, "BLOQUANT"), (29, "OK")])
def test_unlabeled_in_v_period_detected_when_v_is_delivered_separately(tmp_path, v_day, level):
    """Cas DATA-07 --validation-out : le jeu principal ne contient plus V, C2 la decrit encore."""
    rows = clean_rows()
    gt = ground_truth_for(rows, tmp_path / "gt.csv", v_day=v_day)
    lines = gt.read_text(encoding="utf-8").splitlines()
    day = f"2026-11-{v_day:02d}"
    fixed = [lines[0]] + [",".join(p[:5] + [f"{day}T00:00:00Z", f"{day}T23:59:00Z"] + p[7:]) if p[1] == "99"
                          else ln for ln in lines[1:] for p in [ln.split(",")]]
    gt.write_text("\n".join(fixed) + "\n", encoding="utf-8")
    main_rows = [r for r in rows if r["campaign"] != 99]
    lv = _levels(precheck(write_c3_csv(main_rows, tmp_path / "v1.csv"), ground_truth=gt))
    assert lv["v.unlabeled_provenance"] == level and lv["gt.run_ids"] == "OK"


def test_run_shared_between_v_and_training_campaign_is_blocking(tmp_path):
    rows = clean_rows()
    next(r for r in rows if r["campaign"] == 99 and r["label_gt"] == "attack")["run_id"] = "R-106"
    assert _levels(precheck(write_c3_csv(rows, tmp_path / "s.csv")))["runs.single_campaign"] == "BLOQUANT"


def test_unlabeled_row_with_run_id_is_flagged(tmp_path):
    rows = clean_rows()
    next(r for r in rows if r["label_gt"] == "unlabeled")["run_id"] = "R-106"
    assert _levels(precheck(write_c3_csv(rows, tmp_path / "u.csv")))["runs.unlabeled_without_run"] == "A_VERIFIER"
