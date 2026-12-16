"""Tests ML-09 (evaluation finale sur la campagne V) sur donnees ARTIFICIELLES.

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/test_ml09.py -v
Fixtures : ml/smoke_data.py:make_protocol_a_rows (campagnes 1-3 attack/benign, 3 lignes V
coherentes). Sorties dans des dossiers temporaires de pytest uniquement. Ces tests
verifient le CODE ; ils ne produisent aucun resultat scientifique.
"""
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.ml09 import EVALUATED, NOT_EVALUATED, REFUSED, ProvenanceError, exit_code, main, run_ml09  # noqa: E402
from ml.protocol_a import run_protocol_a  # noqa: E402
from ml.protocol_b import ValidationReservationAmbiguity, run_protocol_b  # noqa: E402
from ml.smoke_data import PROTOCOL_A_DATA_ORIGIN, make_protocol_a_rows  # noqa: E402

ORIGIN = PROTOCOL_A_DATA_ORIGIN


def _rows(keep_v=True):
    rows = make_protocol_a_rows()
    return rows if keep_v else [r for r in rows if r["campaign"] != 99]


def _v_rows():
    return [r for r in make_protocol_a_rows() if r["campaign"] == 99]


def _run_protocols(base: Path, rows_fn) -> dict:
    run_protocol_a(rows_fn(), out_dir=base / "expA_ARTIFICIEL", data_origin=ORIGIN)
    model = base / "rf_b_ARTIFICIEL.joblib"
    run_protocol_b(rows_fn(), out_dir=base / "expB_ARTIFICIEL", model_path=model, data_origin=ORIGIN)
    return {"exp_a": base / "expA_ARTIFICIEL", "exp_b": base / "expB_ARTIFICIEL", "model": model}


@pytest.fixture(scope="module")
def ref(tmp_path_factory):
    base = tmp_path_factory.mktemp("ml09")
    paths = _run_protocols(base, _rows)
    report = run_ml09(_rows(), out_dir=base / "ml09_ARTIFICIEL", **paths)
    return {"base": base, "paths": paths, "report": report}


def _ml09(paths, tmp_path, rows=None, **kw):
    return run_ml09(rows if rows is not None else _rows(), out_dir=tmp_path / "ml09_ARTIFICIEL", **{**paths, **kw})


def _copy(src: Path, tmp_path: Path) -> Path:
    dst = tmp_path / src.name
    (shutil.copytree if src.is_dir() else shutil.copy2)(src, dst)
    return dst


# --------------------------------------------------------------------------- cas nominal
def test_both_protocols_evaluated_on_v_only(ref):
    r = ref["report"]
    v = r["validation_set"]
    assert v["rows"] == 3 and v["by_a1_class"] == {"low": 1, "medium": 1, "high": 1}
    a, b = r["protocols"]["A"], r["protocols"]["B"]
    assert a["status"] == EVALUATED and b["status"] == EVALUATED
    assert a["rows_evaluated"] == 3 and a["validation"]["class_order"] == ["low", "medium", "high"]
    assert b["rows_evaluated"] == 3 and b["validation"]["class_order"] == ["attack", "benign"]
    preds_a = (r["out_dir"] / "predictions_V_A.csv").read_text(encoding="utf-8")
    assert all(row["alert_id"] in preds_a for row in _v_rows())
    assert exit_code(r) == 0


def test_reproduction_of_protocol_a_is_proven(ref):
    assert "identiques a results/expA" in ref["report"]["protocols"]["A"]["reproduction_check"]
    assert "identiques" in ref["report"]["protocols"]["B"]["reproduction_check"]


def test_report_keeps_a_and_b_separate_and_marks_a1_not_comparable(ref):
    text = ref["report"]["report_path"].read_text(encoding="utf-8")
    assert text.startswith("> **DONNÉES ARTIFICIELLES")
    assert "NON DIRECTEMENT COMPARABLE" in text
    assert "A et B ne sont pas comparés entre eux" in text
    assert "0.972" in text                                    # tableau 5 de A1, cite tel quel
    assert "## Protocole A" in text and "## Protocole B" in text
    js = json.loads((ref["report"]["out_dir"] / "final_ml.json").read_text(encoding="utf-8"))
    assert js["artificial_data"] is True and js["banner"]
    assert "predictions" not in js["protocols"]["A"]


# --------------------------------------------------------------------------- independance A / B
def test_missing_exp_a_does_not_block_b(ref, tmp_path):
    r = _ml09(ref["paths"], tmp_path, exp_a=tmp_path / "absent")
    assert r["protocols"]["A"]["status"] == NOT_EVALUATED
    assert r["protocols"]["B"]["status"] == EVALUATED
    assert exit_code(r) == 0


def test_missing_model_does_not_block_a(ref, tmp_path):
    r = _ml09(ref["paths"], tmp_path, model=tmp_path / "absent.joblib")
    assert r["protocols"]["B"]["status"] == NOT_EVALUATED and "absent" in r["protocols"]["B"]["reason"]
    assert r["protocols"]["A"]["status"] == EVALUATED


# --------------------------------------------------------------------------- provenance
def test_different_data_refuses_both(ref, tmp_path):
    rows = _rows()
    rows[0]["command_line"] = "autre.exe"                     # meme forme, autres donnees
    r = _ml09(ref["paths"], tmp_path, rows=rows)
    assert r["protocols"]["A"]["status"] == REFUSED and "empreinte" in r["protocols"]["A"]["reason"]
    assert r["protocols"]["B"]["status"] == REFUSED
    assert exit_code(r) == 1


def test_tampered_model_hash_is_refused(ref, tmp_path):
    model = _copy(ref["paths"]["model"], tmp_path)
    meta_src = ref["paths"]["model"].with_name("rf_b_ARTIFICIEL.metadata.json")
    meta = json.loads(meta_src.read_text(encoding="utf-8"))
    meta["model_sha256"] = "0" * 64
    model.with_name(meta_src.name).write_text(json.dumps(meta), encoding="utf-8")
    r = _ml09(ref["paths"], tmp_path, model=model)
    assert r["protocols"]["B"]["status"] == REFUSED and "SHA-256" in r["protocols"]["B"]["reason"]
    assert r["protocols"]["A"]["status"] == EVALUATED


def test_tampered_exp_a_predictions_are_refused(ref, tmp_path):
    exp_a = _copy(ref["paths"]["exp_a"], tmp_path)
    pred = exp_a / "predictions_test.csv"
    lines = pred.read_text(encoding="utf-8").splitlines()
    cols = lines[1].split(",")
    i = lines[0].split(",").index("predicted")
    cols[i] = "high" if cols[i] != "high" else "low"
    lines[1] = ",".join(cols)
    pred.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = _ml09(ref["paths"], tmp_path, exp_a=exp_a)
    assert r["protocols"]["A"]["status"] == REFUSED and "predictions de test" in r["protocols"]["A"]["reason"]


# --------------------------------------------------------------------------- campagne V
def test_no_v_means_nothing_evaluated(tmp_path):
    paths = _run_protocols(tmp_path / "sansV", lambda: _rows(keep_v=False))
    r = run_ml09(_rows(keep_v=False), out_dir=tmp_path / "ml09_ARTIFICIEL", **paths)
    assert r["validation_set"]["rows"] == 0
    assert {x["status"] for x in r["protocols"].values()} == {NOT_EVALUATED}
    assert exit_code(r) == 2
    assert "CAMPAGNE V INDISPONIBLE" in r["report_path"].read_text(encoding="utf-8")


def test_v_in_separate_file(tmp_path):
    paths = _run_protocols(tmp_path / "Vsep", lambda: _rows(keep_v=False))
    r = run_ml09(_rows(keep_v=False), validation_rows=_v_rows(), out_dir=tmp_path / "ml09_ARTIFICIEL", **paths)
    assert r["validation_set"]["rows_in_separate_file"] == 3
    assert r["protocols"]["A"]["status"] == EVALUATED and r["protocols"]["B"]["status"] == EVALUATED


def test_separate_v_file_must_contain_only_v(tmp_path):
    paths = _run_protocols(tmp_path / "Vbad", lambda: _rows(keep_v=False))
    bad = _v_rows() + [_rows(keep_v=False)[0]]
    with pytest.raises(ProvenanceError, match="ne doit contenir que V"):
        run_ml09(_rows(keep_v=False), validation_rows=bad, out_dir=tmp_path / "ml09_ARTIFICIEL", **paths)


def test_v_alert_also_in_learning_campaigns_is_refused(tmp_path):
    paths = _run_protocols(tmp_path / "Vdup", lambda: _rows(keep_v=False))
    v = _v_rows()
    v[0]["alert_id"] = _rows(keep_v=False)[0]["alert_id"]
    with pytest.raises(ProvenanceError, match="aussi presents hors V"):
        run_ml09(_rows(keep_v=False), validation_rows=v, out_dir=tmp_path / "ml09_ARTIFICIEL", **paths)


def test_v_ambiguity_blocks(ref, tmp_path):
    rows = _rows()
    next(r for r in rows if r["campaign"] == 99)["split"] = "test"
    with pytest.raises(ValidationReservationAmbiguity):
        _ml09(ref["paths"], tmp_path, rows=rows)


# --------------------------------------------------------------------------- garde-fous
def test_artificial_cannot_write_final_ml_in_results(ref, tmp_path):
    target = ROOT / "results" / "final_ml.md"
    existed = target.exists()
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        _ml09(ref["paths"], tmp_path, report_path=target)
    assert target.exists() == existed


def test_run_command_refuses_artificial_file(tmp_path):
    path = tmp_path / "ARTIFICIEL.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in _rows()), encoding="utf-8")
    with pytest.raises(SystemExit, match="artificial"):
        main(["run", "--data", str(path), "--out-dir", str(tmp_path / "o"), "--report", str(tmp_path / "r.md")])
