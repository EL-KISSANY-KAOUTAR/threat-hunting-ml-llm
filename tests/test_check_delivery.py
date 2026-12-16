"""Tests de ml/check_delivery.py avec un modele du protocole B entraine sur donnees ARTIFICIELLES.

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/test_check_delivery.py -v
Les modeles sont ecrits dans des dossiers temporaires et ne s'appellent jamais rf_v1.
"""
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.check_delivery import check_delivery, main, write_sums  # noqa: E402
from ml.protocol_b import run_protocol_b  # noqa: E402
from ml.smoke_data import PROTOCOL_B_DATA_ORIGIN, make_protocol_b_rows  # noqa: E402

STEM = "rf_b_ARTIFICIEL"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    base = tmp_path_factory.mktemp("delivery")
    run_protocol_b(make_protocol_b_rows(), out_dir=base / "expB_ARTIFICIEL", model_path=base / f"{STEM}.joblib",
                   data_origin=PROTOCOL_B_DATA_ORIGIN, allow_validation_ambiguity=True)
    return base


@pytest.fixture
def model(built, tmp_path):
    for p in built.glob(f"{STEM}.*"):
        shutil.copy(p, tmp_path / p.name)
    shutil.copytree(built / "expB_ARTIFICIEL", tmp_path / "expB_ARTIFICIEL")
    return tmp_path / f"{STEM}.joblib"


def _levels(result) -> dict:
    return {c["id"]: c["level"] for c in result["checks"]}


def _edit_meta(model: Path, **changes) -> None:
    p = model.with_name(model.stem + ".metadata.json")
    meta = json.loads(p.read_text(encoding="utf-8"))
    meta.update(changes)
    p.write_text(json.dumps(meta), encoding="utf-8")


def test_artificial_model_is_compatible_but_not_deliverable(model):
    write_sums(model, True)
    result = check_delivery(model)
    lv = _levels(result)
    assert all(lv[k] == "OK" for k in ("files", "metadata", "sha256.model", "sha256.sums", "versions.strict",
                                       "worker.load", "worker.c4"))
    assert lv["provenance"] == "ATTENTION"
    assert result["status"].startswith("TEST TECHNIQUE") and "NON LIVRABLE" in result["status"]
    c4 = next(c for c in result["checks"] if c["id"] == "worker.c4")
    assert "5/5 C4 valide(s)" in c4["title"] and set(c4["detail"]["labels"]) <= {"attack", "benign"}


def test_cli_exit_code_is_not_success_for_artificial(model):
    assert main(["--model", str(model)]) == 1


def test_tampered_model_is_blocking(model):
    write_sums(model, True)
    with model.open("ab") as f:
        f.write(b"\0")
    lv = _levels(check_delivery(model))
    assert lv["sha256.model"] == "BLOQUANT" and lv["sha256.sums"] == "BLOQUANT"


@pytest.mark.parametrize("changes,check", [
    ({"include_rule_level": True}, "metadata"),
    ({"classes_": ["low", "medium", "high"]}, "metadata"),
    ({"protocol": "A"}, "metadata"),
    ({"inference_input_columns": ["timestamp", "rule_level"]}, "metadata"),
    ({"versions": {"scikit-learn": "0.0.1"}}, "versions.strict"),
])
def test_incompatible_metadata_is_blocking(model, changes, check):
    _edit_meta(model, **changes)
    result = check_delivery(model)
    assert _levels(result)[check] == "BLOQUANT" and result["status"] == "BLOQUE"


def test_worker_would_send_rule_level_is_blocking(model):
    _edit_meta(model, include_rule_level=True)
    assert _levels(check_delivery(model))["worker.load"] == "BLOQUANT"


def test_missing_card_is_blocking(model):
    model.with_name(model.stem + ".card.md").unlink()
    assert check_delivery(model)["status"] == "BLOQUE"


def test_artificial_model_named_rf_v1_is_blocking(model):
    renamed = model.with_name("rf_v1.joblib")
    for suffix in (".joblib", ".metadata.json", ".card.md"):
        model.with_name(model.stem + suffix).rename(renamed.with_name("rf_v1" + suffix))
    _edit_meta(renamed, model_version="rf_v1", model_file="rf_v1.joblib")
    assert _levels(check_delivery(renamed))["provenance"] == "BLOQUANT"


def test_sums_for_artificial_model_cannot_be_written_in_models():
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        write_sums(ROOT / "models" / "_garde_fou_ARTIFICIEL.joblib", True)
    assert not (ROOT / "models" / "_garde_fou_ARTIFICIEL.SHA256SUMS").exists()


def test_real_provenance_requires_data_hash(model):
    """Logique du cas reel, simulee sur une copie : sans empreinte du fichier -> reserves."""
    _edit_meta(model, artificial_data=False, banner=None)
    result = check_delivery(model)
    assert _levels(result)["provenance"] == "ATTENTION"
    assert result["status"] == "LIVRABLE AVEC RESERVES"


def test_relative_results_dir_is_resolved_from_repo_root(model, monkeypatch):
    """Sur la machine de E4, results_dir relatif (ecrit par protocol_b) se lit depuis la racine du depot."""
    import ml.check_delivery as cd
    monkeypatch.setattr(cd, "ROOT", model.parent)              # racine simulee : contient expB_ARTIFICIEL/
    _edit_meta(model, artificial_data=False, banner=None, data_file_sha256="a" * 64,
               results_dir="expB_ARTIFICIEL")
    assert _levels(check_delivery(model))["provenance"] == "OK"
    _edit_meta(model, results_dir="absent/expB")
    assert _levels(check_delivery(model))["provenance"] == "ATTENTION"


def test_sha256sums_uses_lf_line_endings(model):
    """`sha256sum -c` (Git Bash, Linux) echoue si les noms de fichiers finissent par \r."""
    path = write_sums(model, artificial=True)
    raw = path.read_bytes()
    assert b"\r" not in raw and raw.count(b"\n") == 3
