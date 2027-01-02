"""Tests de ml/reception.py sur un jeu ARTIFICIEL de forme « v0 » (fichiers temporaires).

Forme imitee de la fiche dataset_v0 de E2 : une execution d'attaque (campagne 1) et des
alertes unlabeled, aucune benign : A et B sont donc impossibles, ce qui doit etre classe
en blocage attendu « EFFECTIFS ET CLASSES », pas en erreur de format.
Lancer :  .venv/Scripts/python.exe -m pytest tests/test_reception.py -v
"""
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from ml.reception import main, parse_card, receive  # noqa: E402
from ml.smoke_data import _ATTACK, _BENIGN, _row  # noqa: E402
from test_parquet_c3 import DATA07_SCHEMA  # noqa: E402


def v0_rows(*, artificial: bool = False):
    rows = []
    for n in range(8):   # execution R-101, 29/11 15:33-15:35, comme la fiche v0 de E2
        r = _row(n, _ATTACK[3], label_gt="attack", split="unassigned", campaign=1, run_id="R-101", day=29,
                 id_prefix="1796")
        r["timestamp"] = f"2026-11-29T15:34:{n:02d}.000+0000"
        rows.append(r)
    for n in range(8, 18):
        rows.append(_row(n, _BENIGN[0], label_gt="unlabeled", split="unassigned", campaign=None, run_id=None,
                         day=22, id_prefix="1796"))
    if not artificial:
        for r in rows:
            r["rule_description"] = r["rule_description"].replace("[ARTIFICIEL] ", "")
    return rows


def write_gt(path: Path) -> Path:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["run_id", "campaign", "scenario_id", "mitre_id", "host", "start_utc", "end_utc", "kind",
                    "operator", "notes"])
        w.writerow(["R-101", 1, "S06", "T1110.001", "ubuntu2204", "2026-11-29T15:33:00Z", "2026-11-29T15:35:00Z",
                    "attack", "E2", "test"])
    return path


def write_card(path: Path, data: Path, rows, *, sha: str | None = None, rows_override=None) -> Path:
    """Fiche au format de build_dataset.write_card (DATA-07, d80e456)."""
    c = lambda k: ", ".join(f"{a} = {b}" for a, b in sorted(Counter(r[k] for r in rows).items()))  # noqa: E731
    runs = Counter((r["run_id"], r["campaign"], r["label_gt"]) for r in rows if r["run_id"])
    text = "\n".join([
        f"# Fiche du jeu de donnees : {data.name}", "",
        f"- SHA-256 : `{sha or hashlib.sha256(data.read_bytes()).hexdigest()}`",
        "- Periode couverte (UTC) : 2026-11-22T08:00:00+00:00 -> 2026-11-29T15:34:07+00:00", "",
        "## Volumes",
        f"- Alertes lues : {len(rows)} ; doublons d'alert_id retires : 0 ; alertes ignorees (champs C1 manquants) : 0",
        f"- Lignes ecrites : {rows_override if rows_override is not None else len(rows)}", "",
        "## Etiquettes (label_gt)", *[f"- {k} : {v}" for k, v in sorted(Counter(r["label_gt"] for r in rows).items())], "",
        "## Executions C2 representees", *[f"- {a} (campagne {b}, {k}) : {n} alerte(s)" for (a, b, k), n in runs.items()], "",
        "## Repartition",
        f"- Par machine (agent_name) : {c('agent_name')}",
        f"- Par classe a1_class : {c('a1_class')}",
        f"- Par split : {c('split')}", ""])
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def v0(tmp_path):
    rows = v0_rows()
    data = tmp_path / "dataset_v0.parquet"
    pq.write_table(pa.Table.from_pylist(rows, schema=DATA07_SCHEMA), data)
    sha = hashlib.sha256(data.read_bytes()).hexdigest()
    return {"rows": rows, "data": data, "sha": sha, "gt": write_gt(tmp_path / "ground_truth.csv"),
            "card": write_card(tmp_path / "dataset_v0_card.md", data, rows)}


def _ids(rec, cat):
    return rec["blocking_by_category"][cat]


def test_v0_format_and_provenance_ok_sizes_blocked_as_expected(v0, monkeypatch):
    from sklearn.ensemble import RandomForestClassifier
    monkeypatch.setattr(RandomForestClassifier, "fit", lambda *a, **k: (_ for _ in ()).throw(AssertionError("fit")))
    rec = receive(v0["data"], announced_sha256=v0["sha"], ground_truth=v0["gt"], card=v0["card"])
    steps = {s["step"]: s["ok"] for s in rec["steps"]}
    assert steps["1. empreinte"] and steps["2. validation C3"] and steps["4. comparaison avec la fiche"]
    assert _ids(rec, "FORMAT") == [] and _ids(rec, "PROVENANCE / COHERENCE") == []
    assert set(_ids(rec, "EFFECTIFS ET CLASSES")) == {"a.sizes", "b.sizes"}
    assert rec["verdict"].startswith("FORMAT ET PROVENANCE CONFORMES")
    assert rec["model_trained"] is False and "NON VALIDÉ" in rec["banner"]


def test_hash_mismatch_stops_before_reading(v0, monkeypatch):
    import ml.reception as r
    monkeypatch.setattr(r, "precheck", lambda *a, **k: (_ for _ in ()).throw(AssertionError("lu")))
    rec = receive(v0["data"], announced_sha256="0" * 64, ground_truth=v0["gt"], card=v0["card"])
    assert rec["verdict"].startswith("ARRETE") and len(rec["steps"]) == 1


@pytest.mark.parametrize("bad", ["", "abc123", "a128aaa5…a6ad"])
def test_incomplete_hash_is_refused(v0, bad):
    assert receive(v0["data"], announced_sha256=bad, ground_truth=None, card=None)["verdict"].startswith("ARRETE")


def test_card_hash_differs_from_file_stops(v0, tmp_path):
    card = write_card(tmp_path / "autre_card.md", v0["data"], v0["rows"], sha="f" * 64)
    rec = receive(v0["data"], announced_sha256=v0["sha"], ground_truth=v0["gt"], card=card)
    assert rec["verdict"].startswith("ARRETE")


def test_card_count_mismatch_is_reported(v0, tmp_path):
    card = write_card(tmp_path / "c.md", v0["data"], v0["rows"], rows_override=19)
    rec = receive(v0["data"], announced_sha256=v0["sha"], ground_truth=v0["gt"], card=card)
    bad = [c["element"] for c in rec["card_comparison"] if not c["conforme"]]
    assert bad == ["lignes"] and rec["verdict"].startswith("RECU AVEC INCOHERENCES")


def test_provenance_problem_is_not_confused_with_sizes(v0, tmp_path):
    rows = v0_rows()
    rows[0]["timestamp"] = "2026-11-29T18:00:00.000+0000"        # hors de la fenetre de R-101
    data = tmp_path / "p.parquet"
    pq.write_table(pa.Table.from_pylist(rows, schema=DATA07_SCHEMA), data)
    rec = receive(data, announced_sha256=hashlib.sha256(data.read_bytes()).hexdigest(), ground_truth=v0["gt"],
                  card=None)
    assert "gt.window" in _ids(rec, "PROVENANCE / COHERENCE")
    assert _ids(rec, "FORMAT") == []


def test_parse_card():
    card = parse_card("- SHA-256 : `" + "a" * 64 + "`\n- Lignes ecrites : 18\n## Etiquettes (label_gt)\n"
                      "- attack : 8\n- unlabeled : 10\n## Executions C2 representees\n"
                      "- R-101 (campagne 1, attack) : 8 alerte(s)\n## Repartition\n"
                      "- Par machine (agent_name) : SOC-ENDPOINT = 10, ubuntu2204 = 8\n"
                      "- Par classe a1_class : low = 17, medium = 1\n- Par split : unassigned = 18\n")
    assert card["rows"] == 18 and card["labels"] == {"attack": 8, "unlabeled": 10}
    assert card["runs"] == {"R-101": {"campaign": 1, "kind": "attack", "n": 8}}
    assert card["a1_class"] == {"low": 17, "medium": 1} and card["unparsed_sections"] == []


def test_cli_writes_traceable_report(v0, tmp_path):
    out = tmp_path / "reception_v0.md"
    code = main(["--data", str(v0["data"]), "--sha256", v0["sha"], "--ground-truth", str(v0["gt"]),
                 "--card", str(v0["card"]), "--out", str(out)])
    assert code == 0
    md = out.read_text(encoding="utf-8")
    assert v0["sha"] in md and "NON VALIDÉ POUR LES EXPÉRIENCES" in md and "Modèle entraîné | **non**" in md
    assert json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))["computed_sha256"] == v0["sha"]


def test_artificial_report_cannot_be_written_in_results(tmp_path):
    rows = v0_rows(artificial=True)
    data = tmp_path / "a.parquet"
    pq.write_table(pa.Table.from_pylist(rows, schema=DATA07_SCHEMA), data)
    sha = hashlib.sha256(data.read_bytes()).hexdigest()
    target = ROOT / "results" / "_garde_fou_ARTIFICIEL_reception.md"
    with pytest.raises(ValueError, match="interdit d'ecrire dans"):
        main(["--data", str(data), "--sha256", sha, "--out", str(target)])
    assert not target.exists()
    # ailleurs : ecrit, mais lignes artificielles = incoherence de provenance -> code 1
    assert main(["--data", str(data), "--sha256", sha, "--out", str(tmp_path / "r.md")]) == 1
