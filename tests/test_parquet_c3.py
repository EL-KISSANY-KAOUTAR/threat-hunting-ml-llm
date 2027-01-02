"""Compatibilite Parquet de bout en bout pour le jeu C3 (donnees ARTIFICIELLES, fichiers temporaires).

Le fichier est ecrit avec le MEME schema pyarrow que tools/build_dataset.py de E2
(branche data-07-build-dataset, commit d80e456) : listes list<string>, campaign int64
nullable, rule_level int64, autres colonnes en texte nullable. Le schema est recopie ici
pour tester le format livre sans dependre de ce script, pas encore dans main.

Lancer depuis la racine du depot :  .venv/Scripts/python.exe -m pytest tests/test_parquet_c3.py -v
"""
import copy
import subprocess
import sys
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ml.precheck import precheck  # noqa: E402
from ml.protocol_a import select_protocol_a, split_protocol_a  # noqa: E402
from ml.protocol_b import assign_protocol_b, load_c3_file, normalize_campaigns  # noqa: E402
from ml.smoke_data import make_protocol_a_rows, make_protocol_b_rows  # noqa: E402
from ml.train import data_fingerprint  # noqa: E402

import pandas as pd  # noqa: E402

DATA07_SCHEMA = pa.schema([
    ("alert_id", pa.string()), ("timestamp", pa.string()), ("agent_name", pa.string()),
    ("rule_id", pa.string()), ("rule_level", pa.int64()), ("rule_description", pa.string()),
    ("rule_groups", pa.list_(pa.string())), ("mitre_ids", pa.list_(pa.string())),
    ("event_id", pa.string()), ("command_line", pa.string()), ("image", pa.string()),
    ("parent_image", pa.string()), ("user", pa.string()), ("run_id", pa.string()),
    ("campaign", pa.int64()), ("label_gt", pa.string()), ("a1_class", pa.string()),
    ("split", pa.string()),
])


def write_parquet(rows, path: Path) -> Path:
    pq.write_table(pa.Table.from_pylist(copy.deepcopy(rows), schema=DATA07_SCHEMA), path)
    return path


def normalize_and_return(rows):
    normalize_campaigns(rows)
    return rows


@pytest.fixture(scope="module")
def parquet_a(tmp_path_factory):
    return write_parquet(make_protocol_a_rows(), tmp_path_factory.mktemp("pq") / "a.parquet")


def test_c3_validator_accepts_parquet(parquet_a):
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "validate.py"), "C3", str(parquet_a)],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "83/83" in out.stdout


def test_roundtrip_preserves_lists_nulls_and_campaign_after_counted_conversion(parquet_a):
    rows = make_protocol_a_rows()
    back = load_c3_file(parquet_a)
    assert len(back) == len(rows)
    for col in ("rule_groups", "mitre_ids"):                       # vraies listes, [] conserve
        assert [r[col] for r in back] == [r[col] for r in rows]
    for col in ("command_line", "run_id", "event_id", "image"):    # null conserve
        assert [r[col] for r in back] == [r[col] for r in rows]
    # campaign : int64 nullable -> relu en flottant par pandas ; jamais accepte en silence.
    assert {type(r["campaign"]) for r in back} == {float, type(None)}
    types = normalize_campaigns(back)
    assert types["converted_float_to_int"] == sum(r["campaign"] is not None for r in rows)
    assert back == normalize_and_return(rows)


def test_same_fingerprint_and_same_selection_as_in_memory(parquet_a):
    rows = normalize_and_return(make_protocol_a_rows())
    back = load_c3_file(parquet_a)
    normalize_campaigns(back)
    assert data_fingerprint(back) == data_fingerprint(rows)       # ML-11 reconnait le meme jeu
    usable_m, _ = select_protocol_a(pd.DataFrame(rows))
    usable_p, _ = select_protocol_a(pd.DataFrame(back))
    _, te_m = split_protocol_a(usable_m)
    _, te_p = split_protocol_a(usable_p)
    assert list(te_p["alert_id"]) == list(te_m["alert_id"])


def test_protocol_b_selection_from_parquet(tmp_path):
    rows = normalize_and_return(make_protocol_b_rows())
    back = load_c3_file(write_parquet(make_protocol_b_rows(), tmp_path / "b.parquet"))
    normalize_campaigns(back)
    kw = dict(allow_validation_ambiguity=True)
    tr_m, te_m, _ = assign_protocol_b(pd.DataFrame(rows), **kw)
    tr_p, te_p, _ = assign_protocol_b(pd.DataFrame(back), **kw)
    assert list(tr_p["alert_id"]) == list(tr_m["alert_id"])
    assert list(te_p["alert_id"]) == list(te_m["alert_id"])


def test_campaign_without_nulls_stays_integer(tmp_path):
    rows = [r for r in make_protocol_b_rows() if r["campaign"] is not None]
    back = load_c3_file(write_parquet(rows, tmp_path / "c.parquet"))
    assert {type(r["campaign"]) for r in back} == {int}


def test_precheck_reads_parquet(parquet_a):
    levels = {c["id"]: c["level"] for c in precheck(parquet_a)["checks"]}
    assert "file.format" not in levels                           # format lisible
    assert levels["c3.schema"] == "OK" and levels["data.campaign_type"] == "INFO"
    assert levels["data.artificial"] == "BLOQUANT"                # jeu artificiel, jamais PRET
