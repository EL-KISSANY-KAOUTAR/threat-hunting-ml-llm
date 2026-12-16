"""RAG-08 : profils de corpus de copilot/index_mitre.py (mitre, nist, ir).

Sans serveur Qdrant ni modèle : on vérifie la préparation des passages,
les métadonnées utiles à C5.sources et la stabilité du comportement MITRE.
Ignorés si les dépendances du copilote (nltk, torch, sentence-transformers,
qdrant-client) ne sont pas installées dans l'environnement courant.
"""

import sys
import uuid
from pathlib import Path

import pytest

for _module in ("nltk", "torch", "sentence_transformers", "qdrant_client"):
    pytest.importorskip(_module)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "copilot"))
import index_mitre as index  # noqa: E402


def test_mitre_profile_unchanged():
    profile = index.CORPORA["mitre"]
    assert profile["collection"] == "mitre_bge_small_v15"
    assert profile["pattern"] == "T*.txt"
    assert index.parse_args([]).corpus == "mitre"

    docs = index.prepare_documents("mitre")
    first = docs[0]
    # Mêmes clés de charge utile qu'avant RAG-08.
    assert set(first) == {
        "attack_id", "technique", "tactics", "source_url",
        "source_file", "chunk_index", "text",
    }
    # Même identifiant de point qu'avant : uuid5("<attack_id>:<chunk_index>").
    expected = str(uuid.uuid5(
        uuid.NAMESPACE_URL, f"{first['attack_id']}:{first['chunk_index']}"
    ))
    assert index.point_id(first, "attack_id") == expected


@pytest.mark.parametrize("corpus, n_files, collection", [
    ("nist", 22, "nist_bge_small_v15"),
    ("ir", 10, "ir_bge_small_v15"),
])
def test_nist_ir_documents(corpus, n_files, collection):
    profile = index.CORPORA[corpus]
    assert profile["collection"] == collection

    docs = index.prepare_documents(corpus)
    assert len({d["source_file"] for d in docs}) == n_files

    ids = [index.point_id(d, profile["id_key"]) for d in docs]
    assert len(ids) == len(set(ids))

    for doc in docs:
        assert doc["text"].strip()
        assert doc["collection"] == corpus
        assert doc["doc_id"] and doc["title"]
        assert doc["source_url"].startswith("https://nvlpubs.nist.gov/")


def test_metadata_examples():
    nist = {d["doc_id"]: d for d in index.prepare_documents("nist")}
    assert nist["DE.CM"]["title"] == "DE.CM Continuous Monitoring"
    assert nist["DE.CM"]["function"] == "DETECT (DE)"

    ir = {d["doc_id"]: d for d in index.prepare_documents("ir")}
    assert ir["SP800-61r3_2.2"]["section"] == "2.2"
    assert ir["SP800-61r3_2.2"]["title"] == (
        "NIST SP 800-61r3 2.2 Incident Response Roles and Responsibilities"
    )
