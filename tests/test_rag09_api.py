"""Tests unitaires hors ligne de RAG-09 (API C4 vers C5)."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "copilot"))

from api import (
    InvalidInputError,
    RoutingError,
    build_error_c5,
    check_routing,
    generate_guide,
    validate_c4,
    validate_c5,
)

FIXTURE = ROOT / "fixtures" / "c1_alerts" / "06_synthetic_ssh_bruteforce.json"


@pytest.fixture
def alert():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture
def c4(alert):
    return {
        "alert_id": alert["id"],
        "alert_timestamp": alert["timestamp"],
        "agent_name": alert["agent"]["name"],
        "model_version": "rf_test_simulated",
        "rf_label": "suspicious",
        "rf_proba": 0.82,
        "dbscan_cluster": -1,
        "dbscan_noise": True,
        "route_to_copilot": True,
        "status": "done",
        "error_msg": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def test_c4_valide(alert, c4):
    assert validate_c4(c4) is True
    assert check_routing(alert, c4) is True


def test_c4_incomplet_refuse(c4):
    del c4["model_version"]
    with pytest.raises(InvalidInputError):
        validate_c4(c4)


def test_c4_score_invalide_refuse(c4):
    c4["rf_proba"] = 1.5
    with pytest.raises(InvalidInputError):
        validate_c4(c4)


def test_routage_desactive_refuse(alert, c4):
    c4["route_to_copilot"] = False
    with pytest.raises(RoutingError):
        check_routing(alert, c4)


def test_document_c5_erreur_valide(alert):
    document = build_error_c5(
        alert["id"],
        "Timeout Ollama",
        latency_s=120.0,
    )
    assert document["status"] == "error"
    assert validate_c5(document) is True


def test_timeout_ollama_retourne_c5_erreur(alert, c4):
    with patch(
        "api.extract_alert_data",
        side_effect=TimeoutError("Ollama ne repond pas"),
    ):
        document = generate_guide(alert, c4, timeout=120)

    assert document["status"] == "error"
    assert "TimeoutError" in document["error_msg"]
    assert validate_c5(document) is True


def test_generation_c5_done(alert, c4):
    """Verifier la production d'un C5 done avec des composants simules."""

    retrieved = [
        {
            "chunk_id": f"test-chunk-{i}",
            "attack_id": "T1110",
            "technique": "Brute Force",
            "source_url": "https://attack.mitre.org/techniques/T1110",
            "text": "Tentatives repetees d'authentification.",
        }
        for i in range(1, 4)
    ]

    sources = [
        {
            "ref": f"S{i}",
            "collection": "mitre",
            "chunk_id": f"test-chunk-{i}",
            "title": "Brute Force",
            "url": "https://attack.mitre.org/techniques/T1110",
        }
        for i in range(1, 4)
    ]

    guide = (
        "1. OBSERVATIONS : tentatives SSH detectees. "
        "2. HYPOTHESES MITRE : T1110 [S1]. "
        "3. RECOMMANDATIONS SOC : examiner les journaux [S2]. "
        "4. LIMITES : compromission non confirmee [S3]."
    )

    fake_result = (
        guide,
        {"passed": True, "n_citations": 3, "invalid_citations": []},
        {"passed": True, "mentioned_ids": ["T1110"], "unsupported_ids": []},
    )

    with patch("api.extract_alert_data", return_value={}), (
        patch("api.retrieve_mitre_c5", return_value=retrieved)
    ), patch(
        "api.build_c5_sources",
        return_value=(sources, ["Contexte MITRE"] * 3),
    ), patch("api.generate_soc_text", return_value=fake_result):

        document = generate_guide(
            alert,
            c4,
            embedding_model=object(),
            timeout=120,
        )

    assert document["status"] == "done", document
    assert validate_c5(document) is True
    assert len(document["sources"]) == 3
    assert document["citation_check"]["passed"] is True


def test_mitre_non_justifie_refuse(alert, c4):
    """Une technique MITRE absente des sources doit etre refusee."""

    retrieved = [
        {
            "chunk_id": f"test-chunk-{i}",
            "attack_id": "T1110",
            "technique": "Brute Force",
            "source_url": "https://attack.mitre.org/techniques/T1110",
            "text": "Tentatives repetees d'authentification.",
        }
        for i in range(1, 4)
    ]

    sources = [
        {
            "ref": f"S{i}",
            "collection": "mitre",
            "chunk_id": f"test-chunk-{i}",
            "title": "Brute Force",
            "url": "https://attack.mitre.org/techniques/T1110",
        }
        for i in range(1, 4)
    ]

    fake_result = (
        "1. OBSERVATIONS : activite SSH. "
        "2. HYPOTHESES MITRE : T1059 [S1]. "
        "3. RECOMMANDATIONS SOC : verifier les journaux [S2]. "
        "4. LIMITES : hypothese non confirmee [S3].",
        {
            "passed": True,
            "n_citations": 3,
            "invalid_citations": [],
        },
        {
            "passed": False,
            "mentioned_ids": ["T1059"],
            "unsupported_ids": ["T1059"],
        },
    )

    with patch("api.extract_alert_data", return_value={}), (
        patch("api.retrieve_mitre_c5", return_value=retrieved)
    ), patch(
        "api.build_c5_sources",
        return_value=(sources, ["Contexte MITRE"] * 3),
    ), patch("api.generate_soc_text", return_value=fake_result):

        document = generate_guide(
            alert,
            c4,
            embedding_model=object(),
            timeout=120,
        )

    assert document["status"] == "error"
    assert "T1059" in document["error_msg"]
    assert validate_c5(document) is True
