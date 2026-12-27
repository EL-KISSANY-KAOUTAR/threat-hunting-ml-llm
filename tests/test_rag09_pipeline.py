"""Tests hors ligne de la chaine RAG-09 : seuls Ollama et Qdrant sont simules."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

pytest.importorskip("sentence_transformers")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "copilot"))

import api  # noqa: E402
import benchmark_rag as rag  # noqa: E402
from citation_checker import check_citations, check_structure  # noqa: E402

FIX = ROOT / "fixtures" / "c1_alerts"
SSH = "06_synthetic_ssh_bruteforce.json"
LOGON = "02_win_logon_success_4624.json"
POWERSHELL = "05_synthetic_powershell_encoded_high.json"

GUIDE = (
    "1. OBSERVATIONS\nEchecs SSH.\n2. HYPOTHESES MITRE\n{mitre} [S1]\n"
    "3. RECOMMANDATIONS SOC\nVerifier les journaux [S2].\n4. LIMITES\nNon confirme."
)
EXTRACTION = {
    "problem": "p",
    "severity": {"level": "low", "justification": "j"},
    "mitre": {"tactics": [], "techniques": []},
    "compliance": {"observations": [], "confirmed_violation": False},
}


class Vector(list):
    def tolist(self):
        return list(self)


class FakeEmbedding:
    def __init__(self):
        self.queries = []

    def encode(self, text, **kwargs):
        self.queries.append(text)
        return Vector([0.0] * 384)


def load(name):
    alert = json.loads((FIX / name).read_text(encoding="utf-8"))
    c4 = {
        "alert_id": alert["id"], "alert_timestamp": alert["timestamp"],
        "agent_name": alert["agent"]["name"], "model_version": "simulated",
        "rf_label": "attack", "rf_proba": 0.8, "dbscan_cluster": None,
        "dbscan_noise": None, "route_to_copilot": True, "status": "done",
        "error_msg": None, "created_at": datetime.now(timezone.utc).isoformat(),
    }
    return alert, c4


def point(attack_id, score, chunk=1):
    return {"id": f"id-{attack_id}-{chunk}", "score": score, "payload": {
        "attack_id": attack_id, "technique": attack_id,
        "text": f"passage {chunk}", "chunk_index": chunk,
        "source_url": "https://attack.mitre.org/techniques/" + attack_id}}


@pytest.fixture
def services(monkeypatch):
    """Remplacer uniquement les appels HTTP ; tout le code de api.py s'execute."""
    state = {"guide": GUIDE.format(mitre="T1110"), "done_reason": "stop",
             "prompt_tokens": 2600,
             "prompts": [], "filters": []}

    def http_json(url, data=None, timeout=60):
        if "points/query" in url:
            conditions = data["filter"]["must"]
            if conditions:
                wanted = conditions[0]["match"]["any"]
                state["filters"].append(wanted)
                chunk = 0 if len(conditions) == 2 else 1
                points = [point(mid, 0.4, chunk) for mid in wanted]
            else:
                points = [point("T1003.002", 0.7), point("T1021.004", 0.6),
                          point("T1078", 0.5)]
            return {"status": "ok", "result": {"points": points}}
        if data.get("format") == "json":
            return {"message": {"content": json.dumps(EXTRACTION)}}
        state["prompts"].append(data["messages"][1]["content"])
        return {"message": {"content": state["guide"]},
                "done_reason": state["done_reason"],
                "prompt_eval_count": state["prompt_tokens"], "eval_count": 300}

    monkeypatch.setattr(rag, "http_json", http_json)
    return state


def run(name=SSH):
    alert, c4 = load(name)
    return api.generate_guide(alert, c4, embedding_model=FakeEmbedding())


def test_chaine_complete_produit_un_c5_done(services):
    document = run()
    assert document["status"] == "done", document["error_msg"]
    assert api.validate_c5(document)


@pytest.mark.parametrize("version", ["guide_v1", "guide_v2"])
def test_version_du_prompt_enregistree(services, monkeypatch, version):
    monkeypatch.setattr(api, "PROMPT_VERSION", version)
    assert run()["prompt_version"] == version


def test_technique_wazuh_hors_top_20_est_recuperee(services):
    document = run()
    alert, _ = load(SSH)
    assert services["filters"][0] == sorted(alert["rule"]["mitre"]["id"])
    assert document["sources"][0]["title"] in alert["rule"]["mitre"]["id"]


def test_llm_recoit_le_debut_de_chaque_document(services):
    document = run()
    assert all(s["chunk_id"].endswith("-0") for s in document["sources"])
    assert "passage 0" in services["prompts"][0]
    assert "passage 1" not in services["prompts"][0]


def test_prompt_contient_de_vrais_retours_a_la_ligne(services):
    run()
    assert services["prompts"][0].startswith("ALERTE WAZUH C1 :\n")


@pytest.mark.parametrize("guide, message", [
    ("1. OBSERVATIONS : echecs [S1]", "Sections manquantes"),
    (GUIDE.format(mitre="T1110") + " sudo [C1]", "citations invalides"),
    (GUIDE.format(mitre="T1110") + " [S9]", "citations invalides"),
    (GUIDE.format(mitre="T1059"), "T1059"),
])
def test_guides_non_conformes_refuses(services, guide, message):
    services["guide"] = guide
    document = run()
    assert document["status"] == "error"
    assert message in document["error_msg"]


def test_guide_tronque_refuse(services):
    services["done_reason"] = "length"
    assert "limite de tokens" in run()["error_msg"]


def test_contexte_depasse_refuse(services):
    services["prompt_tokens"] = 3879
    assert "Contexte depasse : 4179" in run()["error_msg"]


def test_long_message_windows_coupe_sans_modifier_l_alerte():
    alert, _ = load(LOGON)
    original = json.dumps(alert)
    shortened = api.shorten_windows_message(alert)
    assert shortened["data"]["win"]["system"]["message"].endswith("[message coupe]")
    assert shortened["data"]["win"]["eventdata"] == alert["data"]["win"]["eventdata"]
    assert len(json.dumps(shortened)) < 0.6 * len(original)
    assert json.dumps(alert) == original


@pytest.mark.parametrize("name", [SSH, "04_win_system_error_no_mitre.json"])
def test_message_court_ou_absent_conserve(name):
    alert, _ = load(name)
    assert api.shorten_windows_message(alert) == alert


def test_powershell_decode_sans_execution(services):
    services["guide"] = GUIDE.format(mitre="T1059.001")
    document = run(POWERSHELL)
    assert document["status"] == "done", document["error_msg"]
    assert "Write-Host 'fixture'" in services["prompts"][0]


@pytest.mark.parametrize("command", [
    None, "", "powershell.exe -File a.ps1", "powershell -enc %%%", "powershell -enc QQ=="])
def test_decodage_powershell_impossible(command):
    assert api.decode_powershell_command(command) is None


def test_citations_groupees_acceptees():
    result = check_citations("T1110 [S1, S2]", [{"ref": "S1"}, {"ref": "S2"}])
    assert result["passed"] and result["n_citations"] == 2


def test_structure_accepte_accents_et_markdown():
    assert check_structure(
        "**1. Observations**\n## 2. Hypothèses MITRE\n"
        "3. Recommandations SOC\n4. Limites") == []
