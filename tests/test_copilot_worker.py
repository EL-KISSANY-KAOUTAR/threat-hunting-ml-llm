"""Tests INT-06 : service copilote, sans labo ni LLM (faux indexeur, fausse fonction generate_guide).

Lancer : python -m pytest tests/test_copilot_worker.py -v
Ces tests verifient le SERVICE (selection, deduplication, erreurs, reprise), pas la qualite
des guides (RAG-06 / RAG-09, E5).
"""
from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("copilot_worker", ROOT / "copilot" / "worker.py")
cw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cw)
ml_worker = __import__("ml.worker", fromlist=["run_service"])

T0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)


def ts(s: float) -> str:
    return (T0 + timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def c1(n: int, s: float) -> dict:
    return {"id": f"1796500000.{n:06d}", "timestamp": ts(s), "agent": {"name": "ubuntu2204"},
            "rule": {"id": "5712", "level": 10, "description": "sshd: brute force", "groups": ["sshd"]}}


def c4(n: int, s: float, routed: bool = True, status: str = "done") -> dict:
    return {"alert_id": f"1796500000.{n:06d}", "alert_timestamp": ts(s), "agent_name": "ubuntu2204",
            "model_version": "rf_smoke", "rf_label": "attack" if routed else "benign", "rf_proba": 0.7,
            "dbscan_cluster": None, "dbscan_noise": None, "route_to_copilot": routed, "status": status,
            "error_msg": None, "created_at": ts(s + 1)}


def done_c5(alert: dict, _c4: dict) -> dict:
    """Imite generate_guide() quand tout va bien."""
    return {"alert_id": alert["id"], "status": "done", "guide": "Observation [S1]. Hypothese [S2]. [S3]",
            "sources": [{"ref": f"S{i}", "collection": "mitre", "chunk_id": str(i), "title": "T1110",
                         "url": "https://attack.mitre.org/techniques/T1110/"} for i in (1, 2, 3)],
            "citation_check": {"passed": True, "n_citations": 3, "invalid_citations": []},
            "llm_model": "qwen3:8b", "prompt_version": "guide_v1", "latency_s": 42.0, "error_msg": None,
            "created_at": datetime.now(timezone.utc).isoformat()}


class FakeES:
    """Imite les appels de CopilotES : routed_c4, existing_c5, get_c1, write_c5."""

    def __init__(self):
        self.c1: dict[str, dict] = {}
        self.ml: list[dict] = []
        self.c5: dict[str, dict] = {}
        self.down = False

    def _check(self):
        if self.down:
            raise ConnectionError("indexeur injoignable")

    def routed_c4(self, since_ms, start, size):
        self._check()
        rows = [d for d in self.ml if d["status"] == "done" and d["route_to_copilot"] is True
                and (since_ms is None or cw._to_ms(d["alert_timestamp"]) >= since_ms)]
        rows.sort(key=lambda d: cw._to_ms(d["alert_timestamp"]))
        return rows[start:start + size]

    def existing_c5(self, ids):
        self._check()
        return {i for i in ids if i in self.c5}

    def get_c1(self, alert_id):
        self._check()
        return self.c1.get(alert_id)

    def write_c5(self, doc):
        self._check()
        if doc["alert_id"] in self.c5:
            return "deja present"
        self.c5[doc["alert_id"]] = doc
        return "ecrit"


def lab(n_routed=3, n_benign=2):
    es = FakeES()
    for i in range(n_routed):
        es.c1[c1(i, i)["id"]] = c1(i, i)
        es.ml.append(c4(i, i))
    for j in range(100, 100 + n_benign):
        es.c1[c1(j, j)["id"]] = c1(j, j)
        es.ml.append(c4(j, j, routed=False))
    return es


def poller(es, generate=done_c5, batch=200):
    calls = []

    def gen(a, b):
        calls.append(a["id"])
        return generate(a, b)

    return cw.CopilotPoller(es, gen, batch=batch, log=lambda *_: None), calls


def test_alerte_routee_donne_un_c5_done():
    es = lab(n_routed=2, n_benign=0)
    p, calls = poller(es)
    c = p.poll_once()
    assert c["ecrites"] == 2 and c["done"] == 2
    assert set(es.c5) == {"1796500000.000000", "1796500000.000001"}
    assert all(d["status"] == "done" for d in es.c5.values())


def test_seules_les_alertes_routees_sont_traitees():
    es = lab(n_routed=1, n_benign=3)
    p, calls = poller(es)
    p.poll_once()
    assert calls == ["1796500000.000000"]          # les C4 benign ne sont jamais envoyes au LLM
    es.ml.append(c4(50, 50, status="error"))         # C4 en erreur : non routable
    p.poll_once()
    assert "1796500000.000050" not in calls


def test_relance_sans_doublon_et_sans_rappel_du_llm():
    es = lab(n_routed=3, n_benign=0)
    poller(es)[0].poll_once()
    p2, calls2 = poller(es)                          # nouveau demarrage du service
    c = p2.poll_once()
    assert calls2 == [] and c["ecrites"] == 0 and c["deja_presentes"] == 3
    assert len(es.c5) == 3


def test_nouvelle_alerte_routee_traitee_au_passage_suivant():
    es = lab(n_routed=1, n_benign=0)
    p, calls = poller(es)
    p.poll_once()
    es.c1[c1(7, 70)["id"]] = c1(7, 70)
    es.ml.append(c4(7, 70))
    c = p.poll_once()
    assert c["ecrites"] == 1 and calls[-1] == "1796500000.000007"
    assert p.poll_once()["ecrites"] == 0


def test_delai_llm_depasse_donne_status_error_et_le_service_continue():
    es = lab(n_routed=2, n_benign=0)

    def gen(alert, _c4):                              # generate_guide renvoie un C5 error (CopilotTimeoutError)
        if alert["id"].endswith("000000"):
            return cw.error_c5(alert["id"], "CopilotTimeoutError: Delai global de 120 s depasse.", 120.0)
        return done_c5(alert, _c4)

    c = poller(es, generate=gen)[0].poll_once()
    assert c["error"] == 1 and c["done"] == 1
    assert es.c5["1796500000.000000"]["status"] == "error"
    assert "120 s" in es.c5["1796500000.000000"]["error_msg"]


def test_exception_du_copilote_donne_status_error():
    es = lab(n_routed=2, n_benign=0)

    def gen(alert, _c4):
        if alert["id"].endswith("000001"):
            raise RuntimeError("Qdrant injoignable")
        return done_c5(alert, _c4)

    c = poller(es, generate=gen)[0].poll_once()
    assert c["done"] == 1 and c["error"] == 1
    assert es.c5["1796500000.000001"]["error_msg"] == "RuntimeError: Qdrant injoignable"


def test_c1_introuvable_donne_status_error_sans_appel_du_llm():
    es = lab(n_routed=1, n_benign=0)
    es.c1.clear()
    p, calls = poller(es)
    c = p.poll_once()
    assert calls == [] and c["error"] == 1
    assert "C1 introuvable" in es.c5["1796500000.000000"]["error_msg"]


def test_toutes_les_alertes_traitees_sur_plusieurs_pages():
    es = lab(n_routed=7, n_benign=0)
    c = poller(es, batch=3)[0].poll_once()
    assert c["ecrites"] == 7 and len(es.c5) == 7


def test_indexeur_arrete_le_service_ne_plante_pas_puis_reprend():
    es = lab(n_routed=2, n_benign=0)
    es.down = True
    p, _ = poller(es)
    logs, n = [], {"i": 0}

    def fake_sleep(_):
        n["i"] += 1
        if n["i"] == 1:
            es.down = False
        else:
            raise KeyboardInterrupt

    assert ml_worker.run_service(p, interval=30, once=False, sleep=fake_sleep, log=logs.append) == 0
    assert any("indexeur indisponible" in line for line in logs)
    assert len(es.c5) == 2


def test_c5_ecrits_conformes_au_contrat_c5():
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = ROOT / "schemas" / "C5_copilot_response_v1.schema.json"
    if not schema_path.exists():
        pytest.skip("schema C5 absent")
    schema = json.loads(schema_path.read_text(encoding="utf-8-sig"))
    es = lab(n_routed=3, n_benign=0)
    es.c1.pop("1796500000.000002")                    # 1 error (C1 introuvable)

    def gen(alert, _c4):
        if alert["id"].endswith("000001"):
            return cw.error_c5(alert["id"], "CopilotTimeoutError: Delai global de 120 s depasse.", 120.0)
        return done_c5(alert, _c4)

    poller(es, generate=gen)[0].poll_once()
    assert {d["status"] for d in es.c5.values()} == {"done", "error"}
    for doc in es.c5.values():
        jsonschema.validate(doc, schema)
