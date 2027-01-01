"""Tests INT-04 : service ML en boucle, sans labo (faux indexeur en memoire).

Lancer : python -m pytest tests/test_worker_int04.py -v
Le modele --dummy est utilise : ces tests verifient le SERVICE (lecture, reprise,
doublons, erreurs), pas la qualite du modele.
"""
from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("worker", ROOT / "ml" / "worker.py")
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

T0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)


def ts(seconds: float) -> str:
    """Horodatage au format Wazuh, ex. 2026-12-04T10:00:05.000+0000."""
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def to_ms(wazuh_ts: str) -> int:
    return int(datetime.strptime(wazuh_ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp() * 1000)


def alert(n: int, seconds: float, level: int = 3, agent: str = "SOC-ENDPOINT") -> dict:
    return {
        "id": f"1796000000.{n:06d}",
        "timestamp": ts(seconds),
        "agent": {"name": agent},
        "rule": {"id": "5710", "level": level, "description": "test", "groups": ["test"]},
    }


class FakeES:
    """Imite les 3 appels du worker : last_processed_ms, alerts_after, write_c4."""

    def __init__(self):
        self.alerts: list[dict] = []   # index wazuh-alerts-*
        self.ml: dict[str, dict] = {}  # index ml-alerts (cle = alert_id)
        self.down = False
        self.writes = 0

    def _check(self):
        if self.down:
            raise ConnectionError("indexeur injoignable")

    def last_processed_ms(self):
        self._check()
        if not self.ml:
            return None
        return max(to_ms(d["alert_timestamp"]) for d in self.ml.values())

    def alerts_after(self, since_ms, cursor, size):
        self._check()
        rows = sorted(((to_ms(a["timestamp"]), a["id"]), a) for a in self.alerts
                      if to_ms(a["timestamp"]) >= since_ms)
        if cursor:
            rows = [r for r in rows if r[0] > tuple(cursor)]
        return [([k[0], k[1]], a) for k, a in rows[:size]]

    def write_c4(self, doc):
        self._check()
        if doc["alert_id"] in self.ml:
            return "deja present"
        self.ml[doc["alert_id"]] = doc
        self.writes += 1
        return "ecrit"


def make_poller(es, batch=200, since_minutes=10_000_000):
    # since_minutes tres grand : ml-alerts vide -> on lit tout le faux index
    return worker.Poller(es, worker.DummyModel(10), "benign", batch, since_minutes, log=lambda *_: None)


def test_aucune_alerte_ratee_meme_avec_beaucoup_de_bruit():
    """Probleme du 27/11 : 200+ alertes de bruit cachaient les alertes J1."""
    es = FakeES()
    es.alerts = [alert(i, i * 0.5) for i in range(450)]          # bruit Windows
    es.alerts.append(alert(999, 10, level=10, agent="ubuntu2204"))  # force brute au milieu
    c = make_poller(es, batch=200).poll_once()
    assert c["ecrites"] == 451
    assert len(es.ml) == 451
    j1 = es.ml["1796000000.000999"]
    assert j1["rf_label"] == "attack" and j1["route_to_copilot"] is True and j1["status"] == "done"


def test_relance_sans_doublon():
    es = FakeES()
    es.alerts = [alert(i, i) for i in range(30)]
    make_poller(es).poll_once()
    assert es.writes == 30
    c = make_poller(es).poll_once()  # nouveau demarrage du service
    assert c["ecrites"] == 0
    assert es.writes == 30 and len(es.ml) == 30


def test_reprise_apres_la_derniere_alerte_traitee():
    """Au redemarrage, le worker ne relit pas tout l'historique : il repart de ml-alerts."""
    es = FakeES()
    es.alerts = [alert(i, i) for i in range(10)]
    make_poller(es).poll_once()
    es.alerts += [alert(100 + i, 100 + i) for i in range(5)]
    p = make_poller(es, since_minutes=0)  # meme avec une fenetre de 0 min, la reprise vient de ml-alerts
    c = p.poll_once()
    assert c["ecrites"] == 5
    assert len(es.ml) == 15


def test_nouvelles_alertes_traitees_au_passage_suivant():
    es = FakeES()
    es.alerts = [alert(i, i) for i in range(5)]
    p = make_poller(es)
    assert p.poll_once()["ecrites"] == 5
    es.alerts += [alert(50, 50, level=12), alert(51, 51)]
    c = p.poll_once()
    assert c["ecrites"] == 2 and c["done"] == 2
    assert p.poll_once()["ecrites"] == 0  # rien de nouveau


def test_alertes_de_la_meme_milliseconde_toutes_traitees():
    es = FakeES()
    es.alerts = [alert(i, 5) for i in range(7)]  # meme horodatage
    c = make_poller(es, batch=3).poll_once()
    assert c["ecrites"] == 7


def test_alerte_mal_formee_donne_status_error_et_le_service_continue():
    es = FakeES()
    bad = alert(1, 1)
    del bad["rule"]["level"]  # le modele ne peut pas calculer ses caracteristiques
    es.alerts = [bad, alert(2, 2)]
    c = make_poller(es).poll_once()
    assert c["error"] == 1 and c["done"] == 1
    doc = es.ml["1796000000.000001"]
    assert doc["status"] == "error" and doc["error_msg"] and doc["rf_label"] is None


def test_alerte_sans_identifiant_valide_ignoree():
    es = FakeES()
    bad = alert(1, 1)
    bad["id"] = "pas-un-id"
    es.alerts = [bad, alert(2, 2)]
    c = make_poller(es).poll_once()
    assert c["ignorees"] == 1 and c["ecrites"] == 1
    assert "pas-un-id" not in es.ml


def test_indexeur_arrete_le_service_ne_plante_pas_puis_reprend():
    es = FakeES()
    es.alerts = [alert(i, i) for i in range(3)]
    es.down = True
    p = make_poller(es)
    logs = []
    calls = {"n": 0}

    def fake_sleep(_):
        calls["n"] += 1
        if calls["n"] == 1:
            es.down = False      # l'indexeur revient
        else:
            raise KeyboardInterrupt  # arret du service apres le 2e passage

    code = worker.run_service(p, interval=30, once=False, sleep=fake_sleep, log=logs.append)
    assert code == 0
    assert any("indexeur indisponible" in line for line in logs)
    assert len(es.ml) == 3  # traitees des que l'indexeur est revenu


def test_once_avec_indexeur_arrete_renvoie_1():
    es = FakeES()
    es.down = True
    assert worker.run_service(make_poller(es), interval=30, once=True, log=lambda *_: None) == 1


def test_fiches_conformes_au_contrat_c4_si_schema_present():
    schema_path = ROOT / "schemas" / "C4_ml_alert_v1.schema.json"
    if not schema_path.exists():
        pytest.skip("schema C4 absent")
    import json

    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    es = FakeES()
    bad = alert(1, 1)
    del bad["rule"]["level"]
    es.alerts = [bad, alert(2, 2), alert(3, 3, level=12)]
    make_poller(es).poll_once()
    for doc in es.ml.values():
        jsonschema.validate(doc, schema)


# --- Conversion C1 -> modele (fonction commune de Sara, ou sa copie locale) -----------

def _ssh_alert():
    a = alert(7, 7, level=10, agent="ubuntu2204")
    a["rule"]["description"] = "sshd: brute force trying to get access to the system."
    a["rule"]["groups"] = ["syslog", "sshd", "authentication_failures"]
    return a


def test_entree_du_modele_contient_seulement_les_colonnes_du_modele():
    row = worker.c1_to_model_input(_ssh_alert())
    assert list(row) == ["timestamp", "rule_description", "rule_groups", "command_line"]
    assert "label_gt" not in row and "campaign" not in row and "run_id" not in row
    assert row["rule_groups"] == ["syslog", "sshd", "authentication_failures"]
    assert row["command_line"] is None


def test_rule_level_seulement_si_le_modele_le_demande():
    assert worker.c1_to_model_input(_ssh_alert(), include_rule_level=True)["rule_level"] == 10


def test_description_absente_donne_texte_vide_comme_dans_le_dataset():
    a = _ssh_alert()
    del a["rule"]["description"]
    assert worker.c1_to_model_input(a)["rule_description"] == ""


def test_antislash_doubles_de_wazuh_remis_a_un_seul():
    a = _ssh_alert()
    a["data"] = {"win": {"eventdata": {"commandLine": "C:\\\\Windows\\\\System32\\\\cmd.exe /c dir"}}}
    assert worker.c1_to_model_input(a)["command_line"] == "C:\\Windows\\System32\\cmd.exe /c dir"


def test_champ_obligatoire_absent_leve_une_erreur():
    a = _ssh_alert()
    del a["rule"]["id"]
    with pytest.raises(ValueError):
        worker.c1_to_model_input(a)


def test_copie_locale_identique_a_la_fonction_de_sara_si_disponible():
    """Des que la PR #17 est dans main, verifie que la copie locale ne s'ecarte pas de Sara."""
    try:
        import sys
        sys.path.insert(0, str(ROOT))
        from tools.build_dataset import c1_to_c3_row
    except ImportError:
        pytest.skip("tools/build_dataset.py (PR #17) pas encore dans main")
    alerts = [_ssh_alert()]
    b = _ssh_alert(); del b["rule"]["description"]; alerts.append(b)
    c = _ssh_alert(); c["data"] = {"win": {"eventdata": {"commandLine": "a\\\\b.exe"}}}; alerts.append(c)
    for a in alerts:
        sara = c1_to_c3_row(a)
        local = worker._c1_to_c3_row_local(a)
        for col in worker.MODEL_COLUMNS + ["rule_level"]:
            assert local[col] == sara[col], col
