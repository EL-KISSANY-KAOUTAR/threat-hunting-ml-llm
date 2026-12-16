"""INT-06 - Service copilote : ml-alerts (routees) -> generate_guide() -> copilot-responses.

Enveloppe du copilote de E5 (RAG-09, ``copilot/api.py``), sur le meme schema que le service
ML (INT-04, ``ml/worker.py``), dont il reutilise l'acces a l'indexeur et la boucle.

A chaque passage (toutes les --interval secondes, 30 par defaut) :
  1. lire dans ml-alerts les C4 avec status = done ET route_to_copilot = true,
     de la plus ancienne a la plus recente (alert_timestamp) ;
  2. ignorer celles qui ont deja un C5 dans copilot-responses (un seul guide par alerte, C5 v1.1) ;
  3. relire l'alerte complete C1 dans wazuh-alerts-* (meme identifiant : C1.id = C4.alert_id) ;
  4. appeler generate_guide(C1, C4) : il renvoie un C5 "done", ou un C5 "error" si le delai
     de 120 s est depasse ou si une etape echoue ;
  5. ecrire le C5 dans copilot-responses avec op_type=create (identifiant = alert_id) :
     une alerte deja traitee ne recoit jamais de second guide, meme apres une relance.

Erreurs :
  - C1 introuvable, C4 refuse par le copilote, exception inattendue -> C5 status=error ecrit,
    le service passe a l'alerte suivante ;
  - indexeur injoignable -> message, nouvel essai au passage suivant (boucle INT-04).
  Un C5 "error" est definitif (un seul C5 par alerte) : pour relancer une alerte, supprimer
  son document dans copilot-responses.

Le modele d'embeddings est charge UNE seule fois au demarrage (generate_guide le rechargerait
sinon a chaque alerte).

Exemple (tunnel SSH ouvert, Qdrant et Ollama lances, mot de passe dans ES_PASSWORD) :
  python copilot/worker.py --es https://127.0.0.1:9200 --es-user admin --insecure
  python copilot/worker.py --es https://127.0.0.1:9200 --es-user admin --insecure --once
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.worker import ALERT_ID_RE, ALERT_INDEX, ES, ML_INDEX, new_counts, run_service  # noqa: E402

COPILOT_INDEX = "copilot-responses"
LLM_MODEL = "qwen3:8b"          # valeurs ecrites par api.py dans ses C5
PROMPT_VERSION = "guide_v1"
DEFAULT_TIMEOUT = 120          # RAG-09 : delai global de generate_guide


def error_c5(alert_id: str, message: str, latency_s=None) -> dict:
    """C5 v1.1 status=error, meme forme que build_error_c5() de copilot/api.py."""
    return {
        "alert_id": alert_id,
        "status": "error",
        "guide": None,
        "sources": [],
        "citation_check": None,
        "llm_model": LLM_MODEL,
        "prompt_version": PROMPT_VERSION,
        "latency_s": latency_s,
        "error_msg": message or "Erreur inconnue",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


# --- Acces a l'indexeur ---------------------------------------------------------------

class CopilotES(ES):
    """Acces HTTP a l'indexeur (classe ES de INT-04) + les trois index du copilote."""

    def routed_c4(self, since_ms: int | None, start: int, size: int) -> list[dict]:
        """C4 a traiter : status = done et route_to_copilot = true, du plus ancien au plus recent."""
        filters = [{"match": {"status": "done"}}, {"term": {"route_to_copilot": True}}]
        if since_ms is not None:
            filters.append({"range": {"alert_timestamp": {"gte": since_ms, "format": "epoch_millis"}}})
        body = {"from": start, "size": size, "query": {"bool": {"filter": filters}},
                "sort": [{"alert_timestamp": {"order": "asc"}}]}
        r = self.s.post(f"{self.url}/{ML_INDEX}/_search", json=body, timeout=30)
        if r.status_code == 404:          # ml-alerts pas encore cree
            return []
        r.raise_for_status()
        return [hit["_source"] for hit in r.json()["hits"]["hits"]]

    def existing_c5(self, alert_ids: list[str]) -> set[str]:
        """Identifiants qui ont deja un C5 dans copilot-responses."""
        if not alert_ids:
            return set()
        r = self.s.post(f"{self.url}/{COPILOT_INDEX}/_mget", json={"ids": alert_ids}, timeout=30)
        if r.status_code == 404:          # copilot-responses pas encore cree
            return set()
        r.raise_for_status()
        return {d["_id"] for d in r.json().get("docs", []) if d.get("found")}

    def get_c1(self, alert_id: str) -> dict | None:
        """Alerte complete C1 (champ id de Wazuh = alert_id)."""
        body = {"size": 1, "query": {"term": {"id": alert_id}}}
        r = self.s.post(f"{self.url}/{ALERT_INDEX}/_search", json=body, timeout=30)
        r.raise_for_status()
        hits = r.json()["hits"]["hits"]
        return hits[0]["_source"] if hits else None

    def write_c5(self, doc: dict) -> str:
        r = self.s.put(f"{self.url}/{COPILOT_INDEX}/_doc/{doc['alert_id']}",
                       params={"op_type": "create"}, json=doc, timeout=30)
        if r.status_code == 409:
            return "deja present"
        r.raise_for_status()
        return "ecrit"


# --- Service ------------------------------------------------------------------------------

def _to_ms(ts: str) -> int:
    return int(datetime.fromisoformat(str(ts).replace("Z", "+00:00")
                                      .replace("+0000", "+00:00")).timestamp() * 1000)


class CopilotPoller:
    """Un passage = toutes les alertes routees sans C5, dans l'ordre chronologique.

    ``generate`` est la fonction appelee pour chaque alerte : (C1, C4) -> C5. En service,
    c'est generate_guide() de E5 ; dans les tests, une fausse fonction.
    """

    def __init__(self, es, generate, batch: int = 200, log=print):
        self.es = es
        self.generate = generate
        self.batch = batch
        self.log = log
        self.since_ms: int | None = None   # premier passage : tout l'historique de ml-alerts
        self.total = new_counts()

    def poll_once(self) -> dict:
        counts = new_counts()
        last_ms = self.since_ms
        start = 0
        while True:
            page = self.es.routed_c4(self.since_ms, start, self.batch)
            ids = [c4["alert_id"] for c4 in page]
            done_already = self.es.existing_c5(ids)
            for c4 in page:
                if c4["alert_id"] in done_already:
                    counts["deja_presentes"] += 1
                else:
                    self._handle(c4, counts)
                ts = c4.get("alert_timestamp")
                if ts:
                    last_ms = max(last_ms or 0, _to_ms(ts))
            if len(page) < self.batch:
                break
            start += self.batch
        # gte au passage suivant : les alertes de cette milliseconde sont relues, mget evite les doublons
        self.since_ms = last_ms
        for k, v in counts.items():
            self.total[k] += v
        return counts

    def _handle(self, c4: dict, counts: dict) -> None:
        alert_id = c4.get("alert_id", "")
        if not ALERT_ID_RE.match(str(alert_id)):
            counts["ignorees"] += 1
            self.log(f"[ignoree] C4 sans alert_id valide : {alert_id!r}")
            return
        c1 = self.es.get_c1(alert_id)
        if c1 is None:
            doc = error_c5(alert_id, "C1 introuvable dans wazuh-alerts-* (alerte supprimee ou index absent)")
        else:
            try:
                doc = self.generate(c1, c4)
            except Exception as exc:  # C4 refuse (InvalidInputError, RoutingError) ou panne imprevue
                doc = error_c5(alert_id, f"{type(exc).__name__}: {exc}")
        if self.es.write_c5(doc) == "deja present":
            counts["deja_presentes"] += 1
            return
        counts["ecrites"] += 1
        counts[doc["status"]] += 1
        info = (f"{len(doc.get('sources') or [])} sources, latence {doc.get('latency_s')} s"
                if doc["status"] == "done" else f"erreur : {doc.get('error_msg')}")
        self.log(f"[{doc['status']}] {alert_id} -> {COPILOT_INDEX} ({info})")


def make_generate(timeout: int):
    """generate_guide() de E5 avec le modele d'embeddings charge une seule fois."""
    copilot_dir = ROOT / "copilot"
    if str(copilot_dir) not in sys.path:   # api.py importe benchmark_rag, citation_checker... en direct
        sys.path.insert(0, str(copilot_dir))
    import api                               # copilot/api.py (RAG-09)
    import benchmark_rag as rag
    from sentence_transformers import SentenceTransformer

    model = SentenceTransformer(rag.EMBEDDING_MODEL, device="cpu", local_files_only=True)

    def generate(c1: dict, c4: dict) -> dict:
        return api.generate_guide(c1, c4, embedding_model=model, timeout=timeout)

    return generate


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Service copilote (INT-06) : ml-alerts -> copilot-responses")
    p.add_argument("--es", required=True, help="URL de l'indexeur, ex. https://127.0.0.1:9200 (tunnel SSH)")
    p.add_argument("--interval", type=int, default=30, help="secondes entre deux passages (defaut 30)")
    p.add_argument("--once", action="store_true", help="un seul passage puis arret (tests)")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="delai max par guide (defaut 120 s)")
    p.add_argument("--batch", type=int, default=200, help="C4 lus par page (defaut 200)")
    p.add_argument("--es-user")
    p.add_argument("--es-password", default=os.environ.get("ES_PASSWORD"),
                   help="mot de passe (mieux : variable d'environnement ES_PASSWORD)")
    p.add_argument("--insecure", action="store_true", help="ne pas verifier le certificat HTTPS")
    args = p.parse_args(argv)
    if args.interval < 1 or args.batch < 1 or args.timeout < 1:
        p.error("--interval, --batch et --timeout doivent etre >= 1")

    print("Chargement du copilote (api.py, modele d'embeddings)...")
    generate = make_generate(args.timeout)
    es = CopilotES(args.es, args.es_user, args.es_password, not args.insecure)
    poller = CopilotPoller(es, generate, batch=args.batch)
    mode = "un passage" if args.once else f"un passage toutes les {args.interval} s, Ctrl+C pour arreter"
    print(f"Service copilote demarre ({mode}) : {ML_INDEX} (routees) -> {COPILOT_INDEX}")
    return run_service(poller, args.interval, args.once)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
