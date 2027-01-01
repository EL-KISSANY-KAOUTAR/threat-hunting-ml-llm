"""INT-04 - Service ML v1 (suite de INT-01).

Lit des alertes Wazuh (contrat C1), applique un modele ML et produit un document
par alerte au format du contrat C4 (schemas/C4_ml_alert_v1.schema.json).

Deux sources possibles :
  --fixtures DIR   fichiers JSON d'alertes C1 (ex. fixtures/c1_alerts), pour travailler sans le labo
  --es URL         indexeur Wazuh / OpenSearch (API compatible Elasticsearch), index wazuh-alerts-*

Deux destinations :
  --fixtures ... --out FICHIER   un seul passage, un document C4 par ligne (JSONL),
                                 a valider avec tools/validate.py C4
  --es URL                       SERVICE EN BOUCLE vers l'index ml-alerts (INT-04) :
                                 - un passage toutes les --interval secondes (30 par defaut) ;
                                 - reprend apres la derniere alerte deja dans ml-alerts ;
                                 - lit TOUTES les nouvelles alertes dans l'ordre (pas les N dernieres) ;
                                 - pas de doublon (identifiant du document = alert_id) ;
                                 - alerte mal formee -> status=error ; indexeur arrete -> reessaie.

Deux modeles possibles :
  --model FICHIER  modele scikit-learn (models/rf_smoke.joblib, puis models/rf_v1.joblib de ML-05)
  --dummy          regle provisoire (rule.level >= seuil -> attack) pour tester la chaine
                   tant que le modele n'est pas pret. Ce n'est PAS du ML.

Exemples :
  python ml/worker.py --fixtures fixtures/c1_alerts --dummy --out results/c4_test.jsonl
  # Service sur le labo, via le tunnel SSH (mot de passe dans ES_PASSWORD) :
  python ml/worker.py --es https://127.0.0.1:9200 --es-user admin --insecure \
      --model models/rf_smoke.joblib
  # Un seul passage (test) :
  python ml/worker.py --es https://127.0.0.1:9200 --es-user admin --insecure \
      --model models/rf_smoke.joblib --once
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ALERT_ID_RE = re.compile(r"^[0-9]+\.[0-9]+$")  # format impose par C4 pour alert_id
ALERT_INDEX = "wazuh-alerts-*"
ML_INDEX = "ml-alerts"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get(d: dict, dotted: str):
    """Lit un champ imbrique, ex. get(alert, 'rule.level'). Renvoie None s'il manque."""
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


# --- Modeles -------------------------------------------------------------------

class DummyModel:
    """Regle provisoire, uniquement pour tester la chaine avant l'arrivee de rf_smoke."""

    version = "dummy_rule_level"

    def __init__(self, threshold: int):
        self.threshold = threshold

    def predict(self, alert: dict) -> tuple[str, float]:
        level = get(alert, "rule.level")
        if level is None:
            raise ValueError("champ rule.level absent : caracteristiques impossibles a extraire")
        level = int(level)
        if level >= self.threshold:
            return "attack", 1.0
        return "benign", 1.0


# Colonnes lues par le modele de E3 (ML-01). JAMAIS label_gt, run_id, campaign... (fuite de la reponse).
MODEL_COLUMNS = ["timestamp", "rule_description", "rule_groups", "command_line"]


def _c1_to_c3_row_local(alert: dict) -> dict:
    """Copie fidele du comportement de c1_to_c3_row() de Sara (tools/build_dataset.py, PR #17),
    limitee aux colonnes utiles au modele. Sert seulement tant que la PR #17 n'est pas dans main.
    Memes regles : champs obligatoires id, timestamp, agent.name, rule.id, rule.level ;
    description absente -> "" ; groupes -> liste ; antislash doubles de Wazuh -> un seul.
    """
    missing = [n for n in ("id", "timestamp", "agent.name", "rule.id", "rule.level") if get(alert, n) in (None, "")]
    if missing:
        raise ValueError("champ(s) C1 absent(s) : " + ", ".join(missing))
    groups = get(alert, "rule.groups")
    cmd = get(alert, "data.win.eventdata.commandLine")
    return {
        "timestamp": str(alert["timestamp"]),
        "rule_level": int(get(alert, "rule.level")),
        "rule_description": str(get(alert, "rule.description") or ""),
        "rule_groups": [str(g) for g in groups] if isinstance(groups, list) else [],
        "command_line": None if cmd in (None, "") else str(cmd).replace("\\\\", "\\"),
    }


def _load_shared_conversion():
    """Fonction commune C1 -> C3 de Sara si elle est disponible, sinon la copie locale.

    Meme conversion a l'entrainement (dataset de Sara, rf_v1 de Fatima) et dans ce service :
    le modele voit les alertes exactement de la meme facon.
    """
    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    try:
        from tools.build_dataset import c1_to_c3_row
        return c1_to_c3_row, "c1_to_c3_row (tools/build_dataset.py, Sara)"
    except ImportError:
        return _c1_to_c3_row_local, "copie locale de c1_to_c3_row (PR #17 pas encore dans main)"


C1_TO_C3, C1_TO_C3_SOURCE = _load_shared_conversion()


def c1_to_model_input(alert: dict, include_rule_level: bool = False) -> dict:
    """Alerte C1 -> une ligne d'entree du modele, via la fonction commune C1 -> C3.

    On ne garde que les colonnes du modele (MODEL_COLUMNS, + rule_level si le modele a ete
    entraine avec) : les colonnes de verite terrain (label_gt, run_id, campaign) ne doivent
    jamais entrer dans le modele.
    """
    row = C1_TO_C3(alert)
    cols = MODEL_COLUMNS + (["rule_level"] if include_rule_level else [])
    return {c: row.get(c) for c in cols}


class SklearnModel:
    """Modele de E3 (rf_smoke, puis rf_v1) : Pipeline ML-01 + Random Forest dans un .joblib.

    - entree : DataFrame avec timestamp, rule_description, rule_groups, command_line
      (+ rule_level si le modele a ete entraine avec include_rule_level=True) ;
    - sortie : predict_label_and_proba() de ml/train.py (lit la bonne colonne de classes_) ;
    - model_version et include_rule_level lus dans <modele>.metadata.json s'il existe.
    """

    def __init__(self, path: Path):
        # joblib.load doit pouvoir importer ml.features : on ajoute la racine du depot.
        repo_root = Path(__file__).resolve().parent.parent
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        import joblib  # import ici pour que --dummy marche sans scikit-learn

        self.model = joblib.load(path)
        self.version = path.stem.split(".")[0]  # ex. rf_smoke
        self.include_rule_level = False
        meta_path = path.with_name(path.stem + ".metadata.json")
        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.version = meta.get("model_version", self.version)
            self.include_rule_level = bool(meta.get("include_rule_level", False))
        try:
            from ml.train import predict_label_and_proba
            self._predict = predict_label_and_proba
        except ImportError:  # code de E3 absent : calcul equivalent
            self._predict = None

    def predict(self, alert: dict) -> tuple[str, float]:
        import pandas as pd

        X = pd.DataFrame([c1_to_model_input(alert, self.include_rule_level)])
        if self._predict is not None:
            labels, probas = self._predict(self.model, X)
            return str(labels[0]), float(probas[0])
        proba = self.model.predict_proba(X)[0]
        best = int(proba.argmax())
        return str(self.model.classes_[best]), float(proba[best])


# --- Construction du document C4 -------------------------------------------------

def build_c4(alert: dict, model, benign_label: str) -> dict | None:
    """Construit un document C4. Renvoie None si l'alerte n'a pas d'identifiant."""
    alert_id = alert.get("id")
    agent_name = get(alert, "agent.name")
    if not alert_id or not agent_name or not ALERT_ID_RE.match(str(alert_id)):
        return None  # sans cle de jointure valide, impossible d'ecrire un C4 valide

    doc = {
        "alert_id": str(alert_id),
        "alert_timestamp": str(alert.get("timestamp") or alert.get("@timestamp") or ""),
        "agent_name": str(agent_name),
        "model_version": model.version,
        "rf_label": None,
        "rf_proba": None,
        "dbscan_cluster": None,  # rempli plus tard (ML-07, Sprint 2)
        "dbscan_noise": None,
        "route_to_copilot": False,
        "status": "pending",
        "error_msg": None,
        "created_at": utc_now(),
    }
    try:
        if not doc["alert_timestamp"]:
            raise ValueError("champ timestamp absent")
        label, proba = model.predict(alert)
        doc["rf_label"] = label
        doc["rf_proba"] = round(proba, 4)
        # A CONFIRMER EN EQUIPE : regle de routage vers le copilote.
        doc["route_to_copilot"] = label != benign_label
        doc["status"] = "done"  # C4 v1.1 : prediction terminee (rf_label et rf_proba remplis)
    except Exception as exc:  # une alerte mal formee ne doit pas arreter le service
        doc["status"] = "error"
        doc["error_msg"] = str(exc) or exc.__class__.__name__
    return doc


# --- Sources et destinations -----------------------------------------------------

def read_fixtures(source: Path, include_invalid: bool):
    """Lit des alertes C1 depuis un fichier ou un dossier de fichiers JSON.

    Chaque fichier peut contenir soit UNE alerte C1 (fixtures de Sara), soit une
    reponse de recherche de l'indexeur ({"hits": {"hits": [{"_source": ...}]}}),
    c'est-a-dire un export JSON du labo : solution de secours si le reseau du
    labo n'est pas accessible depuis ce PC.
    """
    paths = [source] if source.is_file() else sorted(source.rglob("*.json"))
    for path in paths:
        if "invalid" in path.parts and not include_invalid:
            continue
        with path.open(encoding="utf-8-sig") as f:
            data = json.load(f)
        hits = data.get("hits", {}).get("hits") if isinstance(data, dict) else None
        if isinstance(hits, list):
            for i, hit in enumerate(hits, 1):
                yield f"{path.name}#{i}", hit.get("_source", {})
        else:
            yield path.name, data


class ES:
    """Acces minimal a Elasticsearch / OpenSearch par HTTP (pas de dependance a la version du client)."""

    def __init__(self, url: str, user: str | None, password: str | None, verify: bool):
        import requests

        self.s = requests.Session()
        self.url = url.rstrip("/")
        if user:
            self.s.auth = (user, password or "")
        self.s.verify = verify
        if not verify:  # --insecure : certificat auto-signe du labo, on masque l'avertissement repete
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def last_processed_ms(self) -> int | None:
        """Date (epoch ms) de l'alerte la plus recente deja traitee dans ml-alerts.

        C'est le point de reprise : au redemarrage, le worker repart de la, sans fichier local.
        Renvoie None si ml-alerts n'existe pas encore ou est vide.
        """
        body = {"size": 0, "aggs": {"last": {"max": {"field": "alert_timestamp"}}}}
        r = self.s.post(f"{self.url}/{ML_INDEX}/_search", json=body, timeout=30)
        if r.status_code == 404:  # index ml-alerts pas encore cree
            return None
        r.raise_for_status()
        value = r.json().get("aggregations", {}).get("last", {}).get("value")
        return int(value) if value is not None else None

    def alerts_after(self, since_ms: int, cursor: list | None, size: int):
        """Alertes Wazuh a partir de since_ms, de la plus ANCIENNE a la plus recente.

        Tri (timestamp, id) + search_after : on parcourt TOUTES les alertes dans l'ordre,
        meme s'il y en a beaucoup (bruit Windows), au lieu de prendre seulement les N
        plus recentes (probleme vu le 27/11 : les alertes J1 etaient ratees).
        Renvoie une liste de (cle_de_tri, alerte).
        """
        body = {
            "size": size,
            "query": {"range": {"timestamp": {"gte": since_ms, "format": "epoch_millis"}}},
            "sort": [{"timestamp": {"order": "asc"}}, {"id": {"order": "asc"}}],
        }
        if cursor:
            body["search_after"] = cursor
        r = self.s.post(f"{self.url}/{ALERT_INDEX}/_search", json=body, timeout=30)
        r.raise_for_status()
        return [(hit["sort"], hit["_source"]) for hit in r.json()["hits"]["hits"]]

    def write_c4(self, doc: dict) -> str:
        # op_type=create : si le document existe deja (meme alert_id), ES repond 409 -> pas de doublon.
        r = self.s.put(
            f"{self.url}/{ML_INDEX}/_doc/{doc['alert_id']}",
            params={"op_type": "create"}, json=doc, timeout=30,
        )
        if r.status_code == 409:
            return "deja present"
        r.raise_for_status()
        return "ecrit"


# --- Service en boucle (INT-04) ----------------------------------------------------

def new_counts() -> dict:
    return {"ecrites": 0, "deja_presentes": 0, "done": 0, "error": 0, "ignorees": 0}


class Poller:
    """Lit les nouvelles alertes de wazuh-alerts-* et ecrit les C4 dans ml-alerts.

    - point de reprise = alerte la plus recente deja dans ml-alerts (rien a stocker en local) ;
    - lecture dans l'ordre chronologique par pages (search_after) : aucune alerte ratee ;
    - relance sans doublon : op_type=create (409 = deja present) ;
    - alerte mal formee : C4 avec status=error, le service continue ;
    - indexeur injoignable : l'erreur remonte, la boucle attend et reessaie.
    """

    def __init__(self, es, model, benign_label: str, batch: int, since_minutes: int, log=print):
        self.es = es
        self.model = model
        self.benign_label = benign_label
        self.batch = batch
        self.since_minutes = since_minutes
        self.log = log
        self.since_ms: int | None = None  # borne basse de la recherche
        self.cursor: list | None = None   # derniere cle de tri traitee (timestamp, id)
        self.total = new_counts()

    def _start_point(self) -> int:
        last = self.es.last_processed_ms()
        if last is not None:
            self.log(f"Reprise : alertes a partir de la derniere deja traitee ({ms_to_iso(last)})")
            return last  # gte : les alertes de cette milliseconde sont relues, 409 evite les doublons
        start = int(datetime.now(timezone.utc).timestamp() * 1000) - self.since_minutes * 60_000
        self.log(f"ml-alerts vide : on commence aux {self.since_minutes} dernieres minutes ({ms_to_iso(start)})")
        return start

    def poll_once(self) -> dict:
        """Traite toutes les alertes disponibles (plusieurs pages si besoin). Renvoie les compteurs du passage."""
        if self.since_ms is None:
            self.since_ms = self._start_point()
        counts = new_counts()
        while True:
            page = self.es.alerts_after(self.since_ms, self.cursor, self.batch)
            for sort_key, alert in page:
                self._handle(alert, counts)
                self.cursor = sort_key  # avance seulement apres ecriture reussie
            if len(page) < self.batch:
                break  # plus rien de nouveau pour l'instant
        for k, v in counts.items():
            self.total[k] += v
        return counts

    def _handle(self, alert: dict, counts: dict) -> None:
        name = alert.get("id", "?")
        doc = build_c4(alert, self.model, self.benign_label)
        if doc is None:
            counts["ignorees"] += 1
            self.log(f"[ignoree] {name} : id absent ou invalide, ou agent.name absent")
            return
        result = self.es.write_c4(doc)
        if result == "deja present":
            counts["deja_presentes"] += 1
            return  # deja traitee lors d'un passage precedent : rien a afficher
        counts["ecrites"] += 1
        counts[doc["status"]] += 1
        self.log(f"[{doc['status']}] {doc['alert_id']} {doc['agent_name']} -> {doc['rf_label']} "
                 f"(proba {doc['rf_proba']}, copilote={doc['route_to_copilot']})"
                 + (f" erreur: {doc['error_msg']}" if doc["error_msg"] else ""))


def ms_to_iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_service(poller: Poller, interval: int, once: bool, sleep=None, log=print) -> int:
    """Boucle du service : un passage toutes les `interval` secondes, jusqu'a Ctrl+C.

    Si l'indexeur ne repond pas (arret, tunnel ferme, mot de passe refuse), on affiche
    l'erreur et on reessaie au passage suivant : le service ne s'arrete pas.
    """
    import time

    sleep = sleep or time.sleep
    try:
        while True:
            try:
                c = poller.poll_once()
                log(f"Passage {utc_now()} : {c['ecrites']} nouvelles fiches "
                    f"({c['done']} done, {c['error']} error), {c['deja_presentes']} deja presentes, "
                    f"{c['ignorees']} ignorees")
            except Exception as exc:  # reseau coupe, indexeur arrete, 401, 5xx...
                log(f"[indexeur indisponible] {exc.__class__.__name__}: {exc} -> nouvel essai dans {interval} s")
                if once:
                    return 1
            if once:
                return 0
            sleep(interval)
    except KeyboardInterrupt:
        t = poller.total
        log(f"Arret demande (Ctrl+C). Total : {t['ecrites']} fiches ecrites "
            f"({t['done']} done, {t['error']} error), {t['ignorees']} ignorees")
        return 0


# --- Programme principal ---------------------------------------------------------

def run_fixtures(args, model) -> int:
    """Mode fichier (sans labo) : un seul passage, resultats dans un fichier JSONL."""
    args.out.parent.mkdir(parents=True, exist_ok=True)
    counts = new_counts()
    with args.out.open("w", encoding="utf-8") as out:
        for source_name, alert in read_fixtures(args.fixtures, args.include_invalid):
            doc = build_c4(alert, model, args.benign_label)
            if doc is None:
                counts["ignorees"] += 1
                print(f"[ignoree] {source_name} : id absent ou invalide, ou agent.name absent")
                continue
            counts[doc["status"]] += 1
            out.write(json.dumps(doc, ensure_ascii=False) + "\n")
            print(f"[{doc['status']}] {source_name} -> {doc['rf_label']} "
                  f"(proba {doc['rf_proba']}, copilote={doc['route_to_copilot']}) -> {args.out}")
    print(f"Termine : {counts['done']} ok, {counts['error']} en erreur, {counts['ignorees']} ignorees")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Service ML v1 (INT-04) : alertes C1 -> documents C4")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--fixtures", type=Path, help="fichier ou dossier JSON : alertes C1, ou export de recherche de l'indexeur")
    src.add_argument("--es", help="URL de l'indexeur, ex. https://127.0.0.1:9200 (tunnel SSH)")
    mdl = p.add_mutually_exclusive_group(required=True)
    mdl.add_argument("--model", type=Path, help="modele joblib, ex. models/rf_smoke.joblib puis models/rf_v1.joblib")
    mdl.add_argument("--dummy", action="store_true", help="regle provisoire (pas du ML)")
    p.add_argument("--out", type=Path, help="fichier JSONL de sortie (obligatoire avec --fixtures)")
    p.add_argument("--interval", type=int, default=30, help="secondes entre deux passages (defaut 30)")
    p.add_argument("--once", action="store_true", help="un seul passage puis arret (tests)")
    p.add_argument("--batch", "--limit", type=int, default=200, dest="batch",
                   help="alertes lues par page dans l'indexeur (defaut 200)")
    p.add_argument("--since-minutes", type=int, default=15,
                   help="si ml-alerts est vide : commencer aux N dernieres minutes (defaut 15)")
    p.add_argument("--include-invalid", action="store_true", help="traiter aussi fixtures/.../invalid")
    p.add_argument("--benign-label", default="benign", help="classe consideree comme normale")
    p.add_argument("--dummy-threshold", type=int, default=10, help="seuil rule.level pour --dummy")
    p.add_argument("--es-user")
    p.add_argument("--es-password", default=os.environ.get("ES_PASSWORD"),
                   help="mot de passe (mieux : variable d'environnement ES_PASSWORD)")
    p.add_argument("--insecure", action="store_true", help="ne pas verifier le certificat HTTPS")
    args = p.parse_args(argv)

    if args.fixtures and not args.out:
        p.error("--fixtures demande --out (fichier JSONL de sortie)")
    if args.interval < 1 or args.batch < 1:
        p.error("--interval et --batch doivent etre >= 1")

    model = DummyModel(args.dummy_threshold) if args.dummy else SklearnModel(args.model)
    print(f"Modele charge : {model.version}")
    if not args.dummy:
        print(f"Conversion C1 -> modele : {C1_TO_C3_SOURCE}")
    if args.fixtures:
        return run_fixtures(args, model)

    es = ES(args.es, args.es_user, args.es_password, not args.insecure)
    poller = Poller(es, model, args.benign_label, args.batch, args.since_minutes)
    mode = "un passage" if args.once else f"un passage toutes les {args.interval} s, Ctrl+C pour arreter"
    print(f"Service ML demarre ({mode}) : {ALERT_INDEX} -> {ML_INDEX}")
    return run_service(poller, args.interval, args.once)


if __name__ == "__main__":
    sys.exit(main())
