"""INT-01 - Service ML v0.

Lit des alertes Wazuh (contrat C1), applique un modele ML et produit un document
par alerte au format du contrat C4 (schemas/C4_ml_alert_v1.schema.json).

Deux sources possibles :
  --fixtures DIR   fichiers JSON d'alertes C1 (ex. fixtures/c1_alerts), pour travailler sans le labo
  --es URL         indexeur Wazuh / OpenSearch (API compatible Elasticsearch), index wazuh-alerts-*

Deux destinations possibles :
  --out FICHIER    fichier JSONL (un document C4 par ligne), a valider avec tools/validate.py C4
  --es URL         index ml-alerts (identifiant du document = alert_id, donc pas de doublon)

Deux modeles possibles :
  --model FICHIER  modele scikit-learn (ex. models/rf_smoke.joblib de ML-02)
  --dummy          regle provisoire (rule.level >= seuil -> attack) pour tester la chaine
                   tant que le modele n'est pas pret. Ce n'est PAS du ML.

Exemples :
  python ml/worker.py --fixtures fixtures/c1_alerts --dummy --out results/c4_test.jsonl
  # Indexeur Wazuh (OpenSearch) de Sara : HTTPS, certificat auto-signe, mot de passe dans ES_PASSWORD
  python ml/worker.py --es https://192.168.174.144:9200 --es-user admin --insecure \
      --model models/rf_smoke.joblib --limit 5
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


def c1_to_model_input(alert: dict, include_rule_level: bool = False) -> dict:
    """Alerte C1 -> une ligne d'entree du modele (colonnes C3 utilisees par ML-01).

    Correspondance tiree du guide E3 (Fatima Ezzahra), section 7.4. PROVISOIRE : la
    decision E2/E4 sur l'endroit ou vit cette conversion (worker ou build_dataset.py
    de Sara) est encore attendue. Si Sara expose sa fonction, la remplacer ici.
    """
    timestamp = alert.get("timestamp")  # pas @timestamp (guide E3, 7.4)
    if not timestamp:
        raise ValueError("champ timestamp absent")
    groups = get(alert, "rule.groups")
    cmd = get(alert, "data.win.eventdata.commandLine")
    row = {
        "timestamp": timestamp,
        "rule_description": get(alert, "rule.description"),
        "rule_groups": list(groups) if isinstance(groups, list) else [],
        "command_line": cmd.replace("\\\\", "\\") if cmd else None,
    }
    if include_rule_level:
        level = get(alert, "rule.level")
        if level is None:
            raise ValueError("champ rule.level absent")
        row["rule_level"] = int(level)
    return row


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
    """Acces minimal a Elasticsearch par HTTP (pas de dependance a la version du client)."""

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

    def latest_alerts(self, limit: int):
        body = {"size": limit, "sort": [{"timestamp": {"order": "desc"}}]}
        r = self.s.post(f"{self.url}/{ALERT_INDEX}/_search", json=body, timeout=30)
        r.raise_for_status()
        for hit in r.json()["hits"]["hits"]:
            src = hit["_source"]
            yield src.get("id", hit["_id"]), src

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


# --- Programme principal ---------------------------------------------------------

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Service ML v0 (INT-01) : alertes C1 -> documents C4")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--fixtures", type=Path, help="fichier ou dossier JSON : alertes C1, ou export de recherche de l'indexeur")
    src.add_argument("--es", help="URL Elasticsearch, ex. http://IP_SIEM:9200")
    mdl = p.add_mutually_exclusive_group(required=True)
    mdl.add_argument("--model", type=Path, help="modele joblib, ex. models/rf_smoke.joblib")
    mdl.add_argument("--dummy", action="store_true", help="regle provisoire (pas du ML)")
    p.add_argument("--out", type=Path, help="fichier JSONL de sortie (sinon : index ml-alerts si --es)")
    p.add_argument("--limit", type=int, default=10, help="nombre d'alertes lues dans ES (defaut 10)")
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

    model = DummyModel(args.dummy_threshold) if args.dummy else SklearnModel(args.model)
    es = ES(args.es, args.es_user, args.es_password, not args.insecure) if args.es else None
    alerts = read_fixtures(args.fixtures, args.include_invalid) if args.fixtures else es.latest_alerts(args.limit)

    out = None
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        out = args.out.open("w", encoding="utf-8")

    counts = {"pending": 0, "done": 0, "error": 0, "ignorees": 0}
    try:
        for source_name, alert in alerts:
            doc = build_c4(alert, model, args.benign_label)
            if doc is None:
                counts["ignorees"] += 1
                print(f"[ignoree] {source_name} : id absent ou invalide, ou agent.name absent")
                continue
            counts[doc["status"]] += 1
            if out:
                out.write(json.dumps(doc, ensure_ascii=False) + "\n")
                where = str(args.out)
            else:
                where = f"{ML_INDEX} ({es.write_c4(doc)})"
            print(f"[{doc['status']}] {source_name} -> {doc['rf_label']} "
                  f"(proba {doc['rf_proba']}, copilote={doc['route_to_copilot']}) -> {where}")
    finally:
        if out:
            out.close()

    print(f"Termine : {counts['done']} ok, {counts['error']} en erreur, {counts['ignorees']} ignorees")
    return 0


if __name__ == "__main__":
    sys.exit(main())
