#!/usr/bin/env python3
"""Valide des fichiers par rapport aux contrats de donnees C1 a C5.

Exemples :
    python tools/validate.py C1 fixtures/c1_alerts/*.json
    python tools/validate.py C2 data/ground_truth.csv
    python tools/validate.py C4 fixtures/c4_ml_alert_examples.jsonl

Formats acceptes :
    .json     un document, une liste de documents, ou une reponse de recherche
              de l'indexeur (hits.hits[]._source est extrait automatiquement)
    .jsonl    un document par ligne (ex. alerts.json de Wazuh)
    .csv      une ligne = un document ; types convertis selon le schema
              (listes separees par ';', cellule vide = null)
    .parquet  necessite pandas + pyarrow

Code de sortie : 0 si tout est valide, 1 sinon.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMAS_DIR = Path(__file__).resolve().parent.parent / "schemas"


# --------------------------------------------------------------------------- schemas
def load_schema(contract: str) -> dict:
    """Charge le schema dont le nom commence par C1, C2... (insensible a la casse)."""
    matches = sorted(SCHEMAS_DIR.glob(f"{contract.upper()}_*.schema.json"))
    if not matches:
        raise SystemExit(f"Contrat inconnu : {contract} (attendu C1, C2, C3, C4 ou C5)")
    return json.loads(matches[-1].read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- lecture
def _types_of(prop: dict) -> list[str]:
    t = prop.get("type", "string")
    return t if isinstance(t, list) else [t]


def _coerce(value: str, prop: dict):
    """Convertit une cellule CSV (texte) dans le type annonce par le schema."""
    types = _types_of(prop)
    if value == "":
        if "null" in types:
            return None
        if "array" in types:
            return []
        return value
    if "array" in types:
        return [v.strip() for v in value.split(";") if v.strip()]
    if "integer" in types:
        try:
            return int(value)
        except ValueError:
            return value  # laisse le schema signaler l'erreur
    if "number" in types:
        try:
            return float(value)
        except ValueError:
            return value
    if "boolean" in types:
        low = value.strip().lower()
        if low in ("true", "1", "yes", "oui"):
            return True
        if low in ("false", "0", "no", "non"):
            return False
    return value


def _unwrap(obj):
    """Extrait les documents d'une reponse de recherche ou d'une liste."""
    if isinstance(obj, dict) and isinstance(obj.get("hits"), dict) and "hits" in obj["hits"]:
        return [h.get("_source", h) for h in obj["hits"]["hits"]]
    if isinstance(obj, list):
        return obj
    return [obj]


def load_documents(path: Path, schema: dict) -> list[tuple[str, object]]:
    """Retourne une liste (etiquette lisible, document)."""
    suffix = path.suffix.lower()
    if suffix == ".json":
        docs = _unwrap(json.loads(path.read_text(encoding="utf-8")))
        return [(f"{path.name}[{i}]" if len(docs) > 1 else path.name, d) for i, d in enumerate(docs)]
    if suffix == ".jsonl":
        out = []
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip():
                out.append((f"{path.name}:ligne {n}", json.loads(line)))
        return out
    if suffix == ".csv":
        props = schema.get("properties", {})
        out = []
        with path.open(newline="", encoding="utf-8") as f:
            for n, row in enumerate(csv.DictReader(f), start=2):  # ligne 1 = en-tete
                doc = {k: _coerce(v, props.get(k, {})) for k, v in row.items()}
                out.append((f"{path.name}:ligne {n}", doc))
        return out
    if suffix == ".parquet":
        import pandas as pd  # import tardif : dependance facultative

        df = pd.read_parquet(path)
        records = json.loads(df.to_json(orient="records", force_ascii=False))
        return [(f"{path.name}:ligne {i + 1}", r) for i, r in enumerate(records)]
    raise SystemExit(f"Format non pris en charge : {path.name}")


# --------------------------------------------------------------------------- controles
def _parse_utc(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def extra_checks(contract: str, docs: list[tuple[str, object]]) -> list[tuple[str, str]]:
    """Controles impossibles a exprimer dans JSON Schema (entre champs ou entre lignes)."""
    problems: list[tuple[str, str]] = []
    contract = contract.upper()

    if contract == "C2":
        seen = {}
        for label, d in docs:
            if not isinstance(d, dict):
                continue
            rid = d.get("run_id")
            if rid in seen:
                problems.append((label, f"run_id '{rid}' deja utilise ({seen[rid]})"))
            seen.setdefault(rid, label)
            try:
                if _parse_utc(d["end_utc"]) <= _parse_utc(d["start_utc"]):
                    problems.append((label, "end_utc doit etre posterieur a start_utc"))
            except (KeyError, TypeError, ValueError):
                pass  # format deja signale par le schema

    if contract in ("C3", "C4", "C5"):
        seen = {}
        for label, d in docs:
            aid = d.get("alert_id") if isinstance(d, dict) else None
            if aid in seen:
                problems.append((label, f"alert_id '{aid}' en double ({seen[aid]})"))
            seen.setdefault(aid, label)

    if contract == "C5":
        import re

        for label, d in docs:
            if not isinstance(d, dict) or not d.get("guide"):
                continue
            cited = set(re.findall(r"\[(S\d+)\]", d["guide"]))
            given = {s.get("ref") for s in d.get("sources", []) if isinstance(s, dict)}
            missing = sorted(cited - given)
            if missing:
                problems.append((label, f"citations sans source correspondante : {', '.join(missing)}"))
    return problems


def validate(contract: str, paths: list[Path]) -> tuple[int, list[tuple[str, str]]]:
    """Valide les fichiers. Retourne (nombre de documents, liste des erreurs)."""
    schema = load_schema(contract)
    validator = Draft202012Validator(schema)
    errors: list[tuple[str, str]] = []
    all_docs: list[tuple[str, object]] = []
    for path in paths:
        docs = load_documents(path, schema)
        all_docs.extend(docs)
        for label, doc in docs:
            for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.path)):
                where = ".".join(str(p) for p in err.path) or "(document)"
                errors.append((label, f"{where} : {err.message}"))
    errors.extend(extra_checks(contract, all_docs))
    return len(all_docs), errors


# --------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Valide des fichiers contre un contrat C1 a C5.")
    parser.add_argument("contract", help="C1, C2, C3, C4 ou C5")
    parser.add_argument("files", nargs="+", type=Path, help="fichiers a valider")
    args = parser.parse_args(argv)

    missing = [p for p in args.files if not p.exists()]
    if missing:
        print("Fichier(s) introuvable(s) : " + ", ".join(map(str, missing)), file=sys.stderr)
        return 1

    n_docs, errors = validate(args.contract, args.files)
    bad = {label for label, _ in errors}
    for label, msg in errors:
        print(f"  ERREUR  {label} -> {msg}")
    print(f"{args.contract.upper()} : {n_docs - len(bad)}/{n_docs} document(s) valide(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
