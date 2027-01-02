#!/usr/bin/env python3
"""DATA-07 - Construit le jeu de donnees ML (contrat C3) a partir des alertes
Wazuh (contrat C1) et de la verite terrain (contrat C2).

Exemple :
    python tools/build_dataset.py \
        --alerts data/raw/*.json \
        --ground-truth data/ground_truth.csv \
        --out data/dataset_v0.parquet \
        --card data/dataset_v0_card.md

    Campagne V (99) dans un fichier separe :
    python tools/build_dataset.py --alerts ... --ground-truth ... \
        --out data/dataset_v1.parquet --validation-out data/dataset_v1_V.parquet

Entrees acceptees pour --alerts (comme tools/validate.py) :
    .json   une alerte, une liste d'alertes, ou un export de l'indexeur
            (reponse de recherche : hits.hits[]._source)
    .jsonl  une alerte par ligne (ex. alerts.json de Wazuh)

Sortie :
    .parquet  (recommande) : rule_groups et mitre_ids sont de vraies listes
    .csv      : listes ecrites separees par ';', cellule vide = null

Regles d'etiquetage (contrat C3) :
    - une alerte recoit le run_id / campaign / kind (attack ou benign) de
      l'execution C2 dont la fenetre [start_utc, end_utc] contient son timestamp
      ET dont host est egal a son agent.name ;
    - si plusieurs executions correspondent, "attack" l'emporte sur "benign",
      puis l'execution qui a commence le plus tard (la plus precise) ;
    - aucune execution : label_gt = "unlabeled" (exclue de l'entrainement supervise).
    - split : "validation" pour la campagne 99 (campagne V), sinon "unassigned"
      (le decoupage train/test est fait par le ML selon le protocole A ou B).

La fonction c1_to_c3_row() est la conversion commune "une alerte C1 -> une ligne
C3", a reutiliser par le worker (E4) et le ML (E3).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

C3_COLUMNS = [
    "alert_id", "timestamp", "agent_name", "rule_id", "rule_level",
    "rule_description", "rule_groups", "mitre_ids", "event_id", "command_line",
    "image", "parent_image", "user", "run_id", "campaign", "label_gt",
    "a1_class", "split",
]
LIST_COLUMNS = ("rule_groups", "mitre_ids")
VALIDATION_CAMPAIGN = 99


# --------------------------------------------------------------------------- outils
def get(d: dict, dotted: str):
    """Lit un champ imbrique, ex. get(alert, 'rule.level'). None s'il manque."""
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def parse_utc(value: str) -> datetime:
    """Accepte '...Z', '...+00:00' et le format Wazuh '...+0000'."""
    s = value.strip().replace("Z", "+00:00")
    if len(s) >= 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]  # +0000 -> +00:00
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def win_path(value):
    """Wazuh double les antislash des chemins Windows : on les remet a un seul."""
    if value is None or value == "":
        return None
    return str(value).replace("\\\\", "\\")


def a1_class(level: int) -> str:
    """Seuils alignes sur le tableau de bord Wazuh : Low 0-6, Medium 7-11, High 12+."""
    if level >= 12:
        return "high"
    if level >= 7:
        return "medium"
    return "low"


# --------------------------------------------------------------------------- verite terrain C2
@dataclass(frozen=True)
class Run:
    run_id: str
    campaign: int
    host: str
    start: datetime
    end: datetime
    kind: str


def load_ground_truth(path: Path) -> list[Run]:
    runs = []
    with path.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            runs.append(Run(
                run_id=row["run_id"].strip(),
                campaign=int(row["campaign"]),
                host=row["host"].strip(),
                start=parse_utc(row["start_utc"]),
                end=parse_utc(row["end_utc"]),
                kind=row["kind"].strip(),
            ))
    return runs


def match_run(agent_name: str, ts: datetime, runs: list[Run]) -> Run | None:
    """Execution C2 qui couvre l'alerte (meme host, timestamp dans la fenetre)."""
    hits = [r for r in runs if r.host == agent_name and r.start <= ts <= r.end]
    if not hits:
        return None
    # attack avant benign, puis l'execution la plus recente (fenetre la plus precise)
    return sorted(hits, key=lambda r: (r.kind != "attack", -r.start.timestamp()))[0]


# --------------------------------------------------------------------------- conversion C1 -> C3
def c1_to_c3_row(alert: dict, runs: list[Run] | None = None) -> dict:
    """Une alerte C1 -> une ligne C3 (dictionnaire avec les 18 colonnes du contrat).

    Leve ValueError si l'alerte n'a pas les champs obligatoires (id, timestamp,
    agent.name, rule.id, rule.level).
    """
    alert_id = alert.get("id")
    timestamp = alert.get("timestamp")
    agent_name = get(alert, "agent.name")
    rule_id = get(alert, "rule.id")
    level = get(alert, "rule.level")
    missing = [n for n, v in (("id", alert_id), ("timestamp", timestamp), ("agent.name", agent_name),
                              ("rule.id", rule_id), ("rule.level", level)) if v in (None, "")]
    if missing:
        raise ValueError("champ(s) C1 absent(s) : " + ", ".join(missing))
    level = int(level)

    groups = get(alert, "rule.groups")
    mitre = get(alert, "rule.mitre.id")
    event_id = get(alert, "data.win.system.eventID")
    user = get(alert, "data.win.eventdata.user") or get(alert, "data.srcuser") or get(alert, "data.dstuser")

    run = match_run(str(agent_name), parse_utc(str(timestamp)), runs or [])
    return {
        "alert_id": str(alert_id),
        "timestamp": str(timestamp),
        "agent_name": str(agent_name),
        "rule_id": str(rule_id),
        "rule_level": level,
        "rule_description": str(get(alert, "rule.description") or ""),
        "rule_groups": [str(g) for g in groups] if isinstance(groups, list) else [],
        "mitre_ids": [str(m) for m in mitre] if isinstance(mitre, list) else [],
        "event_id": str(event_id) if event_id not in (None, "") else None,
        "command_line": win_path(get(alert, "data.win.eventdata.commandLine")),
        "image": win_path(get(alert, "data.win.eventdata.image")),
        "parent_image": win_path(get(alert, "data.win.eventdata.parentImage")),
        "user": win_path(user),
        "run_id": run.run_id if run else None,
        "campaign": run.campaign if run else None,
        "label_gt": run.kind if run else "unlabeled",
        "a1_class": a1_class(level),
        "split": "validation" if run and run.campaign == VALIDATION_CAMPAIGN else "unassigned",
    }


# --------------------------------------------------------------------------- lecture des alertes
def _unwrap(obj) -> list:
    if isinstance(obj, dict) and isinstance(obj.get("hits"), dict) and "hits" in obj["hits"]:
        return [h.get("_source", h) for h in obj["hits"]["hits"]]
    if isinstance(obj, list):
        return obj
    return [obj]


def load_alerts(paths: list[Path]) -> list[dict]:
    alerts = []
    for path in paths:
        text = path.read_text(encoding="utf-8-sig")
        if path.suffix.lower() == ".jsonl":
            alerts.extend(json.loads(line) for line in text.splitlines() if line.strip())
            continue
        try:
            alerts.extend(_unwrap(json.loads(text)))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path} n'est pas un JSON valide ({exc.msg}). "
                             f"Debut du fichier : {text[:60]!r}") from None
    return alerts


# --------------------------------------------------------------------------- ecriture
def write_rows(rows: list[dict], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix.lower() == ".parquet":
        import pyarrow as pa
        import pyarrow.parquet as pq

        schema = pa.schema([
            ("alert_id", pa.string()), ("timestamp", pa.string()), ("agent_name", pa.string()),
            ("rule_id", pa.string()), ("rule_level", pa.int64()), ("rule_description", pa.string()),
            ("rule_groups", pa.list_(pa.string())), ("mitre_ids", pa.list_(pa.string())),
            ("event_id", pa.string()), ("command_line", pa.string()), ("image", pa.string()),
            ("parent_image", pa.string()), ("user", pa.string()), ("run_id", pa.string()),
            ("campaign", pa.int64()), ("label_gt", pa.string()), ("a1_class", pa.string()),
            ("split", pa.string()),
        ])
        table = pa.Table.from_pylist(rows, schema=schema)
        pq.write_table(table, out)
        return
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=C3_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: (";".join(v) if k in LIST_COLUMNS else ("" if v is None else v))
                        for k, v in r.items()})


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_card(card: Path, out: Path, rows: list[dict], sources: list[Path], gt: Path | None,
               n_read: int, skipped: list[str], duplicates: int) -> None:
    labels = Counter(r["label_gt"] for r in rows)
    by_run = Counter((r["run_id"], r["campaign"], r["label_gt"]) for r in rows if r["run_id"])
    by_agent = Counter(r["agent_name"] for r in rows)
    by_class = Counter(r["a1_class"] for r in rows)
    splits = Counter(r["split"] for r in rows)
    ts = sorted(parse_utc(r["timestamp"]) for r in rows) if rows else []
    lines = [
        f"# Fiche du jeu de donnees : {out.name}",
        "",
        f"- Genere le : {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} par tools/build_dataset.py (DATA-07)",
        f"- Fichier : `{out.as_posix()}`",
        f"- SHA-256 : `{sha256(out)}`",
        f"- Contrat : C3 (schemas/C3_dataset_row_v1.schema.json)",
        f"- Verite terrain : `{gt.as_posix() if gt else 'aucune'}`",
        f"- Sources C1 : " + ", ".join(f"`{p.as_posix()}`" for p in sources),
        f"- Periode couverte (UTC) : {ts[0].isoformat() if ts else '-'} -> {ts[-1].isoformat() if ts else '-'}",
        "",
        "## Volumes",
        f"- Alertes lues : {n_read} ; doublons d'alert_id retires : {duplicates} ; "
        f"alertes ignorees (champs C1 manquants) : {len(skipped)}",
        f"- Lignes ecrites : {len(rows)}",
        "",
        "## Etiquettes (label_gt)",
        *[f"- {k} : {v}" for k, v in sorted(labels.items())],
        "",
        "## Executions C2 representees",
        *([f"- {rid} (campagne {camp}, {kind}) : {n} alerte(s)" for (rid, camp, kind), n in sorted(by_run.items())]
          or ["- aucune"]),
        "",
        "## Repartition",
        "- Par machine (agent_name) : " + ", ".join(f"{k} = {v}" for k, v in sorted(by_agent.items())),
        "- Par classe a1_class : " + ", ".join(f"{k} = {v}" for k, v in sorted(by_class.items())),
        "- Par split : " + ", ".join(f"{k} = {v}" for k, v in sorted(splits.items())),
        "",
        "## Regles et limites",
        "- label_gt vient uniquement de C2 (fenetre horaire + host = agent.name) ; "
        "les alertes hors fenetre sont `unlabeled` et exclues de l'entrainement supervise.",
        "- a1_class est derivee de rule_level : ne JAMAIS l'utiliser comme caracteristique.",
        "- split = validation pour la campagne 99 (V) ; sinon unassigned (decoupage par le ML selon le protocole).",
    ]
    if skipped:
        lines += ["", "## Alertes ignorees", *[f"- {s}" for s in skipped[:50]]]
    card.parent.mkdir(parents=True, exist_ok=True)
    card.write_text("\n".join(lines) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------- programme
def build(alert_paths: list[Path], gt_path: Path | None) -> tuple[list[dict], int, list[str], int]:
    runs = load_ground_truth(gt_path) if gt_path else []
    alerts = load_alerts(alert_paths)
    rows, skipped, seen = [], [], set()
    duplicates = 0
    for i, alert in enumerate(alerts):
        try:
            row = c1_to_c3_row(alert, runs)
        except (ValueError, TypeError) as exc:
            skipped.append(f"alerte n{i + 1} (id={alert.get('id') if isinstance(alert, dict) else '?'}) : {exc}")
            continue
        if row["alert_id"] in seen:
            duplicates += 1
            continue
        seen.add(row["alert_id"])
        rows.append(row)
    rows.sort(key=lambda r: (parse_utc(r["timestamp"]), r["alert_id"]))
    return rows, len(alerts), skipped, duplicates


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="DATA-07 : alertes C1 + verite terrain C2 -> dataset C3.")
    p.add_argument("--alerts", nargs="+", type=Path, required=True, help="fichiers d'alertes C1 (.json/.jsonl)")
    p.add_argument("--ground-truth", type=Path, help="fichier C2 (csv) ; sans lui tout est 'unlabeled'")
    p.add_argument("--out", type=Path, required=True, help="sortie .parquet (recommande) ou .csv")
    p.add_argument("--card", type=Path, help="fiche du jeu (markdown) ; defaut : <out>_card.md")
    p.add_argument("--validation-out", type=Path,
                   help="si donne : les lignes de la campagne 99 (V) sont ecrites dans CE fichier, "
                        "separees du dataset d'apprentissage (--out)")
    args = p.parse_args(argv)

    missing = [x for x in [*args.alerts, args.ground_truth] if x and not x.exists()]
    if missing:
        print("Fichier(s) introuvable(s) : " + ", ".join(map(str, missing)), file=sys.stderr)
        return 1

    rows, n_read, skipped, duplicates = build(args.alerts, args.ground_truth)

    outputs = [(args.out, args.card, rows)]
    if args.validation_out:
        if args.validation_out.resolve() == args.out.resolve():
            print("--validation-out doit etre different de --out", file=sys.stderr)
            return 1
        train = [r for r in rows if r["campaign"] != VALIDATION_CAMPAIGN]
        valid = [r for r in rows if r["campaign"] == VALIDATION_CAMPAIGN]
        outputs = [(args.out, args.card, train), (args.validation_out, None, valid)]

    if skipped:
        print(f"{len(skipped)} alerte(s) ignoree(s) (voir la fiche)")
    if duplicates:
        print(f"{duplicates} doublon(s) d'alert_id retire(s)")
    for out, card, part in outputs:
        write_rows(part, out)
        card = card or out.with_name(out.stem + "_card.md")
        write_card(card, out, part, args.alerts, args.ground_truth, n_read, skipped, duplicates)
        labels = Counter(r["label_gt"] for r in part)
        print(f"{len(part)} ligne(s) C3 ecrite(s) dans {out} "
              f"({', '.join(f'{k}={v}' for k, v in sorted(labels.items())) or 'vide'})")
        print(f"  SHA-256 : {sha256(out)}")
        print(f"  Fiche : {card}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
