"""Reception technique d'un jeu C3 livre par E2 (v0, puis v1). N'entraine AUCUN modele.

Commande (depuis la racine du depot) :

    .venv/Scripts/python.exe -m ml.reception --data data/dataset_v0.parquet \
        --sha256 <empreinte SHA-256 complete annoncee par E2> \
        --ground-truth data/ground_truth.csv --card data/dataset_v0_card.md \
        --out results/reception/reception_dataset_v0.md

Ordre impose :
1. empreinte du fichier comparee a celle annoncee (64 caracteres hexadecimaux) et a celle
   ecrite dans la fiche ; en cas d'ecart, ARRET avant toute lecture du contenu ;
2. validation C3 (tools/validate.py) ;
3. controle prealable (ml/precheck.py, sans entrainement) ;
4. comparaison des effectifs observes avec ceux annonces dans la fiche
   (format de fiche de tools/build_dataset.py, DATA-07) ;
5. compte rendu Markdown + rapport JSON du controle prealable.

Les constats sont classes : FORMAT, PROVENANCE / COHERENCE, EFFECTIFS ET CLASSES
(blocages attendus pour un jeu technique : ils ne modifient pas les exigences de A/B).
Une reception reussie ne fait PAS du jeu un jeu valide pour les experiences.
Code de sortie : 1 si arret, erreur de format ou incoherence de provenance ; 0 sinon (y compris
quand seuls les effectifs bloquent A/B, blocage attendu pour un jeu technique).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from ml.precheck import precheck
from ml.protocol_b import guard_artificial_output, is_artificial, load_c3_file
from ml.train import _validator_module

ROOT = Path(__file__).resolve().parent.parent
SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")

FORMAT_CHECKS = {"file.exists", "file.format", "file.bom", "c3.schema", "c3.alert_id_duplicates",
                 "data.campaign_type"}
SIZE_CHECKS = {"a.sizes", "b.sizes"}
NOT_VALIDATED = ("JEU REÇU POUR VÉRIFICATION TECHNIQUE — NON VALIDÉ POUR LES EXPÉRIENCES — "
                 "AUCUN MODÈLE ENTRAÎNÉ")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def category(check_id: str) -> str:
    if check_id in FORMAT_CHECKS:
        return "FORMAT"
    if check_id in SIZE_CHECKS:
        return "EFFECTIFS ET CLASSES"
    return "PROVENANCE / COHERENCE"


# --------------------------------------------------------------------------- fiche DATA-07
def parse_card(text: str) -> dict:
    """Lit les valeurs annoncees dans une fiche ecrite par build_dataset.write_card (DATA-07)."""
    card: dict = {"labels": {}, "runs": {}, "unparsed_sections": []}
    m = re.search(r"SHA-256\s*:\s*`([0-9a-fA-F]{64})`", text)
    card["sha256"] = m.group(1).lower() if m else None
    m = re.search(r"Lignes ecrites\s*:\s*(\d+)", text)
    card["rows"] = int(m.group(1)) if m else None
    m = re.search(r"Alertes lues\s*:\s*(\d+)\s*;\s*doublons d'alert_id retires\s*:\s*(\d+)\s*;"
                  r"\s*alertes ignorees[^:]*:\s*(\d+)", text)
    card["read_duplicates_skipped"] = tuple(int(x) for x in m.groups()) if m else None
    m = re.search(r"Periode couverte \(UTC\)\s*:\s*(\S+)\s*->\s*(\S+)", text)
    card["period"] = (m.group(1), m.group(2)) if m else None
    section = None
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if section == "Etiquettes (label_gt)" and (m := re.match(r"- (\w+) : (\d+)$", line.strip())):
            card["labels"][m.group(1)] = int(m.group(2))
        if section == "Executions C2 representees" and (
                m := re.match(r"- (\S+) \(campagne (\d+), (\w+)\) : (\d+) alerte", line.strip())):
            card["runs"][m.group(1)] = {"campaign": int(m.group(2)), "kind": m.group(3), "n": int(m.group(4))}
        for key, label in (("agent_name", "Par machine (agent_name)"), ("a1_class", "Par classe a1_class"),
                           ("split", "Par split")):
            if line.startswith(f"- {label} :"):
                pairs = line.split(":", 1)[1]
                card[key] = {k.strip(): int(v) for k, v in
                             (p.split("=") for p in pairs.split(",") if "=" in p)}
    for key in ("sha256", "rows", "agent_name", "a1_class", "split"):
        if card.get(key) is None:
            card["unparsed_sections"].append(key)
    return card


def compare_with_card(rows: list[dict], card: dict) -> list[dict]:
    """Effectifs observes vs annonces. Retourne une liste {element, annonce, observe, conforme}."""
    out = []

    def add(element, announced, observed):
        out.append({"element": element, "annonce": announced, "observe": observed,
                    "conforme": announced == observed})
    add("lignes", card.get("rows"), len(rows))
    add("label_gt", card.get("labels") or None, dict(sorted(Counter(r["label_gt"] for r in rows).items())))
    runs = Counter((r["run_id"], r["campaign"], r["label_gt"]) for r in rows if r["run_id"])
    add("executions C2", card.get("runs") or None,
        {rid: {"campaign": int(c), "kind": k, "n": n} for (rid, c, k), n in sorted(runs.items())})
    for key in ("agent_name", "a1_class", "split"):
        add(f"par {key}", card.get(key), dict(sorted(Counter(r[key] for r in rows).items())))
    return out


# --------------------------------------------------------------------------- reception
def _git_commit() -> str | None:
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                              timeout=10, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def _pkg(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def receive(data: Path, *, announced_sha256: str, ground_truth: Path | None, card: Path | None) -> dict:
    rec: dict = {
        "data": str(data), "announced_sha256": announced_sha256, "ground_truth": str(ground_truth) if ground_truth else None,
        "card": str(card) if card else None, "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "e3_git_commit": _git_commit(), "versions": {p: _pkg(p) for p in ("pyarrow", "pandas", "jsonschema")},
        "model_trained": False, "steps": [],
    }

    def step(name: str, ok: bool, detail) -> bool:
        rec["steps"].append({"step": name, "ok": ok, "detail": detail})
        return ok

    # 1. Empreinte AVANT toute lecture du contenu
    if not SHA_RE.match(announced_sha256 or ""):
        step("1. empreinte", False, "empreinte annoncee absente ou incomplete : 64 caracteres hexadecimaux exiges")
        return _finish(rec, "ARRETE : empreinte annoncee invalide")
    if not data.exists():
        step("1. empreinte", False, f"fichier introuvable : {data}")
        return _finish(rec, "ARRETE : fichier introuvable")
    computed = sha256(data)
    rec["computed_sha256"] = computed
    card_info = None
    if card is not None:
        if not card.exists():
            step("1. empreinte", False, f"fiche introuvable : {card}")
            return _finish(rec, "ARRETE : fiche introuvable")
        card_info = parse_card(card.read_text(encoding="utf-8-sig"))
        rec["card_sha256_file"] = sha256(card)
    sha_ok = computed == announced_sha256.lower()
    card_ok = card_info is None or card_info["sha256"] == computed
    if not step("1. empreinte", sha_ok and card_ok, {
            "calculee": computed, "annoncee": announced_sha256.lower(),
            "fiche": card_info["sha256"] if card_info else "fiche non fournie"}):
        return _finish(rec, "ARRETE : empreinte differente (fichier non utilise)")
    if ground_truth is not None and ground_truth.exists():
        rec["ground_truth_sha256"] = sha256(ground_truth)

    # 2. Validation C3
    validate = _validator_module()
    try:
        n, errors = validate.validate("C3", [data])
    except Exception as exc:  # noqa: BLE001 - lecture impossible = erreur de format
        step("2. validation C3", False, f"lecture impossible : {exc!r}")
        return _finish(rec, "ARRETE : fichier illisible")
    bad = {lbl for lbl, _ in errors}
    step("2. validation C3", not errors, {"valides": n - len(bad), "total": n,
                                          "erreurs": [f"{l} -> {m}" for l, m in errors[:15]]})

    # 3. Controle prealable (empreinte deja verifiee, transmise pour trace)
    pre = precheck(data, expected_sha256=computed, ground_truth=ground_truth)
    rec["precheck"] = pre
    for c in pre["checks"]:
        c["category"] = category(c["id"])
    step("3. controle prealable", pre["status"] != "BLOQUE", {"statut": pre["status"], "niveaux": pre["levels"]})

    # 4. Fiche
    rows = load_c3_file(data) if not errors else []
    rec["artificial"] = is_artificial(rows) if rows else None
    if card_info is not None and rows:
        cmp_ = compare_with_card(rows, card_info)
        rec["card_comparison"] = cmp_
        rec["card_unparsed"] = card_info["unparsed_sections"]
        step("4. comparaison avec la fiche", all(c["conforme"] for c in cmp_),
             [c["element"] for c in cmp_ if not c["conforme"]] or "effectifs conformes")
    else:
        step("4. comparaison avec la fiche", False, "fiche non fournie ou fichier invalide : comparaison non faite")

    blocking = {cat: [c["id"] for c in pre["checks"] if c["level"] == "BLOQUANT" and c["category"] == cat]
                for cat in ("FORMAT", "PROVENANCE / COHERENCE", "EFFECTIFS ET CLASSES")}
    to_check = [c["id"] for c in pre["checks"] if c["level"] == "A_VERIFIER"]
    rec["blocking_by_category"] = blocking
    rec["to_verify"] = to_check
    if errors or blocking["FORMAT"]:
        verdict = "NON CONFORME : erreurs de format"
    elif blocking["PROVENANCE / COHERENCE"] or not rec["steps"][-1]["ok"]:
        verdict = "RECU AVEC INCOHERENCES DE PROVENANCE OU D'EFFECTIFS ANNONCES"
    elif blocking["EFFECTIFS ET CLASSES"]:
        verdict = ("FORMAT ET PROVENANCE CONFORMES ; protocoles A et/ou B impossibles avec ces effectifs "
                   "(blocage attendu pour un jeu technique, exigences inchangees)")
    elif to_check:
        verdict = "FORMAT CONFORME ; preuves de provenance a completer"
    else:
        verdict = "CONTROLES TECHNIQUES CONFORMES (jeu toujours a geler et a valider par l'equipe)"
    return _finish(rec, verdict)


def _finish(rec: dict, verdict: str) -> dict:
    rec["verdict"] = verdict
    rec["banner"] = NOT_VALIDATED
    return rec


# --------------------------------------------------------------------------- compte rendu
def _fmt(v) -> str:
    return "`" + json.dumps(v, ensure_ascii=False, default=str) + "`" if v not in (None, "") else "—"


def report_markdown(rec: dict) -> str:
    L = [f"# Compte rendu de réception technique : `{Path(rec['data']).name}`", "",
         f"> **{rec['banner']}**", "",
         f"**Verdict :** {rec['verdict']}", "",
         "| Élément | Valeur |", "|---|---|",
         f"| Fichier | `{rec['data']}` |",
         f"| SHA-256 annoncée | `{rec['announced_sha256']}` |",
         f"| SHA-256 calculée | `{rec.get('computed_sha256', '—')}` |",
         f"| Vérité terrain C2 | `{rec['ground_truth']}` (SHA-256 `{rec.get('ground_truth_sha256', '—')}`) |",
         f"| Fiche | `{rec['card']}` (SHA-256 `{rec.get('card_sha256_file', '—')}`) |",
         f"| Date (UTC) | {rec['created_at']} |",
         f"| Commit du code E3 | `{rec['e3_git_commit']}` |",
         f"| Versions | {_fmt(rec['versions'])} |",
         "| Modèle entraîné | **non** |", "",
         "## Étapes", "", "| Étape | Résultat | Détail |", "|---|---|---|"]
    for s in rec["steps"]:
        L.append(f"| {s['step']} | {'✅' if s['ok'] else '❌'} | {_fmt(s['detail'])} |")
    if "precheck" in rec:
        L += ["", "## Constats du contrôle préalable, par nature", ""]
        for cat in ("FORMAT", "PROVENANCE / COHERENCE", "EFFECTIFS ET CLASSES"):
            L += [f"### {cat}", "", "| Contrôle | Niveau | Constat | Détail |", "|---|---|---|---|"]
            for c in rec["precheck"]["checks"]:
                if c["category"] == cat:
                    L.append(f"| `{c['id']}` | {c['level']} | {c['title']} | {_fmt(c['detail'])} |")
            L.append("")
        L += ["Les blocages « EFFECTIFS ET CLASSES » signifient que le jeu ne permet pas d'exécuter A ou B "
              "**tels que définis** ; les exigences des protocoles ne sont pas modifiées.", "",
              "## Preuves de provenance à recueillir", ""]
        L += [f"- {e}" for e in rec["precheck"]["manual_evidence_to_collect"]]
    if rec.get("card_comparison"):
        L += ["", "## Effectifs : fiche vs fichier", "", "| Élément | Annoncé (fiche) | Observé | Conforme |",
              "|---|---|---|---|"]
        for c in rec["card_comparison"]:
            L.append(f"| {c['element']} | {_fmt(c['annonce'])} | {_fmt(c['observe'])} | {'✅' if c['conforme'] else '❌'} |")
        if rec.get("card_unparsed"):
            L.append(f"\nÉléments de la fiche non lus : {', '.join(rec['card_unparsed'])}.")
    L += ["", "## Ce que ce compte rendu ne dit pas", "",
          "- Aucun modèle n'a été entraîné ; aucun score n'est produit.",
          "- Le jeu n'est pas déclaré gelé ni valide pour les expériences A, B ou ML-11.", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reception technique d'un jeu C3 (sans entrainement).")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--sha256", required=True, help="empreinte SHA-256 complete annoncee par E2")
    parser.add_argument("--ground-truth", type=Path)
    parser.add_argument("--card", type=Path, help="fiche du jeu ecrite par tools/build_dataset.py")
    parser.add_argument("--out", type=Path, required=True, help="compte rendu Markdown (.md) ; JSON a cote")
    args = parser.parse_args(argv)
    rec = receive(args.data, announced_sha256=args.sha256, ground_truth=args.ground_truth, card=args.card)
    guard_artificial_output(args.out, bool(rec.get("artificial")))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report_markdown(rec), encoding="utf-8")
    args.out.with_suffix(".json").write_text(json.dumps(rec, indent=2, ensure_ascii=False, default=str),
                                             encoding="utf-8")
    print(f"{rec['verdict']}\ncompte rendu : {args.out}")
    return 1 if rec["verdict"].startswith(("ARRETE", "NON CONFORME", "RECU AVEC INCOHERENCES")) else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
