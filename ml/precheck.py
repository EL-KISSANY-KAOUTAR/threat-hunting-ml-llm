"""Controle prealable du jeu gele (E2 -> E3) AVANT toute experience. N'entraine aucun modele.

Commande (depuis la racine du depot) :

    .venv/Scripts/python.exe -m ml.precheck --data data/dataset_v1.csv \
        --expected-sha256 <empreinte annoncee par E2> \
        --ground-truth data/ground_truth.csv \
        --out results/precheck/precheck_dataset_v1.json

Bilan : chaque controle recoit un niveau
- BLOQUANT    : les protocoles A/B refuseraient le fichier, ou une regle du protocole serait violee ;
- A_VERIFIER  : preuve absente ou point a faire confirmer par E2 (ne peut pas etre prouve par le fichier) ;
- OK / INFO   : verifie, ou simple constat.
Statut global : BLOQUE (code de sortie 1), A COMPLETER (code 2) ou PRET (code 0).

Reutilise tools/validate.py (schema C3, doublons d'alert_id) et les fonctions de selection
et de decoupage des protocoles A et B (aucun ajustement de pretraitement, de SMOTE ni de modele).

Limite assumee : pour une ligne ``unlabeled`` (campaign = null), la colonne campaign ne
permet PAS de prouver qu'elle ne vient pas de la periode de la validation V. Seule la
verite terrain C2 (fenetres de la campagne 99) ou une declaration de E2 le permet.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedKFold

from ml.protocol_a import (
    CLASSES as A_CLASSES,
    CV_FOLDS,
    SMOTE_K_NEIGHBORS,
    InsufficientDataError,
    a1_class_of,
    check_sample_sizes,
    select_protocol_a,
    split_protocol_a,
)
from ml.protocol_b import (
    CLASSES as B_CLASSES,
    DEFAULT_TEST_CAMPAIGNS,
    DEFAULT_TRAIN_CAMPAIGNS,
    VALIDATION_CAMPAIGN,
    ValidationReservationAmbiguity,
    assign_protocol_b,
    is_artificial,
    load_c3_file,
    normalize_campaigns,
    reserve_validation,
)
from ml.train import RANDOM_SEED, _validator_module

BLOQUANT, A_VERIFIER, OK, INFO = "BLOQUANT", "A_VERIFIER", "OK", "INFO"
UTF8_BOM = b"\xef\xbb\xbf"


class Report:
    def __init__(self) -> None:
        self.checks: list[dict] = []

    def add(self, check_id: str, level: str, title: str, detail=None) -> None:
        self.checks.append({"id": check_id, "level": level, "title": title, "detail": detail})

    @property
    def status(self) -> str:
        levels = {c["level"] for c in self.checks}
        return "BLOQUE" if BLOQUANT in levels else "A COMPLETER" if A_VERIFIER in levels else "PRET"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _utc(series: pd.Series) -> pd.Series:
    return pd.to_datetime(series, utc=True, format="ISO8601")


# --------------------------------------------------------------------------- fichier
def check_file(rep: Report, path: Path, expected_sha256: str | None) -> bool:
    """Format, BOM, empreinte. Retourne False si la lecture ne peut pas continuer."""
    if not path.exists():
        rep.add("file.exists", BLOQUANT, "fichier introuvable", str(path))
        return False
    suffix = path.suffix.lower()
    if suffix not in (".csv", ".jsonl", ".json", ".parquet"):
        rep.add("file.format", BLOQUANT, f"format {suffix} non pris en charge", "attendu .csv, .jsonl, .json")
        return False
    if suffix == ".parquet":
        try:
            import pyarrow  # noqa: F401, PLC0415
        except ImportError:
            try:
                import fastparquet  # noqa: F401, PLC0415
            except ImportError:
                rep.add("file.format", BLOQUANT, "Parquet illisible ici (ni pyarrow ni fastparquet)",
                        "demander a E2 un CSV UTF-8 sans BOM ou un JSONL (ml/README.md, livraison du jeu gele)")
                return False
    if suffix in (".csv", ".jsonl", ".json") and path.read_bytes()[:3] == UTF8_BOM:
        rep.add("file.bom", BLOQUANT, "fichier encode en UTF-8 AVEC BOM",
                "le validateur C3 lit en UTF-8 sans BOM : 0 ligne valide (Excel, Export-Csv de PowerShell 5.1)")
        return False
    digest = _sha256(path)
    if expected_sha256 is None:
        rep.add("file.sha256", A_VERIFIER, "empreinte attendue non fournie par E2",
                f"SHA-256 calcule : {digest} ; a comparer a celle annoncee par E2")
    elif digest.lower() == expected_sha256.strip().lower():
        rep.add("file.sha256", OK, "empreinte conforme a celle annoncee", digest)
    else:
        rep.add("file.sha256", BLOQUANT, "empreinte differente de celle annoncee",
                f"calculee {digest} ; attendue {expected_sha256}")
    return True


def check_schema(rep: Report, path: Path) -> bool:
    validate = _validator_module()
    n_docs, errors = validate.validate("C3", [path])
    dups = [(lbl, m) for lbl, m in errors if "en double" in m]
    other = [(lbl, m) for lbl, m in errors if "en double" not in m]
    bad = {lbl for lbl, _ in other}
    if other:
        rep.add("c3.schema", BLOQUANT, f"contrat C3 : {n_docs - len(bad)}/{n_docs} ligne(s) valide(s)",
                [f"{lbl} -> {m}" for lbl, m in other[:15]])
    else:
        rep.add("c3.schema", OK, f"contrat C3 : {n_docs}/{n_docs} ligne(s) valide(s)", None)
    if dups:
        rep.add("c3.alert_id_duplicates", BLOQUANT, f"{len(dups)} alert_id en double",
                [f"{lbl} -> {m}" for lbl, m in dups[:10]])
    else:
        rep.add("c3.alert_id_duplicates", OK, "aucun alert_id en double", None)
    return not errors and n_docs > 0


# --------------------------------------------------------------------------- donnees
def check_content(rep: Report, rows: list[dict]) -> pd.DataFrame | None:
    if is_artificial(rows):
        rep.add("data.artificial", BLOQUANT, "lignes artificielles detectees ([ARTIFICIEL] / [FIXTURE)",
                "ce n'est pas le jeu gele ; les commandes `run` le refuseraient")
    try:
        types = normalize_campaigns(rows)
    except ValueError as exc:
        rep.add("data.campaign_type", BLOQUANT, "type de campaign invalide", str(exc))
        return None
    level = INFO if types["converted_float_to_int"] else OK
    rep.add("data.campaign_type", level, "types de campaign", types)
    df = pd.DataFrame(rows)
    df["campaign"] = df["campaign"].astype("Int64")

    table = df.groupby([df["campaign"].astype(str), "label_gt"]).size()
    rep.add("data.counts", INFO, "effectifs par campagne et label_gt",
            {f"{c}/{l}": int(n) for (c, l), n in table.items()})

    wrong = df[df["rule_level"].map(a1_class_of) != df["a1_class"]]
    rep.add("data.a1_class", BLOQUANT if len(wrong) else OK,
            f"a1_class coherente avec rule_level (seuils C3) : {len(df) - len(wrong)}/{len(df)}",
            list(wrong["alert_id"].head(10)) or None)

    labeled = df[df["label_gt"] != "unlabeled"]
    known = set(DEFAULT_TRAIN_CAMPAIGNS) | set(DEFAULT_TEST_CAMPAIGNS) | {VALIDATION_CAMPAIGN}
    unknown = sorted(set(labeled["campaign"].dropna().astype(int)) - known)
    rep.add("data.campaign_values", BLOQUANT if unknown else OK,
            f"campagnes des lignes etiquetees dans {sorted(known)}",
            f"campagnes inconnues : {unknown}" if unknown else None)

    # run_id / campaign
    runs = labeled.groupby("run_id")
    multi_c = runs["campaign"].nunique()
    multi_c = sorted(multi_c[multi_c > 1].index)
    rep.add("runs.single_campaign", BLOQUANT if multi_c else OK,
            "chaque run_id appartient a une seule campagne", multi_c[:10] or None)
    multi_l = runs["label_gt"].nunique()
    multi_l = sorted(multi_l[multi_l > 1].index)
    rep.add("runs.single_label", A_VERIFIER if multi_l else OK,
            "chaque run_id porte une seule etiquette (kind de C2)",
            f"run_id avec attack ET benign : {multi_l[:10]} (fenetres qui se chevauchent ?)" if multi_l else None)
    unl = df[df["label_gt"] == "unlabeled"]
    odd = unl[unl["run_id"].notna() | unl["campaign"].notna()]
    rep.add("runs.unlabeled_without_run", A_VERIFIER if len(odd) else OK,
            "les lignes unlabeled n'ont ni run_id ni campaign (hors de toute fenetre C2)",
            list(odd["alert_id"].head(10)) or None)
    return df


def check_validation_reservation(rep: Report, df: pd.DataFrame, gt: pd.DataFrame | None) -> None:
    try:
        reserved, _ = reserve_validation(df)
        rep.add("v.reservation", OK, f"reservation de V sans ambiguite : {int(reserved.sum())} ligne(s) "
                f"campagne {VALIDATION_CAMPAIGN} / split=validation exclues de A et B", None)
    except ValidationReservationAmbiguity as exc:
        rep.add("v.reservation", BLOQUANT, "reservation de la validation V ambigue", str(exc))

    unl = df[df["label_gt"] == "unlabeled"]
    if not len(unl):
        rep.add("v.unlabeled_provenance", OK, "aucune ligne unlabeled", None)
        return
    ts = _utc(unl["timestamp"])
    span = {"unlabeled": int(len(unl)), "timestamp_min": str(ts.min()), "timestamp_max": str(ts.max()),
            "dataset_timestamp_max": str(_utc(df["timestamp"]).max())}
    v_runs = gt[gt["campaign"] == VALIDATION_CAMPAIGN] if gt is not None else None
    if v_runs is None:
        rep.add("v.unlabeled_provenance", A_VERIFIER,
                f"{len(unl)} ligne(s) unlabeled (campaign = null) utilisees par A : leur absence de la "
                "periode V NE PEUT PAS etre prouvee par la colonne campaign",
                {**span, "preuve_manquante": "verite terrain C2 (--ground-truth) ou declaration ecrite de E2 : "
                 "periode de V posterieure au gel et V livree dans un fichier separe"})
        return
    if not len(v_runs):
        rep.add("v.unlabeled_provenance", A_VERIFIER,
                "la verite terrain fournie ne contient aucune execution de la campagne 99 : impossible de "
                "situer V dans le temps a partir des donnees",
                {**span, "preuve_manquante": "declaration de E2 : V jouee apres le gel (apres dataset_timestamp_max)"})
        return
    v_start, v_end = _utc(v_runs["start_utc"]).min(), _utc(v_runs["end_utc"]).max()
    inside = unl[(ts >= v_start) & (ts <= v_end)]
    rep.add("v.unlabeled_provenance", BLOQUANT if len(inside) else OK,
            f"lignes unlabeled situees dans la periode de V ({v_start} .. {v_end}) : {len(inside)}",
            {**span, "exemples": list(inside["alert_id"].head(10))})


# --------------------------------------------------------------------------- verite terrain
def load_ground_truth(rep: Report, path: Path | None) -> pd.DataFrame | None:
    if path is None:
        rep.add("gt.provided", A_VERIFIER, "verite terrain C2 non fournie",
                "sans data/ground_truth.csv, ni les etiquettes ni la periode de V ne peuvent etre recoupees")
        return None
    if not path.exists():
        rep.add("gt.provided", BLOQUANT, "fichier de verite terrain introuvable", str(path))
        return None
    validate = _validator_module()
    n, errors = validate.validate("C2", [path])
    if errors:
        rep.add("gt.schema", BLOQUANT, f"contrat C2 : {n - len({l for l, _ in errors})}/{n} valide(s)",
                [f"{lbl} -> {m}" for lbl, m in errors[:10]])
        return None
    rep.add("gt.schema", OK, f"contrat C2 : {n}/{n} execution(s) valide(s)", {"sha256": _sha256(path)})
    docs = [d for _, d in validate.load_documents(path, validate.load_schema("C2"))]
    return pd.DataFrame(docs)


def check_against_ground_truth(rep: Report, df: pd.DataFrame, gt: pd.DataFrame) -> None:
    labeled = df[df["label_gt"] != "unlabeled"].copy()
    gt_by_run = gt.set_index("run_id")
    unknown = sorted(set(labeled["run_id"]) - set(gt_by_run.index))
    rep.add("gt.run_ids", BLOQUANT if unknown else OK, "chaque run_id du jeu existe dans C2", unknown[:10] or None)
    labeled = labeled[labeled["run_id"].isin(gt_by_run.index)]
    if not len(labeled):
        return
    g = gt_by_run.loc[labeled["run_id"]]
    bad_c = labeled[labeled["campaign"].to_numpy() != g["campaign"].astype(int).to_numpy()]
    rep.add("gt.campaign", BLOQUANT if len(bad_c) else OK, "campaign identique a celle de C2",
            list(bad_c["alert_id"].head(10)) or None)
    bad_l = labeled[labeled["label_gt"].to_numpy() != g["kind"].to_numpy()]
    rep.add("gt.label", BLOQUANT if len(bad_l) else OK, "label_gt identique au kind de C2",
            list(bad_l["alert_id"].head(10)) or None)
    bad_h = labeled[labeled["agent_name"].to_numpy() != g["host"].to_numpy()]
    rep.add("gt.host", BLOQUANT if len(bad_h) else OK, "agent_name identique au host de C2",
            list(bad_h["alert_id"].head(10)) or None)
    ts = _utc(labeled["timestamp"]).to_numpy()
    start, end = _utc(g["start_utc"]).to_numpy(), _utc(g["end_utc"]).to_numpy()
    out = labeled[(ts < start) | (ts > end)]
    rep.add("gt.window", BLOQUANT if len(out) else OK, "timestamp dans la fenetre de son execution C2",
            list(out["alert_id"].head(10)) or None)
    overlaps = []
    for host, runs in gt.groupby("host"):
        r = runs.assign(s=_utc(runs["start_utc"]), e=_utc(runs["end_utc"])).sort_values("s")
        prev = None
        for _, row in r.iterrows():
            if prev is not None and row["s"] < prev["e"]:
                overlaps.append(f"{host}: {prev['run_id']} / {row['run_id']}")
            if prev is None or row["e"] > prev["e"]:
                prev = row
    rep.add("gt.overlaps", A_VERIFIER if overlaps else OK, "pas de fenetres C2 qui se chevauchent sur une machine",
            overlaps[:10] or None)


# --------------------------------------------------------------------------- effectifs
def check_protocol_a(rep: Report, df: pd.DataFrame) -> pd.DataFrame | None:
    try:
        usable, sel = select_protocol_a(df)
        train, test = split_protocol_a(usable, random_state=RANDOM_SEED)
        sizes = check_sample_sizes(train["a1_class"], random_state=RANDOM_SEED)
    except (InsufficientDataError, ValueError) as exc:
        rep.add("a.sizes", BLOQUANT, "protocole A impossible tel que defini (80/20, 10 plis, SMOTE k=5)", str(exc))
        return None
    skf = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=RANDOM_SEED)
    y = np.asarray(train["a1_class"])
    eval_min = {c: min(int((y[va] == c).sum()) for _, va in skf.split(np.zeros(len(y)), y)) for c in A_CLASSES}
    rep.add("a.sizes", OK, "effectifs suffisants pour le protocole A", {
        "utilisees_par_classe": sel["rows_used_by_class"],
        "dont_unlabeled": sel["rows_used_by_label_gt"].get("unlabeled", 0),
        "train_par_classe": {c: int((train["a1_class"] == c).sum()) for c in A_CLASSES},
        "test_par_classe": {c: int((test["a1_class"] == c).sum()) for c in A_CLASSES},
        "min_par_classe_dans_entrainement_des_plis": sizes["cv_fold_train_min"],
        "min_par_classe_dans_evaluation_des_plis": eval_min,
        "minimum_requis_entrainement_pli": SMOTE_K_NEIGHBORS + 1,
    })
    tr_runs = set(train["run_id"].dropna())
    shared = tr_runs & set(test["run_id"].dropna())
    rep.add("a.run_mixing", INFO, f"{len(shared)} execution(s) presentes en train ET en test (decoupage aleatoire "
            "par alerte, propre au protocole A ; non bloquant)",
            {"lignes_test_concernees": int(test["run_id"].isin(tr_runs).sum())})
    classes_per_desc = train.groupby(train["rule_description"].fillna("<null>"))["a1_class"].nunique()
    pure = float((train["rule_description"].fillna("<null>").map(classes_per_desc) == 1).mean())
    rep.add("a.description_determines_class", INFO,
            f"{pure:.1%} des lignes d'entrainement ont une rule_description associee a une seule a1_class "
            "(a lire pour ML-11 : a1_class peut rester deductible sans rule_level)", None)
    return train


def check_protocol_b(rep: Report, df: pd.DataFrame) -> None:
    try:
        train, test, sel = assign_protocol_b(df)
    except ValidationReservationAmbiguity as exc:
        rep.add("b.sizes", BLOQUANT, "protocole B bloque : reservation de V ambigue", str(exc))
        return
    except ValueError as exc:
        rep.add("b.sizes", BLOQUANT, "protocole B impossible", str(exc))
        return
    detail = {
        "train_par_classe": {c: int((train["label_gt"] == c).sum()) for c in B_CLASSES},
        "test_par_classe": {c: int((test["label_gt"] == c).sum()) for c in B_CLASSES},
        "par_campagne_et_etiquette": sel["rows_by_campaign_and_label"],
        "unlabeled_exclues": sel["excluded_unlabeled"],
        "validation_exclues": sel["excluded_validation_reserved"],
        "runs_train": int(train["run_id"].nunique()), "runs_test": int(test["run_id"].nunique()),
    }
    missing = [f"{part}:{c}" for part, d in (("train", detail["train_par_classe"]),
                                              ("test", detail["test_par_classe"])) for c, n in d.items() if n == 0]
    rep.add("b.sizes", BLOQUANT if missing else OK,
            "protocole B : les deux classes en train (campagnes 1-2) et en test (campagne 3)"
            + (f" ; manquant : {missing}" if missing else ""), detail)
    if sel["split_disagreements"]:
        rep.add("b.split_column", A_VERIFIER, "la colonne split contredit le decoupage par campagne "
                "(non bloquant : la campagne fait foi ; a faire confirmer par E2)", sel["split_disagreements"])


# --------------------------------------------------------------------------- principal
MANUAL_EVIDENCE = [
    "empreinte SHA-256 annoncee par E2 (canal ecrit) et commande de calcul utilisee",
    "commit ou version de build_dataset.py qui a produit le fichier",
    "fiche du jeu de donnees (DATA-07) : periode couverte, machines, campagnes, effectifs",
    "declaration de E2 : la campagne V (99) est livree a part et aucune alerte du jeu gele ne date de sa periode",
    "data/ground_truth.csv (C2) correspondant au jeu gele",
]


def precheck(data: Path, *, expected_sha256: str | None = None, ground_truth: Path | None = None) -> dict:
    rep = Report()
    if check_file(rep, data, expected_sha256) and check_schema(rep, data):
        rows = copy.deepcopy(load_c3_file(data))
        df = check_content(rep, rows)
        if df is not None:
            gt = load_ground_truth(rep, ground_truth)
            if gt is not None:
                check_against_ground_truth(rep, df, gt)
            check_validation_reservation(rep, df, gt)
            check_protocol_a(rep, df)
            check_protocol_b(rep, df)
    elif rep.status != "BLOQUE":
        rep.add("c3.schema", BLOQUANT, "fichier vide", None)
    counts = Counter(c["level"] for c in rep.checks)
    return {
        "status": rep.status,
        "data_file": str(data),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "model_trained": False,
        "levels": dict(counts),
        "checks": rep.checks,
        "manual_evidence_to_collect": MANUAL_EVIDENCE,
    }


def _print(result: dict) -> None:
    print(f"CONTROLE PREALABLE du jeu {result['data_file']} (aucun modele entraine)")
    for c in result["checks"]:
        print(f"[{c['level']:<10}] {c['id']:<32} {c['title']}")
        if c["detail"] not in (None, [], {}) and c["level"] != OK:
            print(f"{'':<14}{json.dumps(c['detail'], ensure_ascii=False, default=str)[:600]}")
    print("Preuves de provenance a recueillir aupres de E2 :")
    for e in result["manual_evidence_to_collect"]:
        print(f"  - {e}")
    print(f"STATUT : {result['status']}  ({result['levels']})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Controle prealable du jeu gele (sans entrainement).")
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--expected-sha256")
    parser.add_argument("--ground-truth", type=Path)
    parser.add_argument("--out", type=Path, help="rapport JSON (facultatif)")
    args = parser.parse_args(argv)
    result = precheck(args.data, expected_sha256=args.expected_sha256, ground_truth=args.ground_truth)
    _print(result)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        print(f"rapport : {args.out}")
    return {"PRET": 0, "BLOQUE": 1}.get(result["status"], 2)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
