"""ML-05 : protocole B (etiquettes de verite terrain, sans RuleLevel, decoupage par campagne).

Commandes (depuis la racine du depot) :

    # Donnees REELLES (jeu gele de E2) -> modele rf_v1 pour le service de E4
    .venv/Scripts/python.exe -m ml.protocol_b run --data data/dataset_v1.csv \
        --out-dir results/expB --model-out models/rf_v1.joblib

    # Donnees ARTIFICIELLES (verification du code uniquement), sorties temporaires
    .venv/Scripts/python.exe -m ml.protocol_b artificial --out-dir <dossier temporaire>

Regles du protocole B (planning final, fiche S2-E3 ; contrats C2/C3) :
- cible ``label_gt`` (attack / benign) ; lignes ``unlabeled`` exclues, jamais converties ;
- ``rule_level`` EXCLU des caracteristiques (``include_rule_level=False``) ;
- train = campagnes 1 et 2, test = campagne 3 (reglables) ;
- campagne 99 (validation V, C2) ET lignes ``split == validation`` : exclues du train
  ET du test (reservees a l'evaluation finale ML-09, Sprint 3) ;
- PRIORITE A ``campaign`` : l'affectation train/test est calculee depuis ``campaign`` ;
  la colonne ``split`` n'est PAS utilisee pour l'affectation (C3 n'a qu'une colonne pour
  deux protocoles). Un desaccord split=train/test est signale (non bloquant) ;
- toute AMBIGUITE sur la validation V (campagne 99 sans split=validation, ou
  split=validation hors campagne 99) BLOQUE l'execution reelle jusqu'a clarification ;
- disjonction verifiee : aucun alert_id ni run_id commun entre train et test, et un
  run_id n'appartient qu'a une seule campagne ;
- le Pipeline complet (pretraitement ML-01 + Random Forest) est ajuste sur train SEULEMENT.

Garde-fou : des donnees artificielles (descriptions "[ARTIFICIEL]" ou "[FIXTURE ...")
ne peuvent jamais produire de fichier dans models/, ni un modele nomme rf_v1.
"""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd

from ml.features import FORBIDDEN_COLUMNS, INPUT_COLUMNS, RULE_LEVEL_COLUMN
from ml.train import (
    N_ESTIMATORS,
    RANDOM_SEED,
    _file_sha256,
    _validator_module,
    _versions,
    build_model,
    check_c3_rows,
    compute_metrics,
    data_fingerprint,
    predict_label_and_proba,
    require_classes,
)

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"

PROTOCOL = "B"
TARGET = "label_gt"
CLASSES = ("attack", "benign")
UNLABELED = "unlabeled"
INCLUDE_RULE_LEVEL = False
DEFAULT_TRAIN_CAMPAIGNS = (1, 2)
DEFAULT_TEST_CAMPAIGNS = (3,)
VALIDATION_CAMPAIGN = 99          # C2 : "99 pour la campagne de validation V"
VALIDATION_SPLIT = "validation"
PROTECTED_MODEL_STEM = "rf_v1"
ARTIFICIAL_MARKERS = ("[ARTIFICIEL]", "[FIXTURE")

ARTIFICIAL_BANNER = (
    "DONNÉES ARTIFICIELLES — VÉRIFICATION DU CODE DU PROTOCOLE B — "
    "AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES"
)


# --------------------------------------------------------------------------- chargement
def load_c3_file(path: Path) -> list[dict]:
    """Lit un fichier C3 (.csv, .jsonl, .json, .parquet) avec le lecteur de tools/validate.py."""
    validate = _validator_module()
    if path.suffix.lower() == ".parquet":
        try:
            import pyarrow  # noqa: F401, PLC0415
        except ImportError:
            try:
                import fastparquet  # noqa: F401, PLC0415
            except ImportError as exc:
                raise RuntimeError(
                    "lecture Parquet impossible : pyarrow n'est pas installe. "
                    "Executer : pip install -r requirements.txt (pyarrow y est fixe)."
                ) from exc
    return [doc for _, doc in validate.load_documents(path, validate.load_schema("C3"))]


def normalize_campaigns(rows: list[dict]) -> dict:
    """Verifie le type reel de ``campaign`` et convertit les flottants entiers (1.0 -> 1).

    Le Parquet relu via pandas transforme une colonne entiere avec des nuls en flottants :
    cette conversion est faite ici, comptee, et jamais silencieuse. Tout autre type
    (texte, booleen, 1.5, NaN hors null) leve ValueError. Modifie ``rows`` en place.
    """
    types_seen: Counter = Counter()
    converted = 0
    for i, r in enumerate(rows):
        c = r.get("campaign")
        types_seen[type(c).__name__] += 1
        if c is None or (isinstance(c, int) and not isinstance(c, bool)):
            continue
        if isinstance(c, float):
            if math.isnan(c):
                r["campaign"] = None
                converted += 1
                continue
            if c.is_integer():
                r["campaign"] = int(c)
                converted += 1
                continue
        raise ValueError(f"ligne {i + 1} : campaign={c!r} ({type(c).__name__}) n'est pas un entier")
    return {"types_seen": dict(sorted(types_seen.items())), "converted_float_to_int": converted}


def is_artificial(rows: list[dict]) -> bool:
    return any(str(r.get("rule_description") or "").startswith(ARTIFICIAL_MARKERS) for r in rows)


# --------------------------------------------------------------------------- affectation
def _counts(series: pd.Series) -> dict:
    return {str(k): int(v) for k, v in series.value_counts(dropna=False).sort_index().items()}


class ValidationReservationAmbiguity(ValueError):
    """La reservation de la validation V (campagne 99 / split=validation) est ambigue."""


def reserve_validation(df: pd.DataFrame, *, allow_ambiguity: bool = False):
    """Lignes reservees a la validation V : ``campaign == 99`` OU ``split == validation``.

    Retourne (masque des lignes reservees, avertissements). Partage par les protocoles
    A et B. Si les deux marques ne concordent pas (campagne 99 sans split=validation,
    ou split=validation hors campagne 99), leve ValidationReservationAmbiguity, sauf
    ``allow_ambiguity=True`` (donnees artificielles uniquement) : les lignes sont alors
    exclues et signalees.
    """
    campaign = df["campaign"].astype("Int64")
    is_c99 = (campaign == VALIDATION_CAMPAIGN).fillna(False).astype(bool)
    is_split_val = df["split"] == VALIDATION_SPLIT
    warnings: list[str] = []
    c99_not_val = int((is_c99 & ~is_split_val).sum())
    val_not_c99 = int((is_split_val & ~is_c99).sum())
    if c99_not_val:
        warnings.append(f"{c99_not_val} ligne(s) de campagne {VALIDATION_CAMPAIGN} sans split=validation "
                        f"(exclues quand meme : reservees a la validation V)")
    if val_not_c99:
        warnings.append(f"{val_not_c99} ligne(s) split=validation hors campagne {VALIDATION_CAMPAIGN} "
                        f"(exclues par prudence ; campagnes : {_counts(campaign[is_split_val & ~is_c99])})")
    if (c99_not_val or val_not_c99) and not allow_ambiguity:
        raise ValidationReservationAmbiguity(
            "reservation de la validation V ambigue, execution bloquee jusqu'a clarification par E2 : "
            + " ; ".join(warnings))
    return is_c99 | is_split_val, warnings


def assign_protocol_b(df: pd.DataFrame, *, train_campaigns=DEFAULT_TRAIN_CAMPAIGNS,
                      test_campaigns=DEFAULT_TEST_CAMPAIGNS, allow_validation_ambiguity: bool = False):
    """Affecte les lignes etiquetees a train / test d'apres ``campaign`` (priorite a campaign).

    Retourne (train, test, rapport). Le rapport contient les effectifs, les exclusions
    et une liste ``warnings`` des incoherences de la colonne ``split``.

    - Desaccord split=train/test avec la campagne : SIGNALE, non bloquant (la campagne
      fait foi pour le protocole B).
    - Ambiguite sur la validation V (campagne 99 sans split=validation, ou
      split=validation hors campagne 99) : BLOQUANTE (ValidationReservationAmbiguity)
      tant que E2 n'a pas clarifie. ``allow_validation_ambiguity=True`` ne sert qu'aux
      donnees artificielles : les lignes sont alors exclues et signalees.
    """
    train_c, test_c = set(train_campaigns), set(test_campaigns)
    if not train_c or not test_c:
        raise ValueError("il faut au moins une campagne d'entrainement et une de test")
    if train_c & test_c:
        raise ValueError(f"campagnes communes a train et test : {sorted(train_c & test_c)}")
    if VALIDATION_CAMPAIGN in train_c | test_c:
        raise ValueError(f"la campagne {VALIDATION_CAMPAIGN} (validation V) ne peut pas servir en train/test")
    for col in (TARGET, "campaign", "split", "alert_id", "run_id"):
        if col not in df.columns:
            raise ValueError(f"colonne {col!r} absente des donnees")
    unexpected = sorted(set(df[TARGET]) - set(CLASSES) - {UNLABELED})
    if unexpected:
        raise ValueError(f"valeurs inattendues dans {TARGET} : {unexpected}")

    df = df.copy()
    df["campaign"] = df["campaign"].astype("Int64")   # entiers ; None -> <NA> (pas 1.0)
    warnings: list[str] = []
    unlabeled = df[TARGET] == UNLABELED
    labeled = df[~unlabeled]
    if labeled["campaign"].isna().any():
        raise ValueError(f"{int(labeled['campaign'].isna().sum())} ligne(s) etiquetee(s) sans campaign "
                         f"(interdit par C3)")

    # 1. Reserve validation : campagne 99 OU split=validation (les deux sont exclus).
    reserved, val_warnings = reserve_validation(labeled, allow_ambiguity=allow_validation_ambiguity)
    warnings += val_warnings

    # 2. Campagnes inconnues : refus explicite (aucune regle de C2 ne les couvre).
    usable = labeled[~reserved]
    known = train_c | test_c
    unknown = usable[~usable["campaign"].isin(known)]
    if len(unknown):
        raise ValueError(
            f"{len(unknown)} ligne(s) etiquetee(s) dans une campagne non prevue pour ce protocole : "
            f"{_counts(unknown['campaign'])} (train={sorted(train_c)}, test={sorted(test_c)}, "
            f"validation={VALIDATION_CAMPAIGN})"
        )

    in_train = usable["campaign"].isin(train_c)
    train, test = usable[in_train], usable[~in_train]

    # 3. Desaccords entre la colonne split et l'affectation calculee (signales seulement).
    assigned = pd.Series(["train"] * len(train) + ["test"] * len(test),
                         index=list(train.index) + list(test.index))
    split_col = usable.loc[assigned.index, "split"]
    disagree = split_col.isin(["train", "test"]) & (split_col != assigned)
    disagreements = Counter(zip(split_col[disagree], assigned[disagree]))
    if disagreements:
        detail = ", ".join(f"split={s} -> affectee {a} : {n}" for (s, a), n in sorted(disagreements.items()))
        warnings.append(f"{int(disagree.sum())} ligne(s) dont la colonne split contredit le protocole B "
                        f"(colonne ignoree pour l'affectation) : {detail}")

    report = {
        "rows_total": int(len(df)),
        "excluded_unlabeled": int(unlabeled.sum()),
        "excluded_unlabeled_by_split": _counts(df.loc[unlabeled, "split"]),
        "excluded_validation_reserved": int(reserved.sum()),
        "excluded_validation_by_campaign": _counts(labeled.loc[reserved, "campaign"]),
        "train_campaigns": sorted(train_c),
        "test_campaigns": sorted(test_c),
        "rows_train": int(len(train)),
        "rows_test": int(len(test)),
        "rows_by_campaign_and_label": {
            f"{c}/{lbl}": int(n)
            for (c, lbl), n in usable.groupby(["campaign", TARGET]).size().sort_index().items()
        },
        "split_column_values_used_rows": _counts(split_col),
        "split_disagreements": {f"split={s}->{a}": int(n) for (s, a), n in sorted(disagreements.items())},
        "warnings": warnings,
    }
    check_disjoint(train, test, labeled)
    return train.reset_index(drop=True), test.reset_index(drop=True), report


def check_disjoint(train: pd.DataFrame, test: pd.DataFrame, labeled: pd.DataFrame) -> None:
    """Leve ValueError si train et test partagent une alerte ou une execution."""
    common_alerts = set(train["alert_id"]) & set(test["alert_id"])
    if common_alerts:
        raise ValueError(f"alert_id communs a train et test : {sorted(common_alerts)[:10]}")
    run_campaigns = labeled.groupby("run_id")["campaign"].nunique()
    multi = run_campaigns[run_campaigns > 1]
    if len(multi):
        raise ValueError(f"run_id present dans plusieurs campagnes : {sorted(multi.index)[:10]}")
    common_runs = set(train["run_id"]) & set(test["run_id"])
    if common_runs:
        raise ValueError(f"run_id communs a train et test : {sorted(common_runs)[:10]}")


# --------------------------------------------------------------------------- execution
def _git_commit() -> str | None:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                             text=True, check=True, timeout=10)
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT,
                               capture_output=True, text=True, timeout=10).stdout.strip()
        return out.stdout.strip() + ("-dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return None


RESULTS_DIR = ROOT / "results"


def guard_artificial_output(path: Path, artificial: bool) -> None:
    """Donnees artificielles : jamais d'ecriture dans models/ ni results/ (artefacts du projet)."""
    if not artificial:
        return
    resolved = path.resolve()
    for protected in (MODELS_DIR, RESULTS_DIR):
        p = protected.resolve()
        if resolved == p or p in resolved.parents:
            raise ValueError(f"donnees artificielles : interdit d'ecrire dans {protected} ({resolved})")


def portable_path(path: Path) -> str:
    """Chemin relatif a la racine du depot s'il s'y trouve (lisible sur la machine de E4), sinon absolu."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def _guard_model_path(model_path: Path, artificial: bool) -> None:
    if not artificial:
        return
    if model_path.resolve().stem.startswith(PROTECTED_MODEL_STEM):
        raise ValueError(f"donnees artificielles : interdit d'ecrire un modele nomme {model_path.name}")
    guard_artificial_output(model_path, artificial)


def run_protocol_b(rows: list[dict], *, out_dir: Path, model_path: Path, data_origin: str,
                   data_file: Path | None = None, train_campaigns=DEFAULT_TRAIN_CAMPAIGNS,
                   test_campaigns=DEFAULT_TEST_CAMPAIGNS, random_state: int = RANDOM_SEED,
                   allow_validation_ambiguity: bool = False,
                   argv: list[str] | None = None) -> dict:
    """Valide, affecte, entraine sur train SEULEMENT, evalue sur test, ecrit les sorties."""
    artificial = is_artificial(rows)
    if allow_validation_ambiguity and not artificial:
        raise ValueError("allow_validation_ambiguity est reserve aux donnees artificielles")
    _guard_model_path(model_path, artificial)
    guard_artificial_output(out_dir, artificial)
    campaign_types = normalize_campaigns(rows)
    check_c3_rows(rows)
    df = pd.DataFrame(rows)
    train, test, selection = assign_protocol_b(df, train_campaigns=train_campaigns,
                                               test_campaigns=test_campaigns,
                                               allow_validation_ambiguity=allow_validation_ambiguity)
    require_classes(train[TARGET], CLASSES, "train")
    require_classes(test[TARGET], CLASSES, "test")

    # X ne contient QUE les colonnes d'entree de ML-01 (rule_level exclu).
    X_cols = list(INPUT_COLUMNS)
    model = build_model(include_rule_level=INCLUDE_RULE_LEVEL, random_state=random_state)
    model.fit(train[X_cols], train[TARGET])                       # train uniquement
    feature_names = [str(n) for n in model.named_steps["features"].get_feature_names_out()]
    if any(RULE_LEVEL_COLUMN in n for n in feature_names):
        raise AssertionError("rule_level present dans les caracteristiques du protocole B")
    y_pred, y_proba = predict_label_and_proba(model, test[X_cols])  # test : predictions seulement

    banner = ARTIFICIAL_BANNER if artificial else None
    model_version = model_path.stem
    metrics = {
        "banner": banner,
        "protocol": PROTOCOL,
        "model_version": model_version,
        "target": TARGET,
        "selection": selection,
        "campaign_types": campaign_types,
        "support_train": {c: int((train[TARGET] == c).sum()) for c in CLASSES},
        **compute_metrics(test[TARGET], y_pred, CLASSES),
    }
    config = {
        "banner": banner,
        "protocol": PROTOCOL,
        "description": "label_gt, sans rule_level, train = campagnes d'apprentissage, test = campagne disjointe",
        "target": TARGET,
        "classes": list(CLASSES),
        "include_rule_level": INCLUDE_RULE_LEVEL,
        "input_columns": X_cols,
        "train_campaigns": sorted(train_campaigns),
        "test_campaigns": sorted(test_campaigns),
        "excluded": {"label_gt": UNLABELED, "campaign": VALIDATION_CAMPAIGN, "split": VALIDATION_SPLIT},
        "split_column_used_for_assignment": False,
        "random_seed": random_state,
        "n_estimators": N_ESTIMATORS,
        "smote": False,
        "cross_validation": False,
        "data_origin": data_origin,
        "data_file": str(data_file) if data_file else None,
        "data_file_sha256": _file_sha256(data_file) if data_file else None,
        "data_rows_sha256": data_fingerprint(rows),
        "artificial_data": artificial,
        "git_commit": _git_commit(),
        "command": argv,
        "versions": _versions(),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, model_path)
    metadata = {
        "banner": banner,
        "protocol": PROTOCOL,
        "model_version": model_version,
        "created_at": config["created_at"],
        "target": TARGET,
        "classes_": [str(c) for c in model.classes_],   # ordre des colonnes de predict_proba
        "include_rule_level": INCLUDE_RULE_LEVEL,       # lu par ml/worker.py
        "inference_input_columns": X_cols,
        "ignored_columns": list(FORBIDDEN_COLUMNS),
        "feature_names": feature_names,
        "random_seed": random_state,
        "rf_params": {k: v for k, v in model.named_steps["rf"].get_params().items()
                      if isinstance(v, (int, float, str, bool, type(None)))},
        "rf_proba": "probabilite de la classe predite = predict_proba[i, indice de rf_label dans classes_]",
        "versions": config["versions"],
        "data_origin": data_origin,
        "data_file_sha256": config["data_file_sha256"],
        "data_rows_sha256": config["data_rows_sha256"],
        "artificial_data": artificial,
        "results_dir": portable_path(out_dir),
        "model_file": model_path.name,
        "model_sha256": _file_sha256(model_path),
    }
    predictions = pd.DataFrame({
        "alert_id": test["alert_id"], "run_id": test["run_id"], "campaign": test["campaign"],
        "label_gt": test[TARGET], "rf_label": y_pred, "rf_proba": y_proba.round(6),
    })

    def dump(path: Path, obj) -> None:
        path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")

    dump(out_dir / "config.json", config)
    dump(out_dir / "metrics.json", metrics)
    predictions.to_csv(out_dir / "predictions_test.csv", index=False)
    dump(model_path.with_name(model_path.stem + ".metadata.json"), metadata)
    model_path.with_name(model_path.stem + ".card.md").write_text(
        model_card(config, metrics, metadata), encoding="utf-8")
    return {"model": model, "metrics": metrics, "config": config, "metadata": metadata,
            "model_path": model_path, "train": train, "test": test}


def model_card(config: dict, metrics: dict, metadata: dict) -> str:
    sel = metrics["selection"]
    banner = f"> **{config['banner']}**\n\n" if config["banner"] else ""
    rows = "\n".join(
        f"| {c} | {p['precision']:.3f} | {p['recall']:.3f} | {p['f1']:.3f} | {p['support_test']} |"
        for c, p in metrics["per_class"].items())
    warns = "\n".join(f"- {w}" for w in sel["warnings"]) or "- aucune"
    return f"""# Fiche du modele {metadata['model_version']} (protocole B, ML-05)

{banner}| Element | Valeur |
|---|---|
| Protocole | B : cible `label_gt`, **sans** `rule_level`, decoupage par campagne |
| Entrainement / test | campagnes {config['train_campaigns']} / {config['test_campaigns']} |
| Exclusions | `unlabeled` : {sel['excluded_unlabeled']} ; validation (campagne 99 ou split=validation) : {sel['excluded_validation_reserved']} |
| Effectifs | train {sel['rows_train']} {metrics['support_train']} ; test {sel['rows_test']} |
| Modele | Random Forest {config['n_estimators']} arbres, graine {config['random_seed']}, sans SMOTE, sans validation croisee |
| Donnees | {config['data_origin']} |
| Empreinte fichier / lignes | `{config['data_file_sha256']}` / `{config['data_rows_sha256']}` |
| Classes (`predict_proba`) | {metadata['classes_']} |
| Commit | `{config['git_commit']}` |
| Versions | {config['versions']} |

## Resultats sur le test (campagne {config['test_campaigns']})

| Classe | Precision | Rappel | F1 | n test |
|---|---|---|---|---|
{rows}

Matrice de confusion (lignes = reel, colonnes = predit, ordre {metrics['class_order']}) : {metrics['confusion_matrix']['values']}

## Incoherences signalees dans les donnees

{warns}

## Limites

- Resultat d'**un protocole**, non comparable directement au protocole A (etiquettes, RuleLevel et decoupage changent a la fois).
- Une seule campagne de test : pas d'intervalle de confiance ; l'evaluation finale se fait sur la campagne 99 (ML-09, S3).
- Les etiquettes `label_gt` viennent du rapprochement par machine et fenetre de temps (E2) : une alerte normale pendant une attaque peut etre mal etiquetee (voir schemas/README.md).
- La colonne `split` n'est pas utilisee pour l'affectation ; ses desaccords sont listes ci-dessus.
"""


# --------------------------------------------------------------------------- CLI
def _print_report(result: dict) -> None:
    m, cfg = result["metrics"], result["config"]
    sel = m["selection"]
    if cfg["banner"]:
        print("=" * len(cfg["banner"]) + f"\n{cfg['banner']}\n" + "=" * len(cfg["banner"]))
    print(f"protocole B : cible={m['target']} include_rule_level={cfg['include_rule_level']} "
          f"train={cfg['train_campaigns']} test={cfg['test_campaigns']} graine={cfg['random_seed']}")
    print(f"campaign : types lus {m['campaign_types']['types_seen']}, "
          f"convertis float->int {m['campaign_types']['converted_float_to_int']}")
    print(f"lignes : total={sel['rows_total']} train={sel['rows_train']} test={sel['rows_test']} "
          f"unlabeled exclues={sel['excluded_unlabeled']} validation exclues={sel['excluded_validation_reserved']} "
          f"{sel['excluded_validation_by_campaign']}")
    print(f"par campagne/etiquette : {sel['rows_by_campaign_and_label']}")
    for w in sel["warnings"]:
        print(f"ATTENTION : {w}")
    print(f"{'classe':<8} {'precision':>9} {'rappel':>7} {'F1':>6} {'n_test':>6}")
    for c in m["class_order"]:
        pc = m["per_class"][c]
        print(f"{c:<8} {pc['precision']:>9.3f} {pc['recall']:>7.3f} {pc['f1']:>6.3f} {pc['support_test']:>6}")
    print(f"matrice (reel x predit, {m['class_order']}) : {m['confusion_matrix']['values']}")
    print(f"modele : {result['model_path']}")
    print(f"resultats : {cfg['data_origin'][:40]}... -> {result['metadata']['results_dir']}")
    if cfg["banner"]:
        print(cfg["banner"])


def _campaigns(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in text.split(",") if x.strip())


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="Protocole B (ML-05).")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="donnees reelles C3 (jeu gele de E2)")
    run.add_argument("--data", type=Path, required=True, help="fichier C3 : .csv, .jsonl, .json ou .parquet")
    run.add_argument("--out-dir", type=Path, default=ROOT / "results" / "expB")
    run.add_argument("--model-out", type=Path, default=MODELS_DIR / "rf_v1.joblib")
    art = sub.add_parser("artificial", help="donnees ARTIFICIELLES, sorties temporaires (test du code)")
    art.add_argument("--out-dir", type=Path, required=True, help="dossier temporaire (jamais models/)")
    for p in (run, art):
        p.add_argument("--train-campaigns", type=_campaigns, default=DEFAULT_TRAIN_CAMPAIGNS)
        p.add_argument("--test-campaigns", type=_campaigns, default=DEFAULT_TEST_CAMPAIGNS)
    args = parser.parse_args(argv)
    common = dict(train_campaigns=args.train_campaigns, test_campaigns=args.test_campaigns,
                  argv=["python", "-m", "ml.protocol_b", *argv])

    if args.command == "artificial":
        from ml.smoke_data import PROTOCOL_B_DATA_ORIGIN, make_protocol_b_rows  # noqa: PLC0415
        out = args.out_dir
        result = run_protocol_b(make_protocol_b_rows(), out_dir=out / "expB_ARTIFICIEL",
                                model_path=out / "rf_b_ARTIFICIEL.joblib",
                                data_origin=PROTOCOL_B_DATA_ORIGIN,
                                allow_validation_ambiguity=True, **common)
    else:
        rows = load_c3_file(args.data)
        if is_artificial(rows):
            raise SystemExit("le fichier contient des lignes artificielles : utiliser la sous-commande 'artificial'")
        result = run_protocol_b(rows, out_dir=args.out_dir, model_path=args.model_out,
                                data_origin=f"fichier {args.data}", data_file=args.data, **common)
    _print_report(result)
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
