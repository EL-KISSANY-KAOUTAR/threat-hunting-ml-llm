"""ML-04 : protocole A (reproduction du protocole de l'article A1 sur nos donnees).

Commandes (depuis la racine du depot) :

    # Donnees REELLES (jeu gele de E2)
    .venv/Scripts/python.exe -m ml.protocol_a run --data data/dataset_v1.csv --out-dir results/expA

    # Donnees ARTIFICIELLES (verification du code uniquement), sorties temporaires
    .venv/Scripts/python.exe -m ml.protocol_a artificial --out-dir <dossier temporaire>

Regles du protocole A (planning final, fiche S2-E3 et tableau « Lecture correcte des
experiences ML ») :
- cible ``a1_class`` (low / medium / high, derivee de rule_level : 0-6 / 7-11 / 12+) ;
- ``rule_level`` INCLUS dans les caracteristiques (comme A1) ;
- toutes les alertes sont utilisees, y compris ``label_gt = unlabeled`` : la cible de A
  n'est pas label_gt, le filtre du protocole B ne s'applique pas ;
- validation V (campagne 99 ou split=validation) EXCLUE ; ambiguite = blocage ;
- decoupage aleatoire stratifie 80/20 sur a1_class, graine fixe ; la colonne ``split``
  n'est pas utilisee pour l'affectation (desaccords comptes) ;
- validation croisee stratifiee 10 plis sur les 80 % : pretraitement ML-01 + SMOTE + RF
  dans UN pipeline imbalanced-learn, re-ajuste dans chaque pli sur la partie
  entrainement du pli seulement ; SMOTE n'agit qu'a l'ajustement, jamais en prediction ;
- modele final ajuste sur les 80 %, evalue une seule fois sur les 20 % ;
- aucun modele n'est exporte vers models/ (classes low/medium/high, pas le format C4).

Si les effectifs ne permettent pas 10 plis ou SMOTE (k_neighbors=5), l'execution
s'arrete avec InsufficientDataError : le protocole n'est jamais modifie en silence.

ATTENTION A L'INTERPRETATION : a1_class est une fonction de rule_level, qui est aussi
une entree du modele. Des scores eleves sont attendus et ne prouvent pas une capacite
de detection independante (voir ML-11 au Sprint 3).
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

import numpy as np
import pandas as pd
from imblearn.over_sampling import SMOTE
from imblearn.pipeline import Pipeline as ImbPipeline
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split

from ml.features import INPUT_COLUMNS, RULE_LEVEL_COLUMN, build_feature_pipeline
from ml.protocol_b import (
    _counts,
    _git_commit,
    guard_artificial_output,
    is_artificial,
    load_c3_file,
    normalize_campaigns,
    reserve_validation,
)
from ml.train import (
    N_ESTIMATORS,
    RANDOM_SEED,
    _file_sha256,
    _versions,
    check_c3_rows,
    compute_metrics,
    data_fingerprint,
    require_classes,
)

ROOT = Path(__file__).resolve().parent.parent

PROTOCOL = "A"
TARGET = "a1_class"
CLASSES = ("low", "medium", "high")
INCLUDE_RULE_LEVEL = True
TEST_SIZE = 0.2
CV_FOLDS = 10
SMOTE_K_NEIGHBORS = 5             # defaut d'imbalanced-learn : CHOIX D'IMPLEMENTATION A CONFIRMER
CV_SCORING = ("accuracy", "f1_macro", "precision_macro", "recall_macro")

ARTIFICIAL_BANNER = (
    "DONNÉES ARTIFICIELLES — VÉRIFICATION DU CODE DU PROTOCOLE A — "
    "AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES"
)
INTERPRETATION_NOTE = (
    "a1_class est derivee de rule_level, qui est aussi une entree du modele : des scores "
    "eleves sont attendus et ne prouvent pas une capacite de detection independante. "
    "Resultat d'une reproduction du protocole de A1, non comparable directement au protocole B."
)


class InsufficientDataError(ValueError):
    """Effectifs insuffisants pour le protocole A tel que defini (80/20, 10 plis, SMOTE)."""


def a1_class_of(level: int) -> str:
    """Seuils de C3 : low = 0-6, medium = 7-11, high = 12+."""
    return "low" if level <= 6 else "medium" if level <= 11 else "high"


# --------------------------------------------------------------------------- selection
def select_protocol_a(df: pd.DataFrame, *, allow_validation_ambiguity: bool = False):
    """Garde toutes les alertes sauf la validation V. Retourne (lignes utilisables, rapport)."""
    for col in (TARGET, RULE_LEVEL_COLUMN, "campaign", "split", "alert_id", "label_gt"):
        if col not in df.columns:
            raise ValueError(f"colonne {col!r} absente des donnees")
    unexpected = sorted(set(df[TARGET]) - set(CLASSES))
    if unexpected:
        raise ValueError(f"valeurs inattendues dans {TARGET} : {unexpected}")
    expected = df[RULE_LEVEL_COLUMN].map(a1_class_of)
    wrong = df[expected != df[TARGET]]
    if len(wrong):
        raise ValueError(f"{len(wrong)} ligne(s) dont a1_class ne correspond pas aux seuils de C3 "
                         f"(ex. alert_id {wrong['alert_id'].iloc[0]} : rule_level="
                         f"{wrong[RULE_LEVEL_COLUMN].iloc[0]}, a1_class={wrong[TARGET].iloc[0]})")

    reserved, warnings = reserve_validation(df, allow_ambiguity=allow_validation_ambiguity)
    usable = df[~reserved].reset_index(drop=True)
    report = {
        "rows_total": int(len(df)),
        "excluded_validation_reserved": int(reserved.sum()),
        "excluded_validation_by_campaign": _counts(df.loc[reserved, "campaign"].astype("Int64")),
        "rows_used": int(len(usable)),
        "rows_used_by_class": {c: int((usable[TARGET] == c).sum()) for c in CLASSES},
        "rows_used_by_label_gt": _counts(usable["label_gt"]),
        "label_gt_used": False,
        "warnings": warnings,
    }
    return usable, report


# --------------------------------------------------------------------------- decoupage
def split_protocol_a(usable: pd.DataFrame, *, random_state: int = RANDOM_SEED):
    """Decoupage aleatoire stratifie 80/20 sur a1_class. Retourne (train, test)."""
    counts = usable[TARGET].value_counts()
    missing = [c for c in CLASSES if counts.get(c, 0) == 0]
    if missing:
        raise InsufficientDataError(
            f"classe(s) {missing} absente(s) des donnees utilisables ({dict(counts)}) : le protocole A "
            f"compte 3 classes ; il n'est pas reduit automatiquement a moins de classes")
    too_small = {c: int(counts[c]) for c in CLASSES if counts[c] < 2}
    if too_small:
        raise InsufficientDataError(f"decoupage stratifie 80/20 impossible : moins de 2 lignes pour {too_small}")
    train, test = train_test_split(usable, test_size=TEST_SIZE, stratify=usable[TARGET],
                                   random_state=random_state, shuffle=True)
    require_classes(train[TARGET], CLASSES, "train")
    try:
        require_classes(test[TARGET], CLASSES, "test")
    except ValueError as exc:
        raise InsufficientDataError(f"{exc} (test = {TEST_SIZE:.0%} des lignes)") from exc
    return train.reset_index(drop=True), test.reset_index(drop=True)


def check_sample_sizes(y_train: pd.Series, *, random_state: int = RANDOM_SEED) -> dict:
    """Verifie que 10 plis et SMOTE (k=5) sont possibles SANS changer leurs parametres.

    - chaque classe doit avoir au moins CV_FOLDS lignes dans l'entrainement ;
    - dans chaque pli, la partie entrainement doit contenir au moins k_neighbors + 1
      lignes de chaque classe (sinon SMOTE ne peut pas trouver ses voisins) ;
    - idem pour l'entrainement final (80 %).
    """
    counts = {c: int((y_train == c).sum()) for c in CLASSES}
    need_smote = SMOTE_K_NEIGHBORS + 1
    problems = [f"{c} : {n} ligne(s) d'entrainement < {CV_FOLDS} plis" for c, n in counts.items()
                if n < CV_FOLDS]
    if problems:
        raise InsufficientDataError(
            "validation croisee 10 plis impossible sans changer le protocole : " + " ; ".join(problems)
            + ". Il faut plus de donnees (ou une decision d'equipe consignee pour modifier le protocole).")
    skf = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=random_state)
    y = np.asarray(y_train)
    per_fold = []
    for k, (tr, _) in enumerate(skf.split(np.zeros(len(y)), y), start=1):
        fold_counts = {c: int((y[tr] == c).sum()) for c in CLASSES}
        per_fold.append(fold_counts)
        short = {c: n for c, n in fold_counts.items() if n < need_smote}
        if short:
            raise InsufficientDataError(
                f"SMOTE (k_neighbors={SMOTE_K_NEIGHBORS}) impossible dans le pli {k} : il faut au moins "
                f"{need_smote} lignes par classe dans la partie entrainement du pli, trouve {short}.")
    short = {c: n for c, n in counts.items() if n < need_smote}
    if short:
        raise InsufficientDataError(f"SMOTE impossible sur l'entrainement final : {short} < {need_smote}")
    return {"train_counts": counts, "cv_fold_train_min": {c: min(f[c] for f in per_fold) for c in CLASSES},
            "smote_min_required": need_smote, "cv_folds_min_required": CV_FOLDS}


# --------------------------------------------------------------------------- modele
def build_protocol_a_pipeline(*, include_rule_level: bool = INCLUDE_RULE_LEVEL,
                              random_state: int = RANDOM_SEED) -> ImbPipeline:
    """Pretraitement ML-01 -> SMOTE -> RF 100 arbres, dans un seul pipeline imbalanced-learn.

    ``include_rule_level`` reste un parametre interne pour preparer ML-11 (meme decoupage,
    meme graine, sans RuleLevel) ; le protocole A l'utilise toujours a True.
    """
    features = build_feature_pipeline(include_rule_level=include_rule_level)
    return ImbPipeline(features.steps + [
        ("smote", SMOTE(k_neighbors=SMOTE_K_NEIGHBORS, random_state=random_state)),
        ("rf", RandomForestClassifier(n_estimators=N_ESTIMATORS, random_state=random_state, n_jobs=1)),
    ])


def fit_evaluate(train: pd.DataFrame, test: pd.DataFrame, *, include_rule_level: bool,
                 random_state: int = RANDOM_SEED) -> dict:
    """Coeur commun au protocole A et a ML-11 : CV 10 plis sur train, ajustement final, test.

    Seul ``include_rule_level`` change entre A (True) et ML-11 (False) : memes lignes, meme
    ordre, meme graine, memes parametres. L'ordre des lignes de ``train`` determine les plis.
    """
    X_cols = list(INPUT_COLUMNS) + ([RULE_LEVEL_COLUMN] if include_rule_level else [])
    X_train, y_train = train[X_cols], train[TARGET]

    # Validation croisee : le pipeline entier (pretraitement + SMOTE + RF) est clone et
    # re-ajuste dans chaque pli, sur la partie entrainement du pli uniquement.
    skf = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=random_state)
    cv = cross_validate(build_protocol_a_pipeline(include_rule_level=include_rule_level,
                                                  random_state=random_state),
                        X_train, y_train, cv=skf, scoring=list(CV_SCORING), error_score="raise")
    cv_report = {m: {"per_fold": [float(v) for v in cv[f"test_{m}"]],
                     "mean": float(np.mean(cv[f"test_{m}"])), "std": float(np.std(cv[f"test_{m}"]))}
                 for m in CV_SCORING}

    # Modele final : 80 % ; test (20 %) utilise une seule fois, en prediction.
    model = build_protocol_a_pipeline(include_rule_level=include_rule_level, random_state=random_state)
    model.fit(X_train, y_train)
    feature_names = [str(n) for n in model.named_steps["features"].get_feature_names_out()]
    has_level = any(RULE_LEVEL_COLUMN in n for n in feature_names)
    if has_level != include_rule_level:
        raise AssertionError(f"rule_level {'absent' if include_rule_level else 'present'} des "
                             f"caracteristiques alors que include_rule_level={include_rule_level}")
    # Effectifs apres SMOTE, pour le rapport : calcules avec un CLONE de l'etape SMOTE
    # (memes parametres, meme graine), pour ne jamais reajuster l'etape qui appartient au modele.
    Xt = model.named_steps["features"].transform(X_train)
    _, y_res = clone(model.named_steps["smote"]).fit_resample(Xt, y_train)
    return {
        "model": model, "cv_report": cv_report, "feature_names": feature_names, "input_columns": X_cols,
        "support_train_after_smote": {c: int((np.asarray(y_res) == c).sum()) for c in CLASSES},
        "y_pred": model.predict(test[X_cols]), "proba": model.predict_proba(test[X_cols]),
    }


def run_protocol_a(rows: list[dict], *, out_dir: Path, data_origin: str, data_file: Path | None = None,
                   random_state: int = RANDOM_SEED, allow_validation_ambiguity: bool = False,
                   argv: list[str] | None = None) -> dict:
    artificial = is_artificial(rows)
    if allow_validation_ambiguity and not artificial:
        raise ValueError("allow_validation_ambiguity est reserve aux donnees artificielles")
    guard_artificial_output(out_dir, artificial)
    campaign_types = normalize_campaigns(rows)
    check_c3_rows(rows)
    df = pd.DataFrame(rows)
    usable, selection = select_protocol_a(df, allow_validation_ambiguity=allow_validation_ambiguity)
    train, test = split_protocol_a(usable, random_state=random_state)
    sizes = check_sample_sizes(train[TARGET], random_state=random_state)

    X_cols = list(INPUT_COLUMNS) + [RULE_LEVEL_COLUMN]
    y_train = train[TARGET]
    fitted = fit_evaluate(train, test, include_rule_level=INCLUDE_RULE_LEVEL, random_state=random_state)
    model, cv_report, feature_names = fitted["model"], fitted["cv_report"], fitted["feature_names"]
    after_smote, y_pred, proba = fitted["support_train_after_smote"], fitted["y_pred"], fitted["proba"]

    # Transparence sur la fuite connue du protocole A : un decoupage aleatoire met des
    # alertes d'une meme execution des deux cotes. Compte, non bloquant (c'est le protocole A1).
    tr_runs = set(train["run_id"].dropna())
    shared_runs = sorted(tr_runs & set(test["run_id"].dropna()))
    leakage = {
        "a1_class_derived_from_rule_level": True,
        "rule_level_in_features": True,
        "runs_in_both_train_and_test": len(shared_runs),
        "test_rows_whose_run_is_also_in_train": int(test["run_id"].isin(tr_runs).sum()),
        "note": INTERPRETATION_NOTE,
    }

    banner = ARTIFICIAL_BANNER if artificial else None
    split_col_disagree = {
        "train_rows_with_split_test": int((train["split"] == "test").sum()),
        "test_rows_with_split_train": int((test["split"] == "train").sum()),
    }
    selection.update({"rows_train": int(len(train)), "rows_test": int(len(test)),
                      "split_column_disagreements": split_col_disagree})
    metrics = {
        "banner": banner, "protocol": PROTOCOL, "target": TARGET, "selection": selection,
        "campaign_types": campaign_types, "sample_size_checks": sizes,
        "support_train": {c: int((y_train == c).sum()) for c in CLASSES},
        "support_train_after_smote": after_smote,
        "cross_validation": {"n_splits": CV_FOLDS, "scope": "80 % d'entrainement", **cv_report},
        "test": compute_metrics(test[TARGET], y_pred, CLASSES),
        "leakage_transparency": leakage,
    }
    config = {
        "banner": banner, "protocol": PROTOCOL,
        "description": "reproduction du protocole de A1 : a1_class, avec rule_level, 80/20 stratifie, "
                       "SMOTE sur l'entrainement, CV 10 plis, RF 100 arbres",
        "target": TARGET, "classes": list(CLASSES), "a1_thresholds": "low 0-6, medium 7-11, high 12+",
        "include_rule_level": INCLUDE_RULE_LEVEL, "input_columns": X_cols,
        "rows_kept": "toutes les alertes sauf la validation V (unlabeled incluses)",
        "excluded": {"campaign": 99, "split": "validation"},
        "split": {"method": "train_test_split stratifie sur a1_class", "test_size": TEST_SIZE,
                  "shuffle": True, "random_state": random_state,
                  "split_column_used_for_assignment": False},
        "cross_validation": {"method": "StratifiedKFold", "n_splits": CV_FOLDS, "shuffle": True,
                             "random_state": random_state, "scoring": list(CV_SCORING)},
        "smote": {"k_neighbors": SMOTE_K_NEIGHBORS, "sampling_strategy": "auto", "random_state": random_state,
                  "status": "choix d'implementation a confirmer (defauts imbalanced-learn ; parametres non publies dans A1)",
                  "where": "dans le pipeline : ajuste sur l'entrainement de chaque pli et sur les 80 % ; "
                           "jamais applique au test"},
        "random_forest": {"n_estimators": N_ESTIMATORS, "random_state": random_state, "n_jobs": 1},
        "model_exported": False,
        "data_origin": data_origin,
        "data_file": str(data_file) if data_file else None,
        "data_file_sha256": _file_sha256(data_file) if data_file else None,
        "data_rows_sha256": data_fingerprint(rows),
        "artificial_data": artificial, "git_commit": _git_commit(), "command": argv,
        "versions": {**_versions(), "imbalanced-learn": version("imbalanced-learn")},
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feature_names": feature_names,
    }

    out_dir.mkdir(parents=True, exist_ok=True)

    def dump(path: Path, obj) -> None:
        path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")

    dump(out_dir / "config.json", config)
    dump(out_dir / "metrics.json", metrics)
    pred = pd.DataFrame({"alert_id": test["alert_id"], "run_id": test["run_id"], "a1_class": test[TARGET],
                         "rule_level": test[RULE_LEVEL_COLUMN], "predicted": y_pred})
    for i, c in enumerate(model.classes_):
        pred[f"proba_{c}"] = proba[:, i].round(6)
    pred.to_csv(out_dir / "predictions_test.csv", index=False)
    # Affectation de chaque alerte : ML-11 devra reutiliser EXACTEMENT ce decoupage.
    pd.DataFrame({"alert_id": list(train["alert_id"]) + list(test["alert_id"]),
                  "split": ["train"] * len(train) + ["test"] * len(test)}
                 ).to_csv(out_dir / "split_assignment.csv", index=False)
    return {"model": model, "metrics": metrics, "config": config, "train": train, "test": test,
            "out_dir": out_dir}


# --------------------------------------------------------------------------- CLI
def _print_report(result: dict) -> None:
    m, cfg = result["metrics"], result["config"]
    sel = m["selection"]
    if cfg["banner"]:
        print("=" * len(cfg["banner"]) + f"\n{cfg['banner']}\n" + "=" * len(cfg["banner"]))
    print(f"protocole A : cible={TARGET} include_rule_level=True 80/20 stratifie, CV {CV_FOLDS} plis, "
          f"SMOTE k={SMOTE_K_NEIGHBORS}, RF {N_ESTIMATORS} arbres, graine={cfg['split']['random_state']}")
    print(f"lignes : total={sel['rows_total']} utilisees={sel['rows_used']} {sel['rows_used_by_class']} "
          f"(label_gt : {sel['rows_used_by_label_gt']}) validation exclues={sel['excluded_validation_reserved']}")
    print(f"train={sel['rows_train']} {m['support_train']} -> apres SMOTE {m['support_train_after_smote']} ; "
          f"test={sel['rows_test']}")
    for w in sel["warnings"]:
        print(f"ATTENTION : {w}")
    cvm = m["cross_validation"]
    print(f"CV {CV_FOLDS} plis : F1 macro {cvm['f1_macro']['mean']:.3f} ± {cvm['f1_macro']['std']:.3f} ; "
          f"exactitude {cvm['accuracy']['mean']:.3f} ± {cvm['accuracy']['std']:.3f}")
    t = m["test"]
    print(f"{'classe':<8} {'precision':>9} {'rappel':>7} {'F1':>6} {'n_test':>6}")
    for c in t["class_order"]:
        pc = t["per_class"][c]
        print(f"{c:<8} {pc['precision']:>9.3f} {pc['recall']:>7.3f} {pc['f1']:>6.3f} {pc['support_test']:>6}")
    print(f"matrice test (reel x predit, {t['class_order']}) : {t['confusion_matrix']['values']}")
    lk = m["leakage_transparency"]
    print(f"fuite connue : {lk['runs_in_both_train_and_test']} execution(s) des deux cotes ; "
          f"{lk['test_rows_whose_run_is_also_in_train']} ligne(s) de test dont l'execution est aussi en train")
    print(f"INTERPRETATION : {INTERPRETATION_NOTE}")
    print(f"resultats : {result['out_dir']}")
    if cfg["banner"]:
        print(cfg["banner"])


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="Protocole A (ML-04).")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="donnees reelles C3 (jeu gele de E2)")
    run.add_argument("--data", type=Path, required=True)
    run.add_argument("--out-dir", type=Path, default=ROOT / "results" / "expA")
    art = sub.add_parser("artificial", help="donnees ARTIFICIELLES, sorties temporaires (test du code)")
    art.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    cmd = ["python", "-m", "ml.protocol_a", *argv]
    if args.command == "artificial":
        from ml.smoke_data import PROTOCOL_A_DATA_ORIGIN, make_protocol_a_rows  # noqa: PLC0415
        result = run_protocol_a(make_protocol_a_rows(), out_dir=args.out_dir / "expA_ARTIFICIEL",
                                data_origin=PROTOCOL_A_DATA_ORIGIN, argv=cmd)
    else:
        rows = load_c3_file(args.data)
        if is_artificial(rows):
            raise SystemExit("le fichier contient des lignes artificielles : utiliser la sous-commande 'artificial'")
        result = run_protocol_a(rows, out_dir=args.out_dir, data_origin=f"fichier {args.data}",
                                data_file=args.data, argv=cmd)
    _print_report(result)
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
