"""ML-02 : banc d'entrainement et d'evaluation Random Forest.

Commande (depuis la racine du depot) :

    .venv/Scripts/python.exe -m ml.train smoke

Le smoke test entraine le Pipeline complet (caracteristiques ML-01 + Random
Forest) sur le jeu ARTIFICIEL de ``ml/smoke_data.py``, puis ecrit :

    models/rf_smoke.joblib          Pipeline complet (ignore par Git)
    models/rf_smoke.metadata.json   cible, classes, caracteristiques, graine, versions...
    models/rf_smoke.metrics.json    precision, rappel, F1, effectifs, matrice de confusion

Reglage du smoke test : cible ``label_gt`` (attack / benign), ``include_rule_level=False``.
Il prepare le protocole B mais N'EST PAS le protocole B (ni A, ni ML-11) :
aucune validation croisee, aucun reechantillonnage, aucune conclusion.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import Pipeline

from ml.features import FORBIDDEN_COLUMNS, INPUT_COLUMNS, RULE_LEVEL_COLUMN, build_feature_pipeline
from ml.smoke_data import DATA_ORIGIN, make_smoke_rows

ROOT = Path(__file__).resolve().parent.parent

SMOKE_BANNER = (
    "SMOKE TEST — DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES"
)

# Graine fixe du banc (documentee dans ml/README.md). Elle fixe le tirage des
# echantillons bootstrap et des caracteristiques de chaque arbre.
RANDOM_SEED = 42
N_ESTIMATORS = 100

# Cibles prises en charge et ordre EXPLICITE des classes pour les metriques.
# a1_class (protocole A) sera ajoutee avec ML-04.
TARGET_CLASSES = {"label_gt": ("attack", "benign")}
UNLABELED = "unlabeled"

MODEL_VERSION = "rf_smoke"
TRAIN_SPLIT, TEST_SPLIT = "train", "test"


# --------------------------------------------------------------------------- donnees
def _validator_module():
    """Importe tools/validate.py (validateur des contrats de DATA-01)."""
    tools = str(ROOT / "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    import validate  # noqa: PLC0415

    return validate


def check_c3_rows(rows: list[dict]) -> None:
    """Verifie chaque ligne contre le contrat C3 (et l'unicite d'alert_id).

    Reutilise le schema et les controles de tools/validate.py. Leve ValueError.
    """
    validate = _validator_module()
    from jsonschema import Draft202012Validator  # noqa: PLC0415

    validator = Draft202012Validator(validate.load_schema("C3"))
    labelled = [(f"ligne {i + 1}", r) for i, r in enumerate(rows)]
    problems = [
        (label, f"{'.'.join(map(str, e.path)) or '(document)'} : {e.message}")
        for label, row in labelled
        for e in validator.iter_errors(row)
    ]
    problems += validate.extra_checks("C3", labelled)
    if problems:
        detail = "\n".join(f"  {label} -> {msg}" for label, msg in problems[:20])
        raise ValueError(f"{len(problems)} erreur(s) de contrat C3 :\n{detail}")


def data_fingerprint(rows: list[dict]) -> str:
    """SHA-256 d'une serialisation JSON canonique des lignes (ordre conserve)."""
    payload = json.dumps(rows, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def select_rows(df: pd.DataFrame, target: str):
    """Separe train et test pour ``target`` en respectant la colonne ``split``.

    - Les lignes ``unlabeled`` sont exclues (jamais converties en benign).
    - Seules ``split == train`` et ``split == test`` sont utilisees ; validation et
      unassigned sont comptees et ignorees, jamais reaffectees.
    Retourne (train, test, rapport).
    """
    if target not in TARGET_CLASSES:
        raise ValueError(f"cible non prise en charge : {target!r} (attendu : {list(TARGET_CLASSES)})")
    for col in (target, "split"):
        if col not in df.columns:
            raise ValueError(f"colonne {col!r} absente des donnees")
    expected = set(TARGET_CLASSES[target])
    unexpected = sorted(set(df[target]) - expected - {UNLABELED})
    if unexpected:
        raise ValueError(f"valeurs inattendues dans {target} : {unexpected}")

    unlabeled = df[target] == UNLABELED
    labeled = df[~unlabeled]
    in_train = labeled["split"] == TRAIN_SPLIT
    in_test = labeled["split"] == TEST_SPLIT
    report = {
        "rows_total": int(len(df)),
        "excluded_unlabeled": int(unlabeled.sum()),
        "excluded_unlabeled_by_split": {k: int(v) for k, v in
                                        df.loc[unlabeled, "split"].value_counts().sort_index().items()},
        "ignored_other_splits": {k: int(v) for k, v in
                                 labeled.loc[~(in_train | in_test), "split"].value_counts().sort_index().items()},
        "rows_train": int(in_train.sum()),
        "rows_test": int(in_test.sum()),
    }
    return labeled[in_train].reset_index(drop=True), labeled[in_test].reset_index(drop=True), report


def require_classes(y: pd.Series, classes, where: str) -> None:
    """Refuse un ensemble vide ou sans chacune des classes attendues."""
    if len(y) == 0:
        raise ValueError(f"ensemble {where} vide : entrainement ou evaluation impossible")
    missing = [c for c in classes if c not in set(y)]
    if missing:
        raise ValueError(
            f"ensemble {where} insuffisant : classe(s) absente(s) {missing} "
            f"(present : {dict(y.value_counts())}) ; il faut {list(classes)}"
        )


# --------------------------------------------------------------------------- modele
def build_model(*, include_rule_level: bool, random_state: int = RANDOM_SEED) -> Pipeline:
    """Pipeline complet : caracteristiques ML-01 puis Random Forest (100 arbres)."""
    features = build_feature_pipeline(include_rule_level=include_rule_level)
    rf = RandomForestClassifier(n_estimators=N_ESTIMATORS, random_state=random_state, n_jobs=1)
    return Pipeline(features.steps + [("rf", rf)])


def predict_label_and_proba(model: Pipeline, X: pd.DataFrame):
    """Classe predite et probabilite DE CETTE CLASSE (futurs rf_label / rf_proba de C4).

    L'indice de colonne est lu dans ``model.classes_`` (ordre reel appris), sans
    supposer qu'attack est la deuxieme colonne.
    """
    proba = model.predict_proba(X)
    idx = proba.argmax(axis=1)
    labels = np.asarray(model.classes_)[idx]
    return labels, proba[np.arange(len(idx)), idx]


def compute_metrics(y_true, y_pred, classes) -> dict:
    classes = list(classes)
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=classes, zero_division=0)
    cm = confusion_matrix(y_true, y_pred, labels=classes)
    return {
        "class_order": classes,
        "per_class": {c: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]),
                          "support_test": int(s[i])} for i, c in enumerate(classes)},
        "confusion_matrix": {
            "rows": "classe reelle (ordre class_order)",
            "columns": "classe predite (ordre class_order)",
            "values": cm.tolist(),
        },
        "accuracy": float(np.mean(np.asarray(y_true) == np.asarray(y_pred))),
    }


def _versions() -> dict:
    out = {"python": platform.python_version()}
    for pkg in ("scikit-learn", "pandas", "numpy", "scipy", "joblib"):
        out[pkg] = version(pkg)
    return out


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def train_and_evaluate(rows: list[dict], *, target: str, include_rule_level: bool,
                       out_dir: Path, model_version: str, data_origin: str,
                       random_state: int = RANDOM_SEED) -> dict:
    """Valide, selectionne, entraine sur train SEULEMENT, evalue sur test, sauvegarde."""
    check_c3_rows(rows)
    df = pd.DataFrame(rows)
    classes = TARGET_CLASSES.get(target)
    train, test, selection = select_rows(df, target)
    require_classes(train[target], classes, "train")
    require_classes(test[target], classes, "test")

    # Les etiquettes ne sont passees qu'en y : X ne contient que des colonnes C3,
    # et le pipeline ignore de toute facon FORBIDDEN_COLUMNS.
    model = build_model(include_rule_level=include_rule_level, random_state=random_state)
    model.fit(train, train[target])                     # ajustement : train uniquement
    y_pred, _ = predict_label_and_proba(model, test)    # test : predictions seulement

    metrics = {
        "banner": SMOKE_BANNER,
        "model_version": model_version,
        "target": target,
        "selection": selection,
        "support_train": {c: int((train[target] == c).sum()) for c in classes},
        **compute_metrics(test[target], y_pred, classes),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / f"{model_version}.joblib"
    joblib.dump(model, model_path)
    feature_cols = list(INPUT_COLUMNS) + ([RULE_LEVEL_COLUMN] if include_rule_level else [])
    metadata = {
        "banner": SMOKE_BANNER,
        "model_version": model_version,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": target,
        "classes_": [str(c) for c in model.classes_],   # ordre des colonnes de predict_proba
        "include_rule_level": include_rule_level,
        "inference_input_columns": feature_cols,
        "ignored_columns": list(FORBIDDEN_COLUMNS),
        "feature_names": [str(n) for n in model.named_steps["features"].get_feature_names_out()],
        "random_seed": random_state,
        "rf_params": {k: v for k, v in model.named_steps["rf"].get_params().items()
                      if isinstance(v, (int, float, str, bool, type(None)))},
        "rf_proba": "probabilite de la classe predite = predict_proba[i, indice de rf_label dans classes_]",
        "versions": _versions(),
        "data_origin": data_origin,
        "data_sha256": data_fingerprint(rows),
        "selection": selection,
        "model_file": model_path.name,
        "model_sha256": _file_sha256(model_path),
    }
    (out_dir / f"{model_version}.metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / f"{model_version}.metrics.json").write_text(
        json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"model": model, "metrics": metrics, "metadata": metadata, "model_path": model_path}


def run_smoke(out_dir: Path) -> dict:
    return train_and_evaluate(
        make_smoke_rows(), target="label_gt", include_rule_level=False,
        out_dir=out_dir, model_version=MODEL_VERSION, data_origin=DATA_ORIGIN,
    )


# --------------------------------------------------------------------------- CLI
def _print_report(result: dict) -> None:
    m, meta = result["metrics"], result["metadata"]
    sel = m["selection"]
    line = "=" * len(SMOKE_BANNER)
    print(f"{line}\n{SMOKE_BANNER}\n{line}")
    print(f"cible={m['target']}  include_rule_level={meta['include_rule_level']}  "
          f"graine={meta['random_seed']}  arbres={meta['rf_params']['n_estimators']}")
    print(f"lignes : total={sel['rows_total']}  train={sel['rows_train']}  test={sel['rows_test']}  "
          f"unlabeled exclues={sel['excluded_unlabeled']} {sel['excluded_unlabeled_by_split']}  "
          f"autres splits ignores={sel['ignored_other_splits']}")
    print(f"effectifs train : {m['support_train']}")
    print(f"{'classe':<8} {'precision':>9} {'rappel':>7} {'F1':>6} {'n_test':>6}")
    for c in m["class_order"]:
        pc = m["per_class"][c]
        print(f"{c:<8} {pc['precision']:>9.3f} {pc['recall']:>7.3f} {pc['f1']:>6.3f} {pc['support_test']:>6}")
    print(f"matrice de confusion (lignes = reel, colonnes = predit, ordre {m['class_order']}) :")
    for c, row in zip(m["class_order"], m["confusion_matrix"]["values"]):
        print(f"  {c:<8} {row}")
    print(f"modele : {result['model_path']}")
    print(f"classes_ du modele (ordre de predict_proba) : {meta['classes_']}")
    print(f"empreinte donnees : {meta['data_sha256']}")
    print(f"{SMOKE_BANNER}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Banc Random Forest (ML-02).")
    sub = parser.add_subparsers(dest="command", required=True)
    smoke = sub.add_parser("smoke", help="smoke test sur donnees ARTIFICIELLES")
    smoke.add_argument("--out-dir", type=Path, default=ROOT / "models",
                       help="dossier de sortie (defaut : models/)")
    args = parser.parse_args(argv)
    if args.command == "smoke":
        _print_report(run_smoke(args.out_dir))
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
