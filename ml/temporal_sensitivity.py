"""Analyse de sensibilite temporelle du protocole B : PROPOSITION soumise a validation.

Extension scientifique distincte de ML-11 (qui porte sur rule_level dans A), proposee apres
la relecture de E4 du 16/12/2026. Elle n'est PAS integree au planning, ne remplace PAS le
protocole B et n'exporte AUCUN modele : rf_v1 reste le modele de B original.

Question : dans B, label_gt vient des fenetres temporelles C2. Si les activites normales et
les attaques sont jouees a des horaires differents, les composantes temporelles du pipeline
ML-01 (time__month, time__day, time__hour, time__minute, derivees de `timestamp`) peuvent
devenir des indicateurs artificiels de la classe.

Deux configurations, ajustees sur les MEMES lignes :
- B_original   : exactement le modele de ml.protocol_b (build_model, sans rule_level) ;
- B_sans_temps : le meme pipeline dont l'etape `time` du ColumnTransformer est mise a
  "drop" ; aucune autre difference (memes colonnes texte, memes parametres du RF, meme graine).

Garanties verifiees a l'execution :
- memes observations, etiquettes, campagnes et partitions (assign_protocol_b, appele une fois) ;
- V (campagne 99 / split=validation) exclue comme dans B, jamais lue ;
- les noms de caracteristiques de B_sans_temps = ceux de B_original moins les 4 composantes
  temporelles, et rien d'autre ;
- memes hyperparametres du RF ; aucun reglage sur le test (rien n'est choisi d'apres lui) ;
- optionnel (--exp-b) : B_original reproduit exactement les predictions de results/expB.

Usage (depuis la racine du depot) :
  python -m ml.temporal_sensitivity run --data <jeu C3> [--exp-b results/expB] [--out-dir results/b_temporal]
  python -m ml.temporal_sensitivity artificial --out-dir <dossier temporaire>
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import binomtest

from ml.features import INPUT_COLUMNS, RULE_LEVEL_COLUMN
from ml.protocol_b import (
    ARTIFICIAL_BANNER,
    CLASSES,
    DEFAULT_TEST_CAMPAIGNS,
    DEFAULT_TRAIN_CAMPAIGNS,
    INCLUDE_RULE_LEVEL,
    ROOT,
    TARGET,
    _git_commit,
    assign_protocol_b,
    guard_artificial_output,
    is_artificial,
    load_c3_file,
    normalize_campaigns,
    portable_path,
)
from ml.train import (
    N_ESTIMATORS,
    RANDOM_SEED,
    _file_sha256,
    _versions,
    build_model,
    check_c3_rows,
    compute_metrics,
    data_fingerprint,
    predict_label_and_proba,
    require_classes,
)

TIME_STEP = "time"
TIME_FEATURES = ("time__month", "time__day", "time__hour", "time__minute")
ORIGINAL, NO_TIME = "B_original", "B_sans_temps"
CONFIGS = (ORIGINAL, NO_TIME)
REPORT_NAME = "b_temporal_sensitivity.md"
STATUS = "PROPOSITION soumise à validation (hors planning, hors ML-11) ; aucun modèle exporté"


class ReferenceMismatch(ValueError):
    """B_original ne reproduit pas results/expB : la comparaison n'aurait pas de sens."""


def build_config_model(config: str, *, random_state: int = RANDOM_SEED):
    """Modele de B (ml.train.build_model, sans rule_level), avec ou sans l'etape `time`."""
    if config not in CONFIGS:
        raise ValueError(f"configuration inconnue : {config}")
    model = build_model(include_rule_level=INCLUDE_RULE_LEVEL, random_state=random_state)
    if config == NO_TIME:
        model.set_params(**{f"features__{TIME_STEP}": "drop"})
    return model


def _feature_names(model) -> list[str]:
    return [str(n) for n in model.named_steps["features"].get_feature_names_out()]


def _rf_params(model) -> dict:
    return {k: v for k, v in model.named_steps["rf"].get_params().items()
            if isinstance(v, (int, float, str, bool, type(None)))}


def check_comparability(models: dict) -> dict:
    """Leve AssertionError si B_sans_temps differe de B_original par autre chose que le temps."""
    names = {c: _feature_names(m) for c, m in models.items()}
    removed = [n for n in names[ORIGINAL] if n not in names[NO_TIME]]
    if tuple(removed) != TIME_FEATURES:
        raise AssertionError(f"caracteristiques retirees inattendues : {removed}")
    if names[NO_TIME] != [n for n in names[ORIGINAL] if n not in TIME_FEATURES]:
        raise AssertionError("B_sans_temps ne garde pas exactement les autres caracteristiques de B")
    if any(n.startswith("time__") for n in names[NO_TIME]):
        raise AssertionError("composante temporelle restante dans B_sans_temps")
    if any(RULE_LEVEL_COLUMN in n for v in names.values() for n in v):
        raise AssertionError("rule_level present : ce n'est plus le protocole B")
    params = {c: _rf_params(m) for c, m in models.items()}
    if params[ORIGINAL] != params[NO_TIME]:
        raise AssertionError("hyperparametres du Random Forest differents")
    return {"removed_features": removed, "n_features": {c: len(v) for c, v in names.items()},
            "rf_params_identical": True, "rf_params": params[ORIGINAL]}


def check_reference(exp_b: Path, rows_sha256: str, test: pd.DataFrame, y_pred, proba,
                    random_state: int) -> dict:
    """B_original doit redonner exactement les predictions de results/expB (meme jeu, meme graine)."""
    cfg = json.loads((exp_b / "config.json").read_text(encoding="utf-8"))
    problems = []
    if cfg.get("data_rows_sha256") != rows_sha256:
        problems.append("empreinte des lignes differente de results/expB")
    if cfg.get("random_seed") != random_state:
        problems.append(f"graine differente ({cfg.get('random_seed')} != {random_state})")
    if cfg.get("include_rule_level") is not False or cfg.get("n_estimators") != N_ESTIMATORS:
        problems.append("parametres de results/expB differents de ceux du protocole B")
    ref = pd.read_csv(exp_b / "predictions_test.csv", dtype={"alert_id": str})
    if list(ref["alert_id"]) != list(test["alert_id"].astype(str)):
        problems.append("lignes de test differentes (ou ordre different) de results/expB")
    elif list(ref["rf_label"]) != list(y_pred) or not np.array_equal(ref["rf_proba"].to_numpy(),
                                                                     np.round(proba, 6)):
        problems.append("B_original ne reproduit pas les predictions de results/expB")
    if problems:
        raise ReferenceMismatch(" ; ".join(problems))
    return {"status": "verifiee", "dir": portable_path(exp_b),
            "predictions_sha256": _file_sha256(exp_b / "predictions_test.csv")}


def _hours(df: pd.DataFrame) -> pd.Series:
    return pd.to_datetime(df["timestamp"], utc=True, format="ISO8601").dt.hour


def temporal_profile(train: pd.DataFrame, test: pd.DataFrame) -> dict:
    """Description (aucun ajustement) des heures et jours UTC par partie et par classe."""
    out = {}
    for part, df in (("train", train), ("test", test)):
        ts = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601")
        per = {}
        for c in CLASSES:
            m = (df[TARGET] == c).to_numpy()
            per[c] = {"rows": int(m.sum()), "hours_utc": sorted(int(h) for h in set(ts[m].dt.hour)),
                      "days_utc": sorted(str(d) for d in set(ts[m].dt.date))}
        shared = sorted(set(per["attack"]["hours_utc"]) & set(per["benign"]["hours_utc"]))
        per["hours_shared_by_both_classes"] = shared
        per["hours_disjoint_between_classes"] = not shared
        out[part] = per
    return out


def numeric_tokens(model) -> int:
    """Jetons purement numeriques du vocabulaire TF-IDF (dates ou heures possibles dans le texte)."""
    vec = model.named_steps["features"].named_transformers_["cmd"]
    if getattr(vec, "vocabulary_empty_", False):
        return 0
    return sum(bool(re.fullmatch(r"\d+", w)) for w in vec.vectorizer_.vocabulary_)


def _with_macro(m: dict) -> dict:
    m = dict(m)
    m["f1_macro"] = float(np.mean([m["per_class"][c]["f1"] for c in CLASSES]))
    return m


def compare(metrics: dict, y_true, preds: dict) -> dict:
    o, n = metrics[ORIGINAL], metrics[NO_TIME]
    delta = {c: {k: n["per_class"][c][k] - o["per_class"][c][k] for k in ("precision", "recall", "f1")}
             for c in CLASSES}
    y = np.asarray(y_true)
    ok_o, ok_n = preds[ORIGINAL] == y, preds[NO_TIME] == y
    b, c = int((ok_o & ~ok_n).sum()), int((~ok_o & ok_n).sum())
    mcnemar = float(binomtest(min(b, c), b + c, 0.5).pvalue) if b + c else None
    return {
        "difference": "B_sans_temps - B_original",
        "per_class": delta,
        "accuracy": n["accuracy"] - o["accuracy"],
        "f1_macro": n["f1_macro"] - o["f1_macro"],
        "predictions_changed": int((preds[ORIGINAL] != preds[NO_TIME]).sum()),
        "discordant": {"original_correct_sans_temps_wrong": b, "original_wrong_sans_temps_correct": c},
        "mcnemar_exact_p": mcnemar,
        "mcnemar_note": "complementaire, non prevu par le planning ; une seule campagne de test",
    }


def run_sensitivity(rows: list[dict], *, out_dir: Path, data_origin: str, data_file: Path | None = None,
                    exp_b: Path | None = None, report_path: Path | None = None,
                    random_state: int = RANDOM_SEED, allow_validation_ambiguity: bool = False,
                    argv: list[str] | None = None) -> dict:
    artificial = is_artificial(rows)
    if allow_validation_ambiguity and not artificial:
        raise ValueError("allow_validation_ambiguity est reserve aux donnees artificielles")
    report_path = report_path or out_dir / REPORT_NAME
    guard_artificial_output(out_dir, artificial)
    guard_artificial_output(report_path, artificial)
    campaign_types = normalize_campaigns(rows)
    check_c3_rows(rows)
    rows_sha256 = data_fingerprint(rows)
    df = pd.DataFrame(rows)
    # Une seule affectation pour les deux configurations : memes lignes, etiquettes, campagnes.
    train, test, selection = assign_protocol_b(df, train_campaigns=DEFAULT_TRAIN_CAMPAIGNS,
                                               test_campaigns=DEFAULT_TEST_CAMPAIGNS,
                                               allow_validation_ambiguity=allow_validation_ambiguity)
    require_classes(train[TARGET], CLASSES, "train")
    require_classes(test[TARGET], CLASSES, "test")
    X_cols = list(INPUT_COLUMNS)

    models, preds, probas, metrics = {}, {}, {}, {}
    for config in CONFIGS:
        model = build_config_model(config, random_state=random_state)
        model.fit(train[X_cols], train[TARGET])                          # train uniquement
        y_pred, proba = predict_label_and_proba(model, test[X_cols])     # test : prediction seule
        models[config], preds[config], probas[config] = model, np.asarray(y_pred), proba
        metrics[config] = _with_macro(compute_metrics(test[TARGET], y_pred, CLASSES))
    comparability = check_comparability(models)
    reference = ({"status": "non fournie (--exp-b absent)"} if exp_b is None else
                 check_reference(exp_b, rows_sha256, test, preds[ORIGINAL], probas[ORIGINAL], random_state))

    rf = models[ORIGINAL].named_steps["rf"]
    names = _feature_names(models[ORIGINAL])
    time_importance = float(sum(imp for n, imp in zip(names, rf.feature_importances_) if n in TIME_FEATURES))
    banner = ARTIFICIAL_BANNER if artificial else None
    result_metrics = {
        "banner": banner, "status": STATUS, "target": TARGET, "selection": selection,
        "campaign_types": campaign_types,
        "support_train": {c: int((train[TARGET] == c).sum()) for c in CLASSES},
        "configs": metrics,
        "comparison": compare(metrics, test[TARGET], preds),
        "time_importance_in_B_original": {
            "value": time_importance,
            "definition": "somme des importances d'impurete (RF ajuste sur train) des 4 composantes temporelles"},
        "temporal_profile": temporal_profile(train, test),
        "numeric_tokens_in_tfidf_vocabulary": numeric_tokens(models[NO_TIME]),
    }
    config = {
        "banner": banner, "status": STATUS,
        "description": "protocole B original face a B sans composantes temporelles ; memes lignes, "
                       "etiquettes, campagnes, partitions, graine et hyperparametres",
        "configs": {ORIGINAL: "ml.train.build_model(include_rule_level=False)",
                    NO_TIME: f"idem, ColumnTransformer : {TIME_STEP}='drop'"},
        "time_features": list(TIME_FEATURES), "input_columns": X_cols,
        "train_campaigns": list(DEFAULT_TRAIN_CAMPAIGNS), "test_campaigns": list(DEFAULT_TEST_CAMPAIGNS),
        "validation_used": False, "model_exported": False, "random_seed": random_state,
        "comparability": comparability, "reference_expB": reference,
        "data_origin": data_origin, "data_file": str(data_file) if data_file else None,
        "data_file_sha256": _file_sha256(data_file) if data_file else None,
        "data_rows_sha256": rows_sha256, "artificial_data": artificial, "git_commit": _git_commit(),
        "command": argv, "versions": _versions(),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    predictions = pd.DataFrame({"alert_id": test["alert_id"], "run_id": test["run_id"],
                                "campaign": test["campaign"], "label_gt": test[TARGET]})
    for c in CONFIGS:
        predictions[f"rf_label_{c}"] = preds[c]
        predictions[f"rf_proba_{c}"] = probas[c].round(6)

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, obj in (("config.json", config), ("metrics.json", result_metrics)):
        (out_dir / name).write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    predictions.to_csv(out_dir / "predictions_test.csv", index=False)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report_markdown(config, result_metrics), encoding="utf-8")
    return {"config": config, "metrics": result_metrics, "models": models, "predictions": predictions,
            "train": train, "test": test, "report_path": report_path}


def _f(x) -> str:
    return "n.d." if x is None else f"{x:.3f}"


def _s(x) -> str:
    return "n.d." if x is None else f"{x:+.3f}"


def report_markdown(config: dict, m: dict) -> str:
    cmp_ = m["comparison"]
    lines = []
    if m["banner"]:
        lines += [f"> **{m['banner']}**", ""]
    lines += [
        "# Sensibilité temporelle du protocole B — proposition soumise à validation", "",
        f"- **Statut :** {STATUS}. Ce n'est ni ML-11 (qui porte sur `rule_level` dans A) ni un remplacement "
        "de B : `rf_v1` reste le modèle de B original.",
        f"- **Données :** {config['data_origin']} ; empreinte des lignes `{config['data_rows_sha256']}`.",
        f"- **Commit :** `{config['git_commit']}` ; créé le {config['created_at']}.",
        f"- **Référence `results/expB` :** {config['reference_expB']['status']}.", "",
        "## Comparabilité (vérifiée à l'exécution)", "",
        "| | B original | B sans composantes temporelles |", "|---|---|---|",
        f"| Lignes d'entraînement / de test | {m['selection']['rows_train']} / "
        f"{sum(m['configs'][ORIGINAL]['per_class'][c]['support_test'] for c in CLASSES)} | identiques |",
        f"| Campagnes (train / test) | {config['train_campaigns']} / {config['test_campaigns']} | identiques |",
        f"| Graine, hyperparamètres du RF | {config['random_seed']}, {N_ESTIMATORS} arbres | identiques |",
        f"| Caractéristiques | {config['comparability']['n_features'][ORIGINAL]} | "
        f"{config['comparability']['n_features'][NO_TIME]} (retirées : {', '.join(config['time_features'])}) |",
        "| Validation V | exclue, non lue | exclue, non lue |", "",
        "## Métriques sur la campagne de test", "",
        "| Classe | Mesure | B original | B sans temps | Écart (sans temps − original) |", "|---|---|---|---|---|",
    ]
    for c in CLASSES:
        for k in ("precision", "recall", "f1"):
            lines.append(f"| {c} | {k} | {_f(m['configs'][ORIGINAL]['per_class'][c][k])} | "
                         f"{_f(m['configs'][NO_TIME]['per_class'][c][k])} | {_s(cmp_['per_class'][c][k])} |")
    for k in ("accuracy", "f1_macro"):
        lines.append(f"| toutes | {k} | {_f(m['configs'][ORIGINAL][k])} | {_f(m['configs'][NO_TIME][k])} | "
                     f"{_s(cmp_[k])} |")
    lines += ["", "**Matrices de confusion** (lignes : classe réelle, colonnes : classe prédite, ordre "
              f"{', '.join(CLASSES)}) : B original {m['configs'][ORIGINAL]['confusion_matrix']['values']} ; "
              f"B sans temps {m['configs'][NO_TIME]['confusion_matrix']['values']}.", "",
              "## Éléments d'interprétation (descriptifs)", "",
              f"- Prédictions qui changent : {cmp_['predictions_changed']} ; discordances "
              f"original juste / sans temps faux : {cmp_['discordant']['original_correct_sans_temps_wrong']}, "
              f"original faux / sans temps juste : {cmp_['discordant']['original_wrong_sans_temps_correct']} ; "
              f"McNemar exact (complémentaire) : p = {_f(cmp_['mcnemar_exact_p'])}.",
              f"- Importance totale des 4 composantes temporelles dans B original (impureté, entraînement) : "
              f"{_f(m['time_importance_in_B_original']['value'])}."]
    for part in ("train", "test"):
        p = m["temporal_profile"][part]
        lines.append(f"- Heures UTC en {part} : attack {p['attack']['hours_utc']}, benign {p['benign']['hours_utc']} ; "
                     f"heures communes aux deux classes : {p['hours_shared_by_both_classes'] or 'aucune'}.")
    lines += [f"- Jetons purement numériques dans le vocabulaire TF-IDF : {m['numeric_tokens_in_tfidf_vocabulary']} "
              "(dates ou heures possibles dans `command_line`, **non retirées** par cette variante).", "",
              "## Lecture des écarts", "",
              "- **Écarts faibles et peu de prédictions changées** : rien n'indique que la décision de B repose sur "
              "les composantes temporelles pour cette campagne de test.",
              "- **Baisse nette sans le temps** : la décision de B dépend des composantes temporelles. Si, en "
              "entraînement, les heures des deux classes sont disjointes, l'horaire des exécutions est un "
              "indicateur artificiel probable ; si elles se mêlent, l'heure peut aussi refléter un motif réel.",
              "- **Hausse sans le temps** : les composantes temporelles gênaient B (jours de test jamais vus à "
              "l'entraînement, DOC-04 § 3.11, point 5).",
              "- Aucune de ces lectures ne remplace `rf_v1` ni ne modifie B : un changement de protocole relève "
              "d'une décision d'équipe, prise avant ML-09 et sans utiliser V.", "",
              "## Limites", "",
              "- Une seule campagne de test : pas d'intervalle de confiance ; le test de McNemar ne porte que sur "
              "ces lignes.",
              "- Le temps peut subsister indirectement (texte de `command_line`, descriptions liées à des tâches "
              "planifiées) : la variante retire les 4 composantes explicites, pas toute information temporelle.",
              "- Le Random Forest n'est pas réajusté avec d'autres paramètres : l'analyse mesure une sensibilité, "
              "elle ne cherche pas le meilleur modèle.",
              "- Les importances d'impureté favorisent les variables à nombreuses valeurs (comme l'heure ou la "
              "minute) : elles sont indicatives.", ""]
    return "\n".join(lines)


def _print(result: dict) -> None:
    m = result["metrics"]
    if m["banner"]:
        print(m["banner"])
    for c in CONFIGS:
        print(f"{c}: f1_macro={_f(m['configs'][c]['f1_macro'])} accuracy={_f(m['configs'][c]['accuracy'])} "
              f"matrice={m['configs'][c]['confusion_matrix']['values']}")
    print(f"ecart f1_macro (sans temps - original) = {_s(m['comparison']['f1_macro'])} ; "
          f"predictions changees = {m['comparison']['predictions_changed']}")
    print(f"rapport : {result['report_path']}")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="Sensibilite temporelle du protocole B (proposition).")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="donnees reelles C3 (jeu gele de E2)")
    run.add_argument("--data", type=Path, required=True)
    run.add_argument("--exp-b", type=Path, default=None, help="results/expB : verifie que B original le reproduit")
    run.add_argument("--out-dir", type=Path, default=ROOT / "results" / "b_temporal")
    art = sub.add_parser("artificial", help="donnees ARTIFICIELLES, sorties temporaires (test du code)")
    art.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    cmd = ["python", "-m", "ml.temporal_sensitivity", *argv]
    if args.command == "artificial":
        from ml.smoke_data import PROTOCOL_B_DATA_ORIGIN, make_protocol_b_rows  # noqa: PLC0415
        result = run_sensitivity(make_protocol_b_rows(), out_dir=args.out_dir / "b_temporal_ARTIFICIEL",
                                 data_origin=PROTOCOL_B_DATA_ORIGIN, allow_validation_ambiguity=True, argv=cmd)
    else:
        rows = load_c3_file(args.data)
        if is_artificial(rows):
            raise SystemExit("le fichier contient des lignes artificielles : utiliser la sous-commande 'artificial'")
        result = run_sensitivity(rows, out_dir=args.out_dir, data_origin=f"fichier {args.data}",
                                 data_file=args.data, exp_b=args.exp_b, argv=cmd)
    _print(result)
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
