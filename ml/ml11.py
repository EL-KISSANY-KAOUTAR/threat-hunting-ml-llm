"""ML-11 : controle cible de RuleLevel (protocole A relance SANS rule_level).

Definition (planning final, fiche S3-E3) : « protocole A relance sans RuleLevel, avec les
memes etiquettes a1_class, le meme decoupage 80/20, la meme graine et les memes
parametres ». Seule la presence de ``rule_level`` dans les caracteristiques change.

Commandes (depuis la racine du depot) :

    # Donnees REELLES : apres `python -m ml.protocol_a run` (qui ecrit results/expA/)
    .venv/Scripts/python.exe -m ml.ml11 run --data data/dataset_v1.csv \
        --exp-a results/expA --out-dir results/ml11

    # Donnees ARTIFICIELLES (verification du code), sorties temporaires
    .venv/Scripts/python.exe -m ml.ml11 artificial --out-dir <dossier temporaire>

Ce qui est reutilise de results/expA (et verifie, sinon refus) :
- ``split_assignment.csv`` : memes alertes en train et en test, DANS LE MEME ORDRE (l'ordre
  des lignes d'entrainement determine les 10 plis) ;
- ``config.json`` : meme empreinte des lignes de donnees, meme graine, memes parametres
  (80/20, CV 10 plis, SMOTE, RF 100 arbres) que les constantes actuelles du code ;
- le decoupage enregistre doit etre exactement celui que la graine reproduit sur ces donnees.

CE QUE CE CONTROLE NE CORRIGE PAS :
- la cible ``a1_class`` reste derivee des regles Wazuh (rule_level) ; or ``rule_description``
  et ``rule_groups`` identifient en grande partie la regle, dont le niveau est fixe : la
  classe peut rester deductible sans rule_level (diagnostic ``rule_description_a1_class``) ;
- le decoupage aleatoire par alerte garde des alertes d'une meme execution des deux cotes.
ML-11 mesure la dependance du protocole A envers la variable rule_level, toutes choses
egales par ailleurs ; il ne mesure pas une capacite de detection independante.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

import pandas as pd

from ml.protocol_a import (
    CLASSES,
    CV_FOLDS,
    CV_SCORING,
    SMOTE_K_NEIGHBORS,
    TARGET,
    TEST_SIZE,
    check_sample_sizes,
    fit_evaluate,
    select_protocol_a,
    split_protocol_a,
)
from ml.protocol_b import _git_commit, guard_artificial_output, is_artificial, load_c3_file, normalize_campaigns
from ml.train import N_ESTIMATORS, _file_sha256, _versions, compute_metrics, data_fingerprint

ROOT = Path(__file__).resolve().parent.parent
TICKET = "ML-11"
INCLUDE_RULE_LEVEL = False
ARTIFICIAL_BANNER = (
    "DONNÉES ARTIFICIELLES — VÉRIFICATION DU CODE DE ML-11 — "
    "AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES"
)
INTERPRETATION_NOTE = (
    "ML-11 retire seulement rule_level du protocole A (memes lignes, meme decoupage, meme ordre, "
    "meme graine, memes parametres). Il mesure la dependance de A envers cette variable. Il ne "
    "corrige ni la cible a1_class derivee des regles Wazuh (rule_description et rule_groups "
    "identifient souvent la regle, dont le niveau est fixe), ni le melange d'une meme execution "
    "entre entrainement et test cause par le decoupage aleatoire par alerte."
)


class IncompatibleSplitError(ValueError):
    """Le decoupage ou la configuration de results/expA ne correspond pas aux donnees fournies."""


# --------------------------------------------------------------------------- lecture de expA
def load_split_assignment(path: Path) -> pd.DataFrame:
    """Lit split_assignment.csv (alert_id, split) et verifie sa forme."""
    if not path.exists():
        raise IncompatibleSplitError(f"fichier de decoupage introuvable : {path}")
    split = pd.read_csv(path, dtype=str, keep_default_na=False)
    if list(split.columns) != ["alert_id", "split"]:
        raise IncompatibleSplitError(f"{path.name} : colonnes {list(split.columns)}, attendu ['alert_id', 'split']")
    bad = sorted(set(split["split"]) - {"train", "test"})
    if bad:
        raise IncompatibleSplitError(f"{path.name} : valeurs de split inattendues {bad}")
    dup = split["alert_id"][split["alert_id"].duplicated()]
    if len(dup):
        raise IncompatibleSplitError(f"{path.name} : alert_id en double (ex. {sorted(set(dup))[:5]}) ; "
                                     f"une alerte ne peut pas etre a la fois en train et en test")
    for part in ("train", "test"):
        if not (split["split"] == part).any():
            raise IncompatibleSplitError(f"{path.name} : aucune ligne {part}")
    return split


def load_exp_a(exp_a: Path) -> dict:
    paths = {n: exp_a / n for n in ("config.json", "metrics.json", "split_assignment.csv")}
    missing = [n for n, p in paths.items() if not p.exists()]
    if missing:
        raise IncompatibleSplitError(f"{exp_a} : fichier(s) du protocole A absent(s) {missing} ; "
                                     f"lancer d'abord `python -m ml.protocol_a run`")
    config = json.loads(paths["config.json"].read_text(encoding="utf-8"))
    if config.get("protocol") != "A" or config.get("include_rule_level") is not True:
        raise IncompatibleSplitError(f"{paths['config.json']} n'est pas une configuration du protocole A "
                                     f"avec rule_level (protocol={config.get('protocol')!r}, "
                                     f"include_rule_level={config.get('include_rule_level')!r})")
    return {
        "dir": exp_a, "config": config,
        "metrics": json.loads(paths["metrics.json"].read_text(encoding="utf-8")),
        "split": load_split_assignment(paths["split_assignment.csv"]),
        "sha256": {n: _file_sha256(p) for n, p in paths.items()},
    }


def expected_parameters(random_state: int) -> dict:
    """Parametres que A et ML-11 doivent partager (constantes du code + graine de A)."""
    return {
        "target": TARGET,
        "classes": list(CLASSES),
        "split.test_size": TEST_SIZE,
        "split.random_state": random_state,
        "cross_validation.n_splits": CV_FOLDS,
        "cross_validation.random_state": random_state,
        "cross_validation.scoring": list(CV_SCORING),
        "smote.k_neighbors": SMOTE_K_NEIGHBORS,
        "smote.sampling_strategy": "auto",
        "smote.random_state": random_state,
        "random_forest.n_estimators": N_ESTIMATORS,
        "random_forest.random_state": random_state,
    }


def _get(cfg: dict, dotted: str):
    cur = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return "<absent>"
        cur = cur[part]
    return cur


def check_parameters(config_a: dict) -> int:
    """Refuse si les parametres enregistres par A different des constantes actuelles."""
    seed = config_a.get("split", {}).get("random_state")
    if not isinstance(seed, int):
        raise IncompatibleSplitError("graine du protocole A introuvable dans config.json (split.random_state)")
    diffs = {k: (_get(config_a, k), v) for k, v in expected_parameters(seed).items() if _get(config_a, k) != v}
    if diffs:
        detail = " ; ".join(f"{k} : A={a!r}, code actuel={b!r}" for k, (a, b) in diffs.items())
        raise IncompatibleSplitError("parametres de results/expA differents du code actuel, ML-11 ne serait "
                                     f"pas « toutes choses egales par ailleurs » : {detail}")
    return seed


# --------------------------------------------------------------------------- decoupage
def rebuild_split(usable: pd.DataFrame, split: pd.DataFrame, *, random_state: int):
    """Reconstruit train et test dans l'ORDRE du fichier ; refuse tout ecart."""
    ids = usable["alert_id"].astype(str)
    if ids.duplicated().any():
        raise IncompatibleSplitError("alert_id en double dans les donnees")
    in_file, in_data = set(split["alert_id"]), set(ids)
    missing, extra = sorted(in_data - in_file), sorted(in_file - in_data)
    if missing or extra:
        raise IncompatibleSplitError(
            f"les alertes du decoupage A ne correspondent pas aux lignes utilisables : "
            f"{len(missing)} alerte(s) des donnees absente(s) du decoupage (ex. {missing[:5]}), "
            f"{len(extra)} alerte(s) du decoupage absente(s) des donnees (ex. {extra[:5]})")
    by_id = usable.set_index(ids)
    train_ids = list(split.loc[split["split"] == "train", "alert_id"])
    test_ids = list(split.loc[split["split"] == "test", "alert_id"])

    # Le decoupage enregistre doit etre celui que la graine produit sur ces donnees.
    ref_train, ref_test = split_protocol_a(usable, random_state=random_state)
    if list(ref_train["alert_id"].astype(str)) != train_ids or list(ref_test["alert_id"].astype(str)) != test_ids:
        raise IncompatibleSplitError(
            "le decoupage enregistre (affectation ou ordre des lignes) differe de celui que la graine "
            f"{random_state} produit sur ces donnees : fichier modifie ou donnees differentes")
    train = by_id.loc[train_ids].reset_index(drop=True)
    test = by_id.loc[test_ids].reset_index(drop=True)
    return train, test


# --------------------------------------------------------------------------- diagnostic
def rule_description_diagnostic(train: pd.DataFrame, test: pd.DataFrame) -> dict:
    """Mesure descriptive (sans entrainement) : rule_description suffit-elle a deduire a1_class ?

    - part des lignes de train dont la description n'est associee qu'a une seule classe en train ;
    - part des lignes de test dont la description, vue en train avec une seule classe, porte
      cette meme classe (un modele n'aurait qu'a memoriser la description).
    """
    desc_tr = train["rule_description"].fillna("<null>")
    classes_per_desc = train.groupby(desc_tr)[TARGET].agg(lambda s: frozenset(s))
    unique_map = {d: next(iter(c)) for d, c in classes_per_desc.items() if len(c) == 1}
    tr_pure = desc_tr.map(lambda d: d in unique_map)
    desc_te = test["rule_description"].fillna("<null>")
    te_match = [unique_map.get(d) == y for d, y in zip(desc_te, test[TARGET])]
    return {
        "train_distinct_descriptions": int(len(classes_per_desc)),
        "train_rows_whose_description_has_one_class": float(tr_pure.mean()) if len(train) else None,
        "test_rows_predictable_by_description_lookup": float(sum(te_match) / len(test)) if len(test) else None,
        "note": "mesure descriptive, sans modele ; proche de 1 = a1_class deductible de rule_description",
    }


def paired_fold_differences(per_fold_a: list[float], per_fold_ml11: list[float]) -> dict:
    """Ecarts ML-11 - A pli par pli (memes plis) : moyenne, minimum, maximum, signe."""
    if len(per_fold_a) != len(per_fold_ml11):
        raise IncompatibleSplitError(f"nombre de plis different : A={len(per_fold_a)}, ML-11={len(per_fold_ml11)}")
    diffs = [b - a for a, b in zip(per_fold_a, per_fold_ml11)]
    return {
        "per_fold": diffs,
        "mean": sum(diffs) / len(diffs), "min": min(diffs), "max": max(diffs),
        "folds_ml11_lower": sum(d < 0 for d in diffs), "folds_equal": sum(d == 0 for d in diffs),
        "folds_ml11_higher": sum(d > 0 for d in diffs), "n_folds": len(diffs),
    }


def _macro_f1(test_metrics: dict) -> float:
    per_class = test_metrics["per_class"]
    return sum(per_class[c]["f1"] for c in CLASSES) / len(CLASSES)


def ablation_markdown(config: dict, metrics: dict, comparison: dict) -> str:
    """Rapport results/ruleLevel_ablation.md (livrable ML-11 du planning)."""
    banner = config["banner"]
    ref = config["reference_protocol_a"]
    lines = []
    if banner:
        lines += [f"> **{banner}**", ""]
    lines += [
        "# ML-11 — Contrôle ciblé de RuleLevel (ablation)",
        "",
        "Protocole A relancé **sans `rule_level`**, avec les mêmes étiquettes `a1_class`, le même "
        "découpage 80/20 (mêmes alertes, même ordre), la même graine et les mêmes paramètres.",
        "",
        "## Provenance",
        "",
        f"- Données : `{config['data_origin']}` ; empreinte des lignes `{config['data_rows_sha256']}`"
        + (f" ; fichier SHA-256 `{config['data_file_sha256']}`" if config.get("data_file_sha256") else ""),
        f"- Protocole A de référence : `{ref['dir']}` (commit `{ref['git_commit']}`), "
        f"même empreinte des lignes vérifiée",
        f"- Commit de ML-11 : `{config['git_commit']}` ; créé le {config['created_at']}",
        f"- Caractéristiques retirées : {', '.join(config['differences_vs_A']['features_removed']) or 'aucune'} ; "
        f"ajoutées : {', '.join(config['differences_vs_A']['features_added']) or 'aucune'}",
        f"- Lignes : train = {metrics['selection']['rows_train']}, test = {metrics['selection']['rows_test']}",
        "",
        "## Validation croisée (10 plis identiques pour A et ML-11)",
        "",
        "| Mesure | A (moyenne) | ML-11 (moyenne) | Écart moyen ML-11 − A | Écart min / max par pli | Plis où ML-11 < A |",
        "|---|---|---|---|---|---|",
    ]
    for m, v in comparison["cv_mean"].items():
        p = comparison["cv_paired_fold_differences"][m]
        lines.append(f"| {m} | {v['A']:.3f} | {v['ML-11']:.3f} | {p['mean']:+.3f} | "
                     f"{p['min']:+.3f} / {p['max']:+.3f} | {p['folds_ml11_lower']}/{p['n_folds']} |")
    ta, tf = comparison["test_accuracy"], comparison["test_f1_macro"]
    lines += [
        "",
        "## Test (20 %, une seule évaluation)",
        "",
        "| Mesure | A | ML-11 |",
        "|---|---|---|",
        f"| Exactitude | {ta['A']:.3f} | {ta['ML-11']:.3f} |",
        f"| F1 macro | {tf['A']:.3f} | {tf['ML-11']:.3f} |",
    ]
    for c, v in comparison["test_f1_per_class"].items():
        lines.append(f"| F1 {c} | {v['A']:.3f} | {v['ML-11']:.3f} |")
    d, lk = metrics["rule_description_a1_class"], metrics["leakage_transparency"]
    pct = lambda x: "n.d." if x is None else f"{x:.1%}"  # noqa: E731
    lines += [
        "",
        "## Diagnostics",
        "",
        f"- Lignes de test dont `rule_description`, vue en entraînement avec une seule classe, porte cette "
        f"même classe : {pct(d['test_rows_predictable_by_description_lookup'])} "
        f"(proche de 100 % : `a1_class` reste déductible sans `rule_level`).",
        f"- Exécutions présentes à la fois en entraînement et en test : {lk['runs_in_both_train_and_test']} "
        f"({lk['test_rows_whose_run_is_also_in_train']} ligne(s) de test).",
        "",
        "## Lecture et limites",
        "",
        "- Seul `rule_level` change : l'écart mesure la dépendance du protocole A envers cette variable, "
        "toutes choses égales par ailleurs, sur ce découpage.",
        "- Ce contrôle ne corrige ni la cible dérivée des règles Wazuh, ni le mélange d'une même exécution "
        "entre entraînement et test : un score élevé sans `rule_level` ne prouve pas une détection indépendante.",
        "- Un seul découpage et 10 plis : un écart moyen de l'ordre de l'écart entre plis n'est pas "
        "concluant. Aucun test statistique n'est appliqué.",
        "- Le résultat ne se généralise pas au protocole B (ML-12, facultatif).",
        "",
    ]
    if banner:
        lines += [f"> **{banner}**", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- execution
def run_ml11(rows: list[dict], *, exp_a: Path, out_dir: Path, data_origin: str,
             data_file: Path | None = None, argv: list[str] | None = None,
             report_path: Path | None = None) -> dict:
    """``report_path`` : rapport Markdown (defaut : <out_dir>/ruleLevel_ablation.md)."""
    artificial = is_artificial(rows)
    guard_artificial_output(out_dir, artificial)
    report_path = report_path or out_dir / "ruleLevel_ablation.md"
    guard_artificial_output(report_path, artificial)
    ref = load_exp_a(exp_a)
    config_a = ref["config"]
    seed = check_parameters(config_a)
    if bool(config_a.get("artificial_data")) != artificial:
        raise IncompatibleSplitError("results/expA et les donnees fournies ne sont pas de meme nature "
                                     f"(A artificiel={config_a.get('artificial_data')}, donnees artificielles={artificial})")

    campaign_types = normalize_campaigns(rows)          # meme normalisation que A avant l'empreinte
    fingerprint = data_fingerprint(rows)
    if fingerprint != config_a.get("data_rows_sha256"):
        raise IncompatibleSplitError(f"empreinte des lignes {fingerprint[:12]}... differente de celle du protocole A "
                                     f"({str(config_a.get('data_rows_sha256'))[:12]}...) : pas le meme jeu de donnees")
    df = pd.DataFrame(rows)
    usable, selection = select_protocol_a(df)            # memes exclusions que A (validation V)
    train, test = rebuild_split(usable, ref["split"], random_state=seed)
    sizes = check_sample_sizes(train[TARGET], random_state=seed)

    fitted = fit_evaluate(train, test, include_rule_level=INCLUDE_RULE_LEVEL, random_state=seed)
    test_metrics = compute_metrics(test[TARGET], fitted["y_pred"], CLASSES)
    feats_a = [n for n in config_a.get("feature_names", [])]
    feats = fitted["feature_names"]
    tr_runs = set(train["run_id"].dropna())

    banner = ARTIFICIAL_BANNER if artificial else None
    metrics = {
        "banner": banner, "ticket": TICKET, "target": TARGET, "include_rule_level": False,
        "selection": {**selection, "rows_train": int(len(train)), "rows_test": int(len(test))},
        "campaign_types": campaign_types, "sample_size_checks": sizes,
        "support_train": {c: int((train[TARGET] == c).sum()) for c in CLASSES},
        "support_train_after_smote": fitted["support_train_after_smote"],
        "cross_validation": {"n_splits": CV_FOLDS, "scope": "80 % d'entrainement (meme decoupage que A)",
                             **fitted["cv_report"]},
        "test": test_metrics,
        "rule_description_a1_class": rule_description_diagnostic(train, test),
        "leakage_transparency": {
            "a1_class_derived_from_rule_level": True, "rule_level_in_features": False,
            "runs_in_both_train_and_test": len(tr_runs & set(test["run_id"].dropna())),
            "test_rows_whose_run_is_also_in_train": int(test["run_id"].isin(tr_runs).sum()),
        },
        "interpretation": INTERPRETATION_NOTE,
    }
    m_a = ref["metrics"]
    comparison = {
        "banner": banner,
        "what_changes": "rule_level retire des caracteristiques ; tout le reste est identique",
        "cv_mean": {m: {"A": m_a["cross_validation"][m]["mean"], "ML-11": fitted["cv_report"][m]["mean"],
                        "ML-11_minus_A": fitted["cv_report"][m]["mean"] - m_a["cross_validation"][m]["mean"]}
                    for m in CV_SCORING},
        # Memes plis pour A et ML-11 (meme ordre, meme graine) : ecarts apparies pli par pli.
        "cv_paired_fold_differences": {m: paired_fold_differences(m_a["cross_validation"][m]["per_fold"],
                                                                  fitted["cv_report"][m]["per_fold"])
                                       for m in CV_SCORING},
        "test_accuracy": {"A": m_a["test"]["accuracy"], "ML-11": test_metrics["accuracy"]},
        "test_f1_macro": {"A": _macro_f1(m_a["test"]), "ML-11": _macro_f1(test_metrics)},
        "test_f1_per_class": {c: {"A": m_a["test"]["per_class"][c]["f1"],
                                  "ML-11": test_metrics["per_class"][c]["f1"]} for c in CLASSES},
        "interpretation": INTERPRETATION_NOTE,
    }
    config = {
        "banner": banner, "ticket": TICKET,
        "description": "protocole A relance sans rule_level : memes etiquettes, meme decoupage 80/20 "
                       "(meme ordre), meme graine, memes parametres",
        "target": TARGET, "include_rule_level": INCLUDE_RULE_LEVEL, "input_columns": fitted["input_columns"],
        "reference_protocol_a": {
            "dir": str(ref["dir"]), "files_sha256": ref["sha256"], "git_commit": config_a.get("git_commit"),
            "data_rows_sha256": config_a.get("data_rows_sha256"),
        },
        "shared_parameters": expected_parameters(seed),
        "differences_vs_A": {
            "include_rule_level": {"A": True, "ML-11": False},
            "features_removed": sorted(set(feats_a) - set(feats)),
            "features_added": sorted(set(feats) - set(feats_a)),
        },
        "model_exported": False,
        "data_origin": data_origin, "data_file": str(data_file) if data_file else None,
        "data_file_sha256": _file_sha256(data_file) if data_file else None,
        "data_rows_sha256": fingerprint, "artificial_data": artificial,
        "git_commit": _git_commit(), "command": argv,
        "versions": {**_versions(), "imbalanced-learn": version("imbalanced-learn")},
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feature_names": feats,
    }

    out_dir.mkdir(parents=True, exist_ok=True)

    def dump(name: str, obj) -> None:
        (out_dir / name).write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")

    dump("config.json", config)
    dump("metrics.json", metrics)
    dump("comparison_with_A.json", comparison)
    pred = pd.DataFrame({"alert_id": test["alert_id"], "run_id": test["run_id"], "a1_class": test[TARGET],
                         "predicted": fitted["y_pred"]})
    for i, c in enumerate(fitted["model"].classes_):
        pred[f"proba_{c}"] = fitted["proba"][:, i].round(6)
    pred.to_csv(out_dir / "predictions_test.csv", index=False)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(ablation_markdown(config, metrics, comparison), encoding="utf-8")
    return {"model": fitted["model"], "metrics": metrics, "config": config, "comparison": comparison,
            "train": train, "test": test, "out_dir": out_dir, "report_path": report_path}


# --------------------------------------------------------------------------- CLI
def _print_report(result: dict) -> None:
    m, cmp_ = result["metrics"], result["comparison"]
    if m["banner"]:
        print("=" * len(m["banner"]) + f"\n{m['banner']}\n" + "=" * len(m["banner"]))
    sel = m["selection"]
    print(f"ML-11 : protocole A sans rule_level ; train={sel['rows_train']} test={sel['rows_test']} "
          f"(decoupage repris de {result['config']['reference_protocol_a']['dir']})")
    print(f"{'mesure (CV 10 plis, moyenne)':<30} {'A':>7} {'ML-11':>7} {'ecart':>7}")
    for k, v in cmp_["cv_mean"].items():
        print(f"{k:<30} {v['A']:>7.3f} {v['ML-11']:>7.3f} {v['ML-11_minus_A']:>+7.3f}")
    print(f"test : exactitude A={cmp_['test_accuracy']['A']:.3f} ML-11={cmp_['test_accuracy']['ML-11']:.3f}")
    d = m["rule_description_a1_class"]
    print(f"diagnostic : {d['test_rows_predictable_by_description_lookup']:.3f} des lignes de test ont une "
          f"description vue en train avec une seule classe, la meme")
    print(f"INTERPRETATION : {INTERPRETATION_NOTE}")
    print(f"resultats : {result['out_dir']} ; rapport : {result['report_path']}")
    if m["banner"]:
        print(m["banner"])


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="ML-11 : protocole A sans rule_level.")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="donnees reelles : meme fichier que le protocole A")
    run.add_argument("--data", type=Path, required=True)
    run.add_argument("--exp-a", type=Path, default=ROOT / "results" / "expA")
    run.add_argument("--out-dir", type=Path, default=ROOT / "results" / "ml11")
    run.add_argument("--report", type=Path, default=ROOT / "results" / "ruleLevel_ablation.md",
                     help="rapport Markdown (livrable ML-11)")
    art = sub.add_parser("artificial", help="donnees ARTIFICIELLES : lance A puis ML-11 dans un dossier temporaire")
    art.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    cmd = ["python", "-m", "ml.ml11", *argv]
    if args.command == "artificial":
        from ml.protocol_a import run_protocol_a  # noqa: PLC0415
        from ml.smoke_data import PROTOCOL_A_DATA_ORIGIN, make_protocol_a_rows  # noqa: PLC0415
        exp_a = args.out_dir / "expA_ARTIFICIEL"
        run_protocol_a(make_protocol_a_rows(), out_dir=exp_a, data_origin=PROTOCOL_A_DATA_ORIGIN)
        result = run_ml11(make_protocol_a_rows(), exp_a=exp_a, out_dir=args.out_dir / "ml11_ARTIFICIEL",
                          data_origin=PROTOCOL_A_DATA_ORIGIN, argv=cmd)
    else:
        rows = load_c3_file(args.data)
        if is_artificial(rows):
            raise SystemExit("le fichier contient des lignes artificielles : utiliser la sous-commande 'artificial'")
        result = run_ml11(rows, exp_a=args.exp_a, out_dir=args.out_dir, data_origin=f"fichier {args.data}",
                          data_file=args.data, argv=cmd, report_path=args.report)
    _print_report(result)
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
