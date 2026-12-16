"""ML-09 : evaluation finale des protocoles A et B sur la campagne de validation V.

Definition (planning final, fiche S3-E3) : « Evaluation finale des protocoles A et B sur la
campagne V ; tableau face au tableau 5 de A1 (non directement comparable) ». Livrable :
``results/final_ml.md`` ; chaque metrique est rattachee a un fichier de resultats.

Commandes (depuis la racine du depot) :

    # Donnees REELLES, apres protocol_b run et/ou protocol_a run sur le MEME fichier
    .venv/Scripts/python.exe -m ml.ml09 run --data data/dataset_v1.parquet \
        [--validation data/dataset_v1_V.parquet]      # si V est livree dans un fichier separe

    # Donnees ARTIFICIELLES (verification du code), sorties temporaires
    .venv/Scripts/python.exe -m ml.ml09 artificial --out-dir <dossier temporaire>

Regles :
- V = lignes ``campaign == 99`` ET ``split == validation`` (meme fonction que A et B ;
  ambiguite = arret). V n'a servi a ajuster ni a choisir aucun modele ; elle n'est lue
  qu'ici, en prediction.
- A et B sont evalues **independamment** : l'absence ou le refus de l'un n'empeche pas
  l'evaluation de l'autre.
- Provenance verifiee avant toute prediction : meme empreinte des lignes que A et B,
  parametres de A identiques au code, empreinte du modele B = metadonnees (et SHA256SUMS
  s'il existe), meme version de scikit-learn.
- A n'exporte pas de modele : il est reajuste sur EXACTEMENT les memes 80 % (meme ordre,
  meme graine). La reproduction est prouvee (scores de CV et predictions de test egaux a
  results/expA), sinon A est refuse.
- B : modele rf_v1 charge tel quel ; ses predictions sur le test de results/expB sont
  recalculees et doivent etre identiques.
- A (cible a1_class, 3 classes, avec rule_level) et B (cible label_gt, 2 classes, sans
  rule_level) ne resolvent PAS le meme probleme : leurs metriques sont presentees dans
  des tableaux separes et ne sont jamais soustraites l'une de l'autre.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml.features import INPUT_COLUMNS, RULE_LEVEL_COLUMN
from ml.ml11 import IncompatibleSplitError, check_parameters, load_exp_a, rebuild_split
from ml.protocol_a import CLASSES as A_CLASSES
from ml.protocol_a import TARGET as A_TARGET
from ml.protocol_a import fit_evaluate, select_protocol_a
from ml.protocol_b import CLASSES as B_CLASSES
from ml.protocol_b import TARGET as B_TARGET
from ml.protocol_b import (
    _git_commit,
    guard_artificial_output,
    is_artificial,
    load_c3_file,
    normalize_campaigns,
    reserve_validation,
)
from ml.train import _file_sha256, _versions, check_c3_rows, compute_metrics, data_fingerprint, predict_label_and_proba

ROOT = Path(__file__).resolve().parent.parent
TICKET = "ML-09"
ARTIFICIAL_BANNER = (
    "DONNÉES ARTIFICIELLES — VÉRIFICATION DU CODE DE ML-09 — "
    "AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES"
)
# Article A1 (Chamkar et al., J. Cybersecur. Priv. 2025, 5, 34), tableau 5, Random Forest.
# Moyenne (macro ou ponderee) non indiquee dans l'article (DOC-04, § 3.13).
A1_TABLE5_RF = {"accuracy": 0.972, "precision": 0.982, "recall": 0.975, "f1": 0.978}
CV_TOLERANCE = 1e-12

EVALUATED, NOT_EVALUATED, REFUSED = "évalué", "non évalué", "refusé"


class ProvenanceError(ValueError):
    """Les resultats d'un protocole ne correspondent pas aux donnees ou au modele fournis."""


# --------------------------------------------------------------------------- metriques
def summarize(metrics: dict) -> dict:
    """Moyennes macro et ponderee a partir des metriques par classe de compute_metrics."""
    pc, order = metrics["per_class"], metrics["class_order"]
    support = np.array([pc[c]["support_test"] for c in order], dtype=float)
    out = {"accuracy": metrics["accuracy"], "n": int(support.sum())}
    for m in ("precision", "recall", "f1"):
        vals = np.array([pc[c][m] for c in order])
        out[f"{m}_macro"] = float(vals.mean())
        out[f"{m}_weighted"] = float((vals * support).sum() / support.sum()) if support.sum() else None
    out["classes_absent_from_evaluation"] = [c for c in order if pc[c]["support_test"] == 0]
    return out


# --------------------------------------------------------------------------- campagne V
def extract_validation(df: pd.DataFrame, v_df: pd.DataFrame | None) -> tuple[pd.DataFrame, dict]:
    """Lignes de V (campagne 99 + split=validation) du fichier principal et du fichier V."""
    reserved, _ = reserve_validation(df)                   # ambiguite -> ValidationReservationAmbiguity
    parts = [df[reserved]]
    report = {"rows_in_main_file": int(reserved.sum()), "rows_in_separate_file": 0}
    if v_df is not None:
        v_reserved, _ = reserve_validation(v_df)
        if not v_reserved.all():
            raise ProvenanceError(f"fichier V : {int((~v_reserved).sum())} ligne(s) hors campagne 99 / "
                                  f"split=validation ; il ne doit contenir que V")
        non_v = df[~reserved]
        common_alerts = set(v_df["alert_id"].astype(str)) & set(non_v["alert_id"].astype(str))
        if common_alerts:
            raise ProvenanceError(f"{len(common_alerts)} alert_id de V aussi presents hors V dans le fichier "
                                  f"principal (ex. {sorted(common_alerts)[:3]})")
        parts.append(v_df)
        report["rows_in_separate_file"] = int(len(v_df))
    v = pd.concat(parts, ignore_index=True)
    dup = v["alert_id"][v["alert_id"].duplicated()]
    if len(dup):
        raise ProvenanceError(f"alert_id en double dans V (ex. {sorted(set(dup))[:3]})")
    shared_runs = set(v["run_id"].dropna()) & set(df.loc[~reserved, "run_id"].dropna())
    if shared_runs:
        raise ProvenanceError(f"execution(s) de V aussi presentes dans les campagnes d'apprentissage : "
                              f"{sorted(shared_runs)[:5]}")
    report.update({
        "rows": int(len(v)),
        "by_a1_class": {c: int((v[A_TARGET] == c).sum()) for c in A_CLASSES},
        "by_label_gt": {str(k): int(n) for k, n in v[B_TARGET].value_counts().sort_index().items()},
        "runs": sorted(str(r) for r in v["run_id"].dropna().unique()),
    })
    return v.reset_index(drop=True), report


# --------------------------------------------------------------------------- protocole A
def evaluate_a(df: pd.DataFrame, v: pd.DataFrame, *, exp_a: Path, fingerprint: str, artificial: bool) -> dict:
    """Reajuste A sur les memes 80 %, prouve la reproduction, predit V."""
    try:
        ref = load_exp_a(exp_a)
    except IncompatibleSplitError as exc:
        return {"status": NOT_EVALUATED, "reason": str(exc)}
    try:
        cfg = ref["config"]
        if bool(cfg.get("artificial_data")) != artificial:
            raise ProvenanceError("results/expA et les donnees ne sont pas de meme nature (artificielle / reelle)")
        if cfg.get("data_rows_sha256") != fingerprint:
            raise ProvenanceError(f"empreinte des lignes differente de results/expA "
                                  f"({str(cfg.get('data_rows_sha256'))[:12]}... ≠ {fingerprint[:12]}...)")
        seed = check_parameters(cfg)
        usable, _ = select_protocol_a(df)
        train, test = rebuild_split(usable, ref["split"], random_state=seed)
        fitted = fit_evaluate(train, v, include_rule_level=True, random_state=seed)

        # Preuve de reproduction : memes scores de CV pli par pli, memes predictions de test.
        cv_ref = ref["metrics"]["cross_validation"]
        for m, rep in fitted["cv_report"].items():
            if not np.allclose(rep["per_fold"], cv_ref[m]["per_fold"], rtol=0, atol=CV_TOLERANCE):
                raise ProvenanceError(f"le reajustement de A ne reproduit pas results/expA (CV {m}) : "
                                      f"versions des paquets ou donnees differentes")
        x_cols = fitted["input_columns"]
        pred_ref = pd.read_csv(exp_a / "predictions_test.csv", dtype={"alert_id": str})
        test_pred = fitted["model"].predict(test[x_cols])
        if list(pred_ref["alert_id"]) != list(test["alert_id"].astype(str)) or \
                list(pred_ref["predicted"]) != list(test_pred):
            raise ProvenanceError("le reajustement de A ne redonne pas les predictions de test de results/expA")
    except (ProvenanceError, IncompatibleSplitError) as exc:
        return {"status": REFUSED, "reason": str(exc)}

    metrics = compute_metrics(v[A_TARGET], fitted["y_pred"], A_CLASSES)
    pred = pd.DataFrame({"alert_id": v["alert_id"], "run_id": v["run_id"], "a1_class": v[A_TARGET],
                         "predicted": fitted["y_pred"]})
    for i, c in enumerate(fitted["model"].classes_):
        pred[f"proba_{c}"] = fitted["proba"][:, i].round(6)
    return {
        "status": EVALUATED, "target": A_TARGET, "classes": list(A_CLASSES), "include_rule_level": True,
        "rows_evaluated": int(len(v)), "rows_excluded": {},
        "reproduction_check": "CV pli par pli et predictions de test identiques a results/expA",
        "reference": {"dir": str(exp_a), "files_sha256": ref["sha256"], "git_commit": cfg.get("git_commit")},
        "internal_results": {"cv_f1_macro_mean": cv_ref["f1_macro"]["mean"],
                             "cv_f1_macro_std": cv_ref["f1_macro"]["std"],
                             "test": summarize(ref["metrics"]["test"])},
        "validation": metrics, "validation_summary": summarize(metrics), "predictions": pred,
    }


# --------------------------------------------------------------------------- protocole B
def _check_sums(model: Path) -> str:
    sums = model.with_name(model.stem + ".SHA256SUMS")
    if not sums.exists():
        return "SHA256SUMS absent (non bloquant ici ; exige par ml.check_delivery)"
    expected = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(maxsplit=1)
            expected[name.lstrip("*").strip()] = digest
    for name, digest in expected.items():
        f = model.parent / name
        if not f.exists() or _file_sha256(f) != digest:
            raise ProvenanceError(f"{sums.name} : empreinte de {name} differente ou fichier absent")
    return f"SHA256SUMS verifie ({len(expected)} fichier(s))"


def evaluate_b(df: pd.DataFrame, v: pd.DataFrame, *, exp_b: Path, model: Path, fingerprint: str,
               artificial: bool) -> dict:
    """Charge rf_v1 tel quel, verifie sa provenance, predit les lignes etiquetees de V."""
    meta_path = model.with_name(model.stem + ".metadata.json")
    missing = [str(p) for p in (exp_b / "config.json", exp_b / "predictions_test.csv", model, meta_path)
               if not p.exists()]
    if missing:
        return {"status": NOT_EVALUATED, "reason": f"fichier(s) absent(s) : {missing} ; lancer d'abord "
                                                  f"`python -m ml.protocol_b run`"}
    try:
        cfg = json.loads((exp_b / "config.json").read_text(encoding="utf-8"))
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if cfg.get("protocol") != "B" or meta.get("protocol") != "B" or meta.get("include_rule_level") is not False:
            raise ProvenanceError("results/expB ou les metadonnees ne decrivent pas le protocole B sans rule_level")
        if bool(cfg.get("artificial_data")) != artificial or bool(meta.get("artificial_data")) != artificial:
            raise ProvenanceError("results/expB, le modele et les donnees ne sont pas de meme nature")
        if not (cfg.get("data_rows_sha256") == meta.get("data_rows_sha256") == fingerprint):
            raise ProvenanceError("empreinte des lignes differente entre les donnees, results/expB et le modele")
        if _file_sha256(model) != meta.get("model_sha256"):
            raise ProvenanceError(f"SHA-256 de {model.name} differente de celle des metadonnees")
        sums_status = _check_sums(model)
        sk_meta, sk_now = meta.get("versions", {}).get("scikit-learn"), _versions()["scikit-learn"]
        if sk_meta != sk_now:
            raise ProvenanceError(f"scikit-learn {sk_now} installe, modele entraine avec {sk_meta}")
        clf = joblib.load(model)
        x_cols = list(meta["inference_input_columns"])
        if RULE_LEVEL_COLUMN in x_cols or x_cols != list(INPUT_COLUMNS):
            raise ProvenanceError(f"colonnes d'entree inattendues pour B : {x_cols}")

        # Le modele doit redonner les predictions de test de results/expB.
        pred_ref = pd.read_csv(exp_b / "predictions_test.csv", dtype={"alert_id": str})
        by_id = df.set_index(df["alert_id"].astype(str))
        missing_ids = sorted(set(pred_ref["alert_id"]) - set(by_id.index))
        if missing_ids:
            raise ProvenanceError(f"{len(missing_ids)} alerte(s) du test de results/expB absentes des donnees")
        relabel, _ = predict_label_and_proba(clf, by_id.loc[list(pred_ref["alert_id"]), x_cols])
        if list(relabel) != list(pred_ref["rf_label"]):
            raise ProvenanceError("le modele ne redonne pas les predictions de test de results/expB")
    except (ProvenanceError, KeyError, ValueError) as exc:
        return {"status": REFUSED, "reason": str(exc)}

    labeled = v[v[B_TARGET].isin(B_CLASSES)].reset_index(drop=True)
    excluded = {str(k): int(n) for k, n in v.loc[~v[B_TARGET].isin(B_CLASSES), B_TARGET].value_counts().items()}
    if labeled.empty:
        return {"status": NOT_EVALUATED, "reason": "aucune ligne etiquetee attack/benign dans V",
                "rows_excluded": excluded}
    y_pred, y_proba = predict_label_and_proba(clf, labeled[x_cols])
    metrics = compute_metrics(labeled[B_TARGET], y_pred, B_CLASSES)
    pred = pd.DataFrame({"alert_id": labeled["alert_id"], "run_id": labeled["run_id"],
                         "label_gt": labeled[B_TARGET], "rf_label": y_pred, "rf_proba": np.round(y_proba, 6)})
    exp_metrics = json.loads((exp_b / "metrics.json").read_text(encoding="utf-8")) \
        if (exp_b / "metrics.json").exists() else None
    return {
        "status": EVALUATED, "target": B_TARGET, "classes": list(B_CLASSES), "include_rule_level": False,
        "rows_evaluated": int(len(labeled)), "rows_excluded": excluded,
        "reproduction_check": "predictions de test de results/expB recalculees et identiques ; " + sums_status,
        "reference": {"dir": str(exp_b), "model": str(model), "model_sha256": meta["model_sha256"],
                      "model_version": meta.get("model_version"), "git_commit": cfg.get("git_commit")},
        "internal_results": {"test": summarize(exp_metrics)} if exp_metrics else {},
        "validation": metrics, "validation_summary": summarize(metrics), "predictions": pred,
    }


# --------------------------------------------------------------------------- rapport
def _fmt(x) -> str:
    return "n.d." if x is None else f"{x:.3f}"


def _protocol_section(title: str, res: dict, pred_file: str) -> list[str]:
    lines = [f"## {title}", ""]
    if res["status"] != EVALUATED:
        lines += [f"**{res['status'].upper()}** : {res['reason']}", "",
                  "Aucune métrique n'est rapportée pour ce protocole.", ""]
        return lines
    s, v = res["validation_summary"], res["validation"]
    lines += [
        f"- Cible `{res['target']}` ({', '.join(res['classes'])}) ; `rule_level` en entrée : "
        f"{'oui' if res['include_rule_level'] else 'non'}",
        f"- Lignes de V évaluées : {res['rows_evaluated']}"
        + (f" ; exclues : {res['rows_excluded']}" if res["rows_excluded"] else ""),
        f"- Provenance : {res['reproduction_check']}",
        f"- Prédictions : `{pred_file}`",
        "",
        "| Classe | Précision | Rappel | F1 | Support V |",
        "|---|---|---|---|---|",
    ]
    for c in v["class_order"]:
        pc = v["per_class"][c]
        lines.append(f"| {c} | {_fmt(pc['precision'])} | {_fmt(pc['recall'])} | {_fmt(pc['f1'])} | {pc['support_test']} |")
    lines += [
        f"| **macro** | {_fmt(s['precision_macro'])} | {_fmt(s['recall_macro'])} | {_fmt(s['f1_macro'])} | {s['n']} |",
        f"| pondérée | {_fmt(s['precision_weighted'])} | {_fmt(s['recall_weighted'])} | {_fmt(s['f1_weighted'])} | {s['n']} |",
        "",
        f"Exactitude sur V : {_fmt(s['accuracy'])}. Matrice de confusion (réel × prédit, ordre "
        f"{v['class_order']}) : `{v['confusion_matrix']['values']}`.",
    ]
    if s["classes_absent_from_evaluation"]:
        lines.append(f"**Classes absentes de V : {s['classes_absent_from_evaluation']}** : leurs précision, "
                     f"rappel et F1 valent 0 par convention (`zero_division=0`) et tirent la moyenne macro "
                     f"vers le bas ; ils ne mesurent rien.")
    lines.append("")
    return lines


def final_markdown(report: dict) -> str:
    banner, v = report["banner"], report["validation_set"]
    a, b = report["protocols"]["A"], report["protocols"]["B"]
    lines = [f"> **{banner}**", ""] if banner else []
    lines += [
        "# ML-09 — Évaluation finale sur la campagne de validation V",
        "",
        f"Créé le {report['created_at']} ; commit `{report['git_commit']}` ; commande `{' '.join(report['command'] or [])}`.",
        "",
        "## Données et campagne V",
        "",
        f"- Fichier principal : `{report['data']['file']}` (SHA-256 `{report['data']['file_sha256'] or 'n.d.'}`) ; "
        f"empreinte des lignes `{report['data']['rows_sha256']}`",
    ]
    if report["data"].get("validation_file"):
        lines.append(f"- Fichier V séparé : `{report['data']['validation_file']}` "
                     f"(SHA-256 `{report['data']['validation_file_sha256']}`)")
    if v["rows"] == 0:
        lines += ["", "**CAMPAGNE V INDISPONIBLE** : aucune ligne `campaign = 99` / `split = validation`. "
                  "L'évaluation finale n'est pas réalisable ; aucune métrique n'est rapportée.", ""]
    else:
        lines += [
            f"- V : {v['rows']} ligne(s) ({v['rows_in_main_file']} dans le fichier principal, "
            f"{v['rows_in_separate_file']} dans le fichier séparé) ; exécutions {v['runs']}",
            f"- Par `a1_class` : {v['by_a1_class']} ; par `label_gt` : {v['by_label_gt']}",
            "- V n'a servi à ajuster ni à choisir aucun modèle : elle est lue ici pour la première fois, "
            "en prédiction. Ses alertes et ses exécutions sont absentes des campagnes d'apprentissage (vérifié).",
            "",
        ]
    out = report["out_dir_display"]
    lines += _protocol_section("Protocole A (reproduction de A1) sur V", a, f"{out}/predictions_V_A.csv")
    lines += _protocol_section("Protocole B (adapté au laboratoire) sur V", b, f"{out}/predictions_V_B.csv")
    lines += [
        "## Face au tableau 5 de A1 — NON DIRECTEMENT COMPARABLE",
        "",
        "Les trois lignes ne mesurent pas la même chose : jeux de données, cibles, nombre de classes, "
        "variables et jeu d'évaluation diffèrent (DOC-04, § 3.13). A1 n'indique pas si ses moyennes sont "
        "macro ou pondérées : nos deux moyennes sont données.",
        "",
        "| Ligne | Cible (classes) | Évaluation | Exactitude | Précision | Rappel | F1 |",
        "|---|---|---|---|---|---|---|",
        f"| A1, Random Forest (tableau 5) | niveau de menace (3) | 20 % de leurs données | "
        f"{A1_TABLE5_RF['accuracy']:.3f} | {A1_TABLE5_RF['precision']:.3f} | {A1_TABLE5_RF['recall']:.3f} | "
        f"{A1_TABLE5_RF['f1']:.3f} |",
    ]
    for name, res, target in (("Protocole A", a, "a1_class (3)"), ("Protocole B", b, "label_gt (2)")):
        if res["status"] == EVALUATED:
            s = res["validation_summary"]
            lines.append(f"| {name} | {target} | campagne V | {_fmt(s['accuracy'])} | "
                         f"{_fmt(s['precision_macro'])} / {_fmt(s['precision_weighted'])} | "
                         f"{_fmt(s['recall_macro'])} / {_fmt(s['recall_weighted'])} | "
                         f"{_fmt(s['f1_macro'])} / {_fmt(s['f1_weighted'])} |")
        else:
            lines.append(f"| {name} | {target} | campagne V | {res['status']} | — | — | — |")
    lines += [
        "",
        "Pour A et B : macro / pondérée. A et B ne sont pas comparés entre eux : ils n'ont ni la même cible, "
        "ni les mêmes classes, ni les mêmes variables.",
        "",
        "## Lecture et limites",
        "",
        "- A : `a1_class` est dérivée de `rule_level`, aussi en entrée ; un score élevé ne prouve pas une "
        "détection indépendante (voir ML-11, `results/ruleLevel_ablation.md`).",
        "- B : étiquettes issues de la vérité terrain C2 ; les lignes `unlabeled` de V sont exclues, jamais "
        "converties en `benign`.",
        "- V est une seule campagne : pas d'intervalle de confiance ; une classe peu représentée donne des "
        "métriques instables.",
        "- L'écart entre A et B compare deux protocoles ; il n'isole ni l'effet de `rule_level` ni celui de "
        "la fuite de données.",
        "",
        "## Fichiers de résultats",
        "",
        f"- `{out}/final_ml.json` : toutes les métriques, empreintes et statuts de ce rapport.",
    ]
    for name, res in (("A", a), ("B", b)):
        if res["status"] == EVALUATED:
            lines.append(f"- Protocole {name} : référence `{res['reference']['dir']}` "
                         f"(commit `{res['reference'].get('git_commit')}`).")
    lines.append("")
    if banner:
        lines += [f"> **{banner}**", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- execution
def _display(path: Path) -> str:
    """Chemin relatif a la racine du depot si possible (rapport lisible sur une autre machine)."""
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def run_ml09(rows: list[dict], *, exp_a: Path, exp_b: Path, model: Path, out_dir: Path,
             report_path: Path | None = None, validation_rows: list[dict] | None = None,
             data_file: Path | None = None, validation_file: Path | None = None,
             argv: list[str] | None = None) -> dict:
    artificial = is_artificial(rows) or (validation_rows is not None and is_artificial(validation_rows))
    report_path = report_path or out_dir / "final_ml.md"
    guard_artificial_output(out_dir, artificial)
    guard_artificial_output(report_path, artificial)

    normalize_campaigns(rows)                   # meme normalisation que A et B avant l'empreinte
    check_c3_rows(rows)
    fingerprint = data_fingerprint(rows)
    df = pd.DataFrame(rows)
    v_df = None
    if validation_rows is not None:
        normalize_campaigns(validation_rows)
        check_c3_rows(validation_rows)
        v_df = pd.DataFrame(validation_rows)
    v, v_report = extract_validation(df, v_df)

    if v.empty:
        reason = "campagne V indisponible"
        res_a = {"status": NOT_EVALUATED, "reason": reason}
        res_b = {"status": NOT_EVALUATED, "reason": reason}
    else:
        res_a = evaluate_a(df, v, exp_a=exp_a, fingerprint=fingerprint, artificial=artificial)
        res_b = evaluate_b(df, v, exp_b=exp_b, model=model, fingerprint=fingerprint, artificial=artificial)

    report = {
        "banner": ARTIFICIAL_BANNER if artificial else None, "ticket": TICKET,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_commit": _git_commit(), "command": argv, "versions": _versions(),
        "data": {"file": str(data_file) if data_file else "(lignes fournies en memoire)",
                 "file_sha256": _file_sha256(data_file) if data_file else None,
                 "rows_sha256": fingerprint,
                 "validation_file": str(validation_file) if validation_file else None,
                 "validation_file_sha256": _file_sha256(validation_file) if validation_file else None},
        "validation_set": v_report, "artificial_data": artificial,
        "protocols": {"A": res_a, "B": res_b},
        "a1_table5_rf": A1_TABLE5_RF,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    for name, res in (("A", res_a), ("B", res_b)):
        if res["status"] == EVALUATED:
            res["predictions"].to_csv(out_dir / f"predictions_V_{name}.csv", index=False)
    serializable = json.loads(json.dumps(
        {**report, "protocols": {k: {kk: vv for kk, vv in r.items() if kk != "predictions"}
                                 for k, r in report["protocols"].items()}}, default=str))
    (out_dir / "final_ml.json").write_text(json.dumps(serializable, indent=2, ensure_ascii=False), encoding="utf-8")
    report["out_dir_display"] = _display(out_dir)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(final_markdown(report), encoding="utf-8")
    report["report_path"], report["out_dir"] = report_path, out_dir
    return report


def exit_code(report: dict) -> int:
    """0 : au moins un protocole evalue, aucun refus ; 1 : un refus de provenance ; 2 : rien d'evalue."""
    statuses = [r["status"] for r in report["protocols"].values()]
    if REFUSED in statuses:
        return 1
    return 0 if EVALUATED in statuses else 2


# --------------------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="ML-09 : evaluation finale de A et B sur la campagne V.")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="donnees reelles : meme fichier que les protocoles A et B")
    run.add_argument("--data", type=Path, required=True)
    run.add_argument("--validation", type=Path, help="fichier C3 de la campagne V, s'il est livre a part")
    run.add_argument("--exp-a", type=Path, default=ROOT / "results" / "expA")
    run.add_argument("--exp-b", type=Path, default=ROOT / "results" / "expB")
    run.add_argument("--model", type=Path, default=ROOT / "models" / "rf_v1.joblib")
    run.add_argument("--out-dir", type=Path, default=ROOT / "results" / "ml09")
    run.add_argument("--report", type=Path, default=ROOT / "results" / "final_ml.md")
    art = sub.add_parser("artificial", help="donnees ARTIFICIELLES : A, B puis ML-09 dans un dossier temporaire")
    art.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    cmd = ["python", "-m", "ml.ml09", *argv]

    if args.command == "artificial":
        from ml.protocol_a import run_protocol_a  # noqa: PLC0415
        from ml.protocol_b import run_protocol_b  # noqa: PLC0415
        from ml.smoke_data import PROTOCOL_A_DATA_ORIGIN, make_protocol_a_rows  # noqa: PLC0415
        base = args.out_dir
        run_protocol_a(make_protocol_a_rows(), out_dir=base / "expA_ARTIFICIEL", data_origin=PROTOCOL_A_DATA_ORIGIN)
        model = base / "rf_b_ARTIFICIEL.joblib"
        run_protocol_b(make_protocol_a_rows(), out_dir=base / "expB_ARTIFICIEL", model_path=model,
                       data_origin=PROTOCOL_A_DATA_ORIGIN)
        report = run_ml09(make_protocol_a_rows(), exp_a=base / "expA_ARTIFICIEL", exp_b=base / "expB_ARTIFICIEL",
                          model=model, out_dir=base / "ml09_ARTIFICIEL", argv=cmd)
    else:
        rows = load_c3_file(args.data)
        v_rows = load_c3_file(args.validation) if args.validation else None
        if is_artificial(rows) or (v_rows is not None and is_artificial(v_rows)):
            raise SystemExit("le fichier contient des lignes artificielles : utiliser la sous-commande 'artificial'")
        report = run_ml09(rows, exp_a=args.exp_a, exp_b=args.exp_b, model=args.model, out_dir=args.out_dir,
                          report_path=args.report, validation_rows=v_rows, data_file=args.data,
                          validation_file=args.validation, argv=cmd)
    if report["banner"]:
        print(report["banner"])
    print(f"V : {report['validation_set'].get('rows', 0)} ligne(s)")
    for name, res in report["protocols"].items():
        detail = res.get("reason") or (f"F1 macro sur V = {res['validation_summary']['f1_macro']:.3f} "
                                       f"({res['rows_evaluated']} lignes)")
        print(f"protocole {name} : {res['status']} — {detail}")
    print(f"rapport : {report['report_path']}")
    return exit_code(report)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
