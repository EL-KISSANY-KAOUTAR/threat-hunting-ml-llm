"""ML-07 - Methodes non supervisees : DBSCAN, K-means, Isolation Forest.

But : reperer des alertes INHABITUELLES sans utiliser d'etiquette, puis mesurer,
seulement apres coup, le recouvrement de ces anomalies avec la verite terrain
malveillante (label_gt = attack).

Entree (une des deux) :
  --c3 FICHIER      jeu C3 de Sara : .parquet, .csv ou .jsonl (ex. data/dataset_v0.parquet)
  --c1 FICHIER/DIR  alertes Wazuh brutes (fixtures ou export de l'indexeur), converties
                    en lignes C3 par la meme fonction que le service ML (ml/worker.py)

Caracteristiques : le pipeline ML-01 de E3 (ml/features.py), les memes que le Random
Forest, avec include_rule_level=False (pas de RuleLevel, comme le protocole B). Les
colonnes de verite terrain (label_gt, run_id, campaign...) ne sont JAMAIS utilisees
pour regrouper : seulement pour le recouvrement final.

Mise a l'echelle : MaxAbsScaler (chaque colonne ramenee entre -1 et 1, compatible avec
les matrices creuses du TF-IDF). Sans elle, l'heure (0-23) ecraserait les colonnes 0/1
et eps = 0,3 n'aurait pas de sens. CHOIX A VALIDER avec E3.

Parametres (backlog ML-07) :
  DBSCAN           eps = 0,3 ; min_samples = 3 ; distance euclidienne
  K-means          k choisi par le score silhouette (k = 2 .. 10) ; graine 42 ; n_init = 10
  Isolation Forest contamination = 0,01 ; 100 arbres ; graine 42

Sorties (results/unsupervised/ par defaut) :
  assignments.csv  une ligne par alerte : cluster DBSCAN, bruit, cluster K-means, anomalie IF
  summary.json     parametres, donnees (empreinte SHA-256), versions, silhouette, recouvrements
  summary.md       resume lisible pour le rapport (DOC-05)

Rappel : un point de bruit DBSCAN est une alerte RARE, pas une preuve d'attaque.

Exemple :
  python ml/unsupervised.py --c3 data/dataset_v0.parquet
  python ml/unsupervised.py --c1 fixtures/c1_alerts --out results/unsupervised_fixtures
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PARAMS = {
    "features": "ml.features.build_feature_pipeline(include_rule_level=False)",
    "scaler": "MaxAbsScaler",
    "dbscan": {"eps": 0.3, "min_samples": 3, "metric": "euclidean"},
    "kmeans": {"k_min": 2, "k_max": 10, "selection": "silhouette", "n_init": 10, "random_state": 42},
    "isolation_forest": {"contamination": 0.01, "n_estimators": 100, "random_state": 42},
}
ATTACK = "attack"
ID_COLUMNS = ["alert_id", "timestamp", "agent_name", "rule_description", "label_gt", "run_id", "campaign"]


# --- Chargement des donnees --------------------------------------------------------

def sha256_of(path: Path) -> str:
    if path.is_dir():
        h = hashlib.sha256()
        for p in sorted(path.rglob("*.json")):
            h.update(p.read_bytes())
        return h.hexdigest()
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_c3(path: Path):
    import pandas as pd

    suffix = path.suffix.lower()
    if suffix == ".parquet":
        df = pd.read_parquet(path)  # demande pyarrow (26.0.1 dans l'equipe)
        # pyarrow rend les colonnes liste sous forme de tableaux numpy : on les remet en vraies listes,
        # comme le demande ml/features.py.
        for col in ("rule_groups", "mitre_ids"):
            if col in df.columns:
                df[col] = df[col].apply(lambda v: [] if v is None else [str(x) for x in v])
    elif suffix == ".csv":
        df = pd.read_csv(path)
        if "rule_groups" in df.columns:  # dans un CSV, les listes sont ecrites en texte JSON
            df["rule_groups"] = df["rule_groups"].apply(_as_list)
    elif suffix in (".jsonl", ".json"):
        df = pd.read_json(path, lines=suffix == ".jsonl")
    else:
        raise ValueError(f"format non pris en charge : {suffix} (parquet, csv, jsonl)")
    if "label_gt" not in df.columns:
        df["label_gt"] = "unlabeled"
    return df


def _as_list(value):
    if isinstance(value, list):
        return value
    if value is None or (isinstance(value, float) and value != value):
        return []
    text = str(value).strip()
    if text.startswith("["):
        return [str(v) for v in json.loads(text)]
    raise ValueError("rule_groups doit etre une liste (texte JSON dans un CSV)")


def load_c1(path: Path):
    """Alertes brutes -> lignes C3 avec la conversion du service ML (fonction commune de Sara)."""
    import pandas as pd

    import importlib.util

    spec = importlib.util.spec_from_file_location("worker", ROOT / "ml" / "worker.py")
    worker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    # INT-04 : fonction commune C1 -> C3 ; version plus ancienne du worker : conversion provisoire
    convert = getattr(worker, "C1_TO_C3", None) or worker.c1_to_model_input
    rows, skipped = [], 0
    for _, alert in worker.read_fixtures(path, include_invalid=False):
        try:
            row = dict(convert(alert))
        except ValueError:
            skipped += 1
            continue
        row.setdefault("alert_id", str(alert.get("id")))
        row.setdefault("agent_name", worker.get(alert, "agent.name"))
        row.setdefault("label_gt", "unlabeled")  # pas de verite terrain pour des alertes brutes
        rows.append(row)
    if skipped:
        print(f"{skipped} alerte(s) ignoree(s) : champs C1 obligatoires absents")
    return pd.DataFrame(rows)


# --- Methodes ----------------------------------------------------------------------

def build_matrix(df):
    """Caracteristiques ML-01 sans RuleLevel, puis mise a l'echelle. N'utilise aucune etiquette."""
    from sklearn.preprocessing import MaxAbsScaler

    from ml.features import build_feature_pipeline

    pipe = build_feature_pipeline(include_rule_level=False)
    X = pipe.fit_transform(df.drop(columns=[c for c in ("label_gt", "run_id", "campaign") if c in df]))
    return MaxAbsScaler().fit_transform(X)


def run_dbscan(X):
    from sklearn.cluster import DBSCAN

    p = PARAMS["dbscan"]
    labels = DBSCAN(eps=p["eps"], min_samples=p["min_samples"], metric=p["metric"]).fit_predict(X)
    return labels  # -1 = bruit


EPS_GRID = [0.1, 0.2, 0.3, 0.5, 0.75, 1.0, 1.5, 2.0]


def eps_sensitivity(X, labels) -> dict:
    """Verifie si eps = 0,3 a du sens APRES la mise a l'echelle (demande de E3).

    1) Distance de chaque alerte a son k-ieme plus proche voisin (k = min_samples, l'alerte
       elle-meme comprise, comme le compte DBSCAN). DBSCAN met une alerte dans un groupe
       seulement si cette distance est <= eps : les centiles montrent donc quelle part des
       alertes peut etre "coeur" d'un groupe pour un eps donne (methode du graphe k-distance).
    2) DBSCAN relance pour plusieurs eps (EPS_GRID), memes min_samples : nombre de groupes,
       de points de bruit et d'attaques en bruit. Si le resultat change peu autour de 0,3,
       le reglage est stable ; s'il change beaucoup, le choix de eps pese sur la conclusion.
    Les etiquettes ne servent qu'a compter les attaques en bruit, jamais a choisir eps.
    """
    import numpy as np
    from sklearn.cluster import DBSCAN
    from sklearn.neighbors import NearestNeighbors

    p = PARAMS["dbscan"]
    k = min(p["min_samples"], X.shape[0])
    dist, _ = NearestNeighbors(n_neighbors=k).fit(X).kneighbors(X)
    kdist = np.sort(dist[:, -1])
    centiles = {f"p{q}": round(float(np.percentile(kdist, q)), 4) for q in (10, 25, 50, 75, 90)}
    share_core = round(float((kdist <= p["eps"]).mean()), 4)

    grid = []
    for eps in EPS_GRID:
        db = DBSCAN(eps=eps, min_samples=p["min_samples"], metric=p["metric"]).fit_predict(X)
        noise = db == -1
        ov = overlap(noise, labels)
        grid.append({"eps": eps, "n_clusters": int(len(set(db)) - (1 if -1 in db else 0)),
                     "n_noise": int(noise.sum()), "attacks_in_noise": ov["attacks_flagged"],
                     "attacks_total": ov["attacks_total"]})
    return {"k": int(k), "k_distance_percentiles": centiles,
            "share_of_alerts_with_k_distance_le_eps": share_core, "grid": grid}


def run_kmeans(X):
    """Essaie k = 2..10 (dans la limite des donnees) et garde le meilleur score silhouette."""
    import numpy as np
    from sklearn.cluster import KMeans
    from sklearn.metrics import silhouette_score

    p = PARAMS["kmeans"]
    n = X.shape[0]
    n_distinct = len({tuple(r) for r in (X.toarray() if hasattr(X, "toarray") else np.asarray(X)).round(12)})
    scores = {}
    best = None
    for k in range(p["k_min"], min(p["k_max"], n - 1, n_distinct) + 1):
        labels = KMeans(n_clusters=k, n_init=p["n_init"], random_state=p["random_state"]).fit_predict(X)
        if len(set(labels)) < 2:
            continue
        score = float(silhouette_score(X, labels))
        scores[k] = round(score, 4)
        if best is None or score > best[1]:
            best = (k, score, labels)
    if best is None:
        return None, scores, [None] * n
    return best[0], scores, list(best[2])


def run_isolation_forest(X):
    from sklearn.ensemble import IsolationForest

    p = PARAMS["isolation_forest"]
    model = IsolationForest(contamination=p["contamination"], n_estimators=p["n_estimators"],
                            random_state=p["random_state"])
    pred = model.fit_predict(X)            # -1 = anomalie
    score = -model.score_samples(X)        # plus grand = plus anormal
    return pred == -1, score


# --- Recouvrement avec la verite terrain ---------------------------------------------

def overlap(flags, labels) -> dict:
    """Recouvrement d'un ensemble d'anomalies avec label_gt = attack.

    Les lignes 'unlabeled' sont comptees a part et exclues des pourcentages : on ne sait
    pas si ce sont des attaques.
    """
    flags = [bool(f) for f in flags]
    labelled = [(f, l) for f, l in zip(flags, labels) if l != "unlabeled"]
    attacks = [f for f, l in labelled if l == ATTACK]
    flagged_labelled = [l for f, l in labelled if f]
    res = {
        "anomalies": sum(flags),
        "anomalies_unlabeled": sum(1 for f, l in zip(flags, labels) if f and l == "unlabeled"),
        "attacks_total": len(attacks),
        "attacks_flagged": sum(attacks),
        "share_of_attacks_flagged": round(sum(attacks) / len(attacks), 4) if attacks else None,
        "share_of_labelled_anomalies_that_are_attacks":
            round(flagged_labelled.count(ATTACK) / len(flagged_labelled), 4) if flagged_labelled else None,
    }
    return res


def cluster_composition(clusters, labels) -> dict:
    comp: dict = {}
    for c, l in zip(clusters, labels):
        key = str(c)
        comp.setdefault(key, {"attack": 0, "benign": 0, "unlabeled": 0})
        comp[key][l if l in ("attack", "benign") else "unlabeled"] += 1
    return dict(sorted(comp.items()))


# --- Programme principal -------------------------------------------------------------

VALIDATION_CAMPAIGN = 99      # C2 : campagne de validation V, reservee a l'evaluation finale
VALIDATION_SPLIT = "validation"


def exclude_validation(df):
    """Retire la validation V : campaign == 99 OU split == "validation" (meme regle que les
    protocoles A et B de E3). V est reservee a l'evaluation finale (ML-09, ML-10) : ML-07 ne
    doit jamais la voir. Renvoie (lignes gardees, nombre de lignes retirees)."""
    import pandas as pd

    reserved = pd.Series(False, index=df.index)
    if "campaign" in df.columns:
        camp = pd.to_numeric(df["campaign"], errors="coerce")
        reserved |= (camp == VALIDATION_CAMPAIGN).fillna(False)
    if "split" in df.columns:
        reserved |= (df["split"] == VALIDATION_SPLIT).fillna(False)
    return df[~reserved].reset_index(drop=True), int(reserved.sum())


def analyse(df) -> tuple:
    """Lance les 3 methodes. Renvoie (tableau des affectations, resume)."""
    import sklearn

    df, n_validation_excluded = exclude_validation(df)
    if len(df) < PARAMS["dbscan"]["min_samples"]:
        raise ValueError(f"trop peu d'alertes ({len(df)}) : il en faut au moins {PARAMS['dbscan']['min_samples']}")
    labels = [str(l) if l is not None else "unlabeled" for l in df["label_gt"]]
    X = build_matrix(df)
    db = run_dbscan(X)
    k, silhouettes, km = run_kmeans(X)
    if_flag, if_score = run_isolation_forest(X)

    out = df[[c for c in ID_COLUMNS if c in df.columns]].copy()
    out["dbscan_cluster"] = db
    out["dbscan_noise"] = db == -1
    out["kmeans_cluster"] = km
    out["iforest_anomaly"] = if_flag
    out["iforest_score"] = [round(float(s), 4) for s in if_score]

    summary = {
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "params": PARAMS,
        "n_alerts": int(len(df)),
        "excluded_validation_v": n_validation_excluded,
        "n_features": int(X.shape[1]),
        "labels": {l: labels.count(l) for l in sorted(set(labels))},
        "versions": {"scikit-learn": sklearn.__version__, "python": sys.version.split()[0]},
        "dbscan": {
            "n_clusters": int(len(set(db)) - (1 if -1 in db else 0)),
            "overlap_noise_vs_attack": overlap(db == -1, labels),
            "composition": cluster_composition(db, labels),
            "eps_sensitivity": eps_sensitivity(X, labels),
        },
        "kmeans": {
            "k_chosen": k,
            "silhouette_by_k": silhouettes,
            "composition": cluster_composition(km, labels) if k else {},
        },
        "isolation_forest": {"overlap_anomaly_vs_attack": overlap(if_flag, labels)},
        "warning": "Un point de bruit DBSCAN ou une anomalie Isolation Forest est une alerte rare, "
                   "pas une preuve d'attaque. Les lignes unlabeled sont exclues des pourcentages.",
    }
    return out, summary


def write_markdown(summary: dict, path: Path) -> None:
    d, i, k = summary["dbscan"], summary["isolation_forest"], summary["kmeans"]
    lines = [
        "# ML-07 - Resultats non supervises",
        "",
        f"- Donnees : `{summary.get('source', '?')}` (SHA-256 `{summary.get('source_sha256', '?')[:16]}...`)",
        f"- Validation V exclue (campagne 99 ou split=validation) : {summary.get('excluded_validation_v', 0)} ligne(s)",
        f"- Alertes : {summary['n_alerts']} ; caracteristiques : {summary['n_features']} ; etiquettes : {summary['labels']}",
        f"- Versions : {summary['versions']}",
        "",
        "| Methode | Parametres | Resultat | Recouvrement avec attack |",
        "|---|---|---|---|",
        f"| DBSCAN | eps 0,3 ; min_samples 3 | {d['n_clusters']} groupes, "
        f"{d['overlap_noise_vs_attack']['anomalies']} points de bruit | "
        f"{d['overlap_noise_vs_attack']['attacks_flagged']}/{d['overlap_noise_vs_attack']['attacks_total']} attaques en bruit |",
        f"| K-means | k par silhouette (2-10) | k = {k['k_chosen']} ; silhouette {k['silhouette_by_k']} | voir composition |",
        f"| Isolation Forest | contamination 0,01 | {i['overlap_anomaly_vs_attack']['anomalies']} anomalies | "
        f"{i['overlap_anomaly_vs_attack']['attacks_flagged']}/{i['overlap_anomaly_vs_attack']['attacks_total']} attaques signalees |",
        "",
        "> " + summary["warning"],
        "",
    ]
    s = d.get("eps_sensitivity")
    if s:
        c = s["k_distance_percentiles"]
        lines += [
            "## Sensibilite de eps (DBSCAN, min_samples 3, apres MaxAbsScaler)",
            "",
            f"- Distance au {s['k']}e plus proche voisin : mediane {c['p50']} ; "
            f"centiles 10/25/75/90 : {c['p10']} / {c['p25']} / {c['p75']} / {c['p90']}",
            f"- Part des alertes a distance <= 0,3 de leur {s['k']}e voisin : "
            f"{round(100 * s['share_of_alerts_with_k_distance_le_eps'])} %",
            "",
            "| eps | groupes | points de bruit | attaques en bruit |",
            "|---|---|---|---|",
        ]
        lines += [f"| {g['eps']} | {g['n_clusters']} | {g['n_noise']} | {g['attacks_in_noise']}/{g['attacks_total']} |"
                  for g in s["grid"]]
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="ML-07 : DBSCAN, K-means, Isolation Forest (sans etiquettes)")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--c3", type=Path, help="jeu C3 : .parquet, .csv ou .jsonl")
    src.add_argument("--c1", type=Path, help="alertes Wazuh brutes : fichier ou dossier JSON")
    p.add_argument("--out", type=Path, default=ROOT / "results" / "unsupervised", help="dossier de sortie")
    args = p.parse_args(argv)

    source = args.c3 or args.c1
    df = load_c3(source) if args.c3 else load_c1(source)
    print(f"{len(df)} alertes chargees depuis {source}")
    out, summary = analyse(df)
    if summary["excluded_validation_v"]:
        print(f"Validation V exclue : {summary['excluded_validation_v']} ligne(s) (campagne 99 ou split=validation)")
    summary["source"] = str(source)
    summary["source_sha256"] = sha256_of(source)

    args.out.mkdir(parents=True, exist_ok=True)
    out.to_csv(args.out / "assignments.csv", index=False)
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    write_markdown(summary, args.out / "summary.md")

    d, i, k = summary["dbscan"], summary["isolation_forest"], summary["kmeans"]
    print(f"DBSCAN           : {d['n_clusters']} groupes, {d['overlap_noise_vs_attack']['anomalies']} points de bruit")
    print(f"K-means          : k = {k['k_chosen']} (silhouette {k['silhouette_by_k']})")
    print(f"Isolation Forest : {i['overlap_anomaly_vs_attack']['anomalies']} anomalies")
    print(f"Resultats ecrits dans {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
