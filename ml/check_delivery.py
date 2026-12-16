"""Verification d'un modele du protocole B avant sa livraison au service ML de E4 (ml/worker.py).

Commandes (depuis la racine du depot) :

    # E3, apres `python -m ml.protocol_b run ...` : verifier et ecrire les empreintes
    .venv/Scripts/python.exe -m ml.check_delivery --model models/rf_v1.joblib --write-sums

    # E4, a la reception : verifier les empreintes et la compatibilite sur sa machine
    .venv/Scripts/python.exe -m ml.check_delivery --model models/rf_v1.joblib

Controles (aucun reentrainement) :
- fichiers livres : <stem>.joblib, <stem>.metadata.json, <stem>.card.md (+ <stem>.SHA256SUMS) ;
- metadonnees : protocole B, cible label_gt, classes attack/benign, include_rule_level=false,
  colonnes d'entree = celles que le worker construit depuis une alerte C1 ;
- empreinte du .joblib = model_sha256 des metadonnees ; fichier SHA256SUMS s'il existe ;
- versions installees = versions d'entrainement (scikit-learn identique obligatoire) ;
- chargement par ``ml.worker.SklearnModel`` (le code du service), classes et caracteristiques ;
- chaine C1 -> C4 sur les alertes de fixtures/c1_alerts, documents valides par tools/validate.py C4.

Un modele issu de donnees artificielles est signale « TEST TECHNIQUE, NON LIVRABLE » : il
prouve la compatibilite du code, jamais la validite de rf_v1.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path

from ml.features import INPUT_COLUMNS, RULE_LEVEL_COLUMN
from ml.protocol_b import CLASSES, PROTECTED_MODEL_STEM, guard_artificial_output
from ml.train import _validator_module

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURES = ROOT / "fixtures" / "c1_alerts"
STRICT_PACKAGES = ("scikit-learn",)                 # format du pickle : version identique exigee
OTHER_PACKAGES = ("numpy", "scipy", "pandas", "joblib")
BLOQUANT, ATTENTION, OK = "BLOQUANT", "ATTENTION", "OK"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def delivery_files(model: Path) -> dict[str, Path]:
    return {"model": model, "metadata": model.with_name(model.stem + ".metadata.json"),
            "card": model.with_name(model.stem + ".card.md")}


def sums_path(model: Path) -> Path:
    return model.with_name(model.stem + ".SHA256SUMS")


def sums_text(model: Path) -> str:
    """Format de sha256sum : '<empreinte>  <nom>' (verifiable avec `sha256sum -c` ou Get-FileHash)."""
    return "".join(f"{sha256(p)}  {p.name}\n" for p in delivery_files(model).values())


def check_delivery(model: Path, *, fixtures: Path = DEFAULT_FIXTURES) -> dict:
    checks: list[dict] = []

    def add(cid: str, level: str, title: str, detail=None) -> None:
        checks.append({"id": cid, "level": level, "title": title, "detail": detail})

    files = delivery_files(model)
    missing = [str(p.name) for p in files.values() if not p.exists()]
    if missing:
        add("files", BLOQUANT, "fichier(s) de livraison absent(s)", missing)
        return _result(model, checks, artificial=None)
    add("files", OK, "modele, metadonnees et fiche presents", [p.name for p in files.values()])
    meta = json.loads(files["metadata"].read_text(encoding="utf-8"))
    artificial = bool(meta.get("artificial_data")) or bool(meta.get("banner"))

    # 1. Metadonnees attendues par le protocole B et par le worker
    expected = {"protocol": "B", "target": "label_gt", "include_rule_level": False,
                "inference_input_columns": list(INPUT_COLUMNS), "model_version": model.stem,
                "model_file": model.name}
    diffs = {k: (meta.get(k), v) for k, v in expected.items() if meta.get(k) != v}
    if sorted(meta.get("classes_") or []) != sorted(CLASSES):
        diffs["classes_"] = (meta.get("classes_"), list(CLASSES))
    add("metadata", BLOQUANT if diffs else OK, "metadonnees conformes au protocole B et au worker",
        {k: {"lu": a, "attendu": b} for k, (a, b) in diffs.items()} or None)

    # 2. Empreintes
    digest = sha256(model)
    add("sha256.model", OK if digest == meta.get("model_sha256") else BLOQUANT,
        "empreinte du .joblib = model_sha256 des metadonnees", {"calculee": digest, "metadonnees": meta.get("model_sha256")})
    sums = sums_path(model)
    if sums.exists():
        bad = []
        for line in sums.read_text(encoding="utf-8").splitlines():
            if line.strip():
                h, name = line.split(maxsplit=1)
                p = model.with_name(name.strip().lstrip("*"))
                if not p.exists() or sha256(p) != h:
                    bad.append(name.strip())
        add("sha256.sums", BLOQUANT if bad else OK, f"{sums.name} verifie", bad or None)
    else:
        add("sha256.sums", ATTENTION, f"{sums.name} absent (a ecrire par E3 avec --write-sums)", None)

    # 3. Versions
    trained = meta.get("versions") or {}
    strict = {p: (trained.get(p), version(p)) for p in STRICT_PACKAGES if trained.get(p) != version(p)}
    other = {p: (trained.get(p), version(p)) for p in OTHER_PACKAGES if trained.get(p) != version(p)}
    py_t, py_i = str(trained.get("python", "")).rsplit(".", 1)[0], platform.python_version().rsplit(".", 1)[0]
    if py_t != py_i:
        other["python"] = (trained.get("python"), platform.python_version())
    add("versions.strict", BLOQUANT if strict else OK, "scikit-learn identique a celle de l'entrainement",
        {k: {"entrainement": a, "installee": b} for k, (a, b) in strict.items()} or None)
    add("versions.other", ATTENTION if other else OK, "autres versions identiques (requirements.txt)",
        {k: {"entrainement": a, "installee": b} for k, (a, b) in other.items()} or None)

    # 4. Chargement par le code du service de E4, puis chaine C1 -> C4
    try:
        from ml.worker import SklearnModel, build_c4, read_fixtures  # noqa: PLC0415
        svc = SklearnModel(model)
    except Exception as exc:  # noqa: BLE001 - tout echec de chargement est bloquant
        add("worker.load", BLOQUANT, "chargement par ml.worker.SklearnModel impossible", repr(exc))
        return _result(model, checks, artificial)
    pipe = svc.model
    feats = [str(n) for n in pipe.named_steps["features"].get_feature_names_out()]
    problems = []
    if svc.version != meta.get("model_version"):
        problems.append(f"model_version lu par le worker : {svc.version!r}")
    if svc.include_rule_level is not False:
        problems.append("le worker enverrait rule_level")
    if any(RULE_LEVEL_COLUMN in f for f in feats):
        problems.append("rule_level present dans les caracteristiques")
    if [str(c) for c in pipe.classes_] != list(meta.get("classes_") or []):
        problems.append(f"classes_ du modele {list(pipe.classes_)} != metadonnees {meta.get('classes_')}")
    add("worker.load", BLOQUANT if problems else OK, "modele charge par le worker (version, classes, sans rule_level)",
        problems or {"model_version": svc.version, "classes_": [str(c) for c in pipe.classes_]})

    docs = []
    for name, alert in read_fixtures(fixtures, include_invalid=False):
        doc = build_c4(alert, svc, "benign")
        if doc is not None:
            docs.append((name, doc))
    errors = [f"{n}: {d['error_msg']}" for n, d in docs if d["status"] != "done"]
    routing = [n for n, d in docs if d["status"] == "done" and d["route_to_copilot"] != (d["rf_label"] != "benign")]
    validate = _validator_module()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "c4.jsonl"
        out.write_text("".join(json.dumps(d, ensure_ascii=False) + "\n" for _, d in docs), encoding="utf-8")
        n_c4, c4_errors = validate.validate("C4", [out]) if docs else (0, [("-", "aucune alerte traitee")])
    level = BLOQUANT if (errors or routing or c4_errors or not docs) else OK
    add("worker.c4", level, f"C1 -> C4 sur {fixtures.name} : {len(docs)} alerte(s), "
        f"{n_c4 - len({l for l, _ in c4_errors})}/{n_c4} C4 valide(s)",
        {"erreurs_ml": errors, "routage_incoherent": routing, "erreurs_c4": [m for _, m in c4_errors][:10],
         "labels": sorted({d["rf_label"] for _, d in docs if d["rf_label"]})})

    # 5. Provenance
    if artificial:
        level = BLOQUANT if model.stem.startswith(PROTECTED_MODEL_STEM) else ATTENTION
        add("provenance", level, "modele issu de DONNEES ARTIFICIELLES : test technique, NON LIVRABLE comme rf_v1",
            meta.get("data_origin"))
    else:
        prov = [k for k in ("data_file_sha256", "data_rows_sha256", "results_dir") if not meta.get(k)]
        results = Path(meta.get("results_dir") or "")
        if not results.is_absolute():                  # chemin relatif a la racine du depot (protocol_b)
            results = ROOT / results
        if meta.get("results_dir") and not (results / "metrics.json").exists():
            prov.append(f"{results}/metrics.json introuvable sur cette machine")
        add("provenance", ATTENTION if prov else OK, "provenance des donnees et resultats associes", prov or None)
    return _result(model, checks, artificial)


def _result(model: Path, checks: list[dict], artificial) -> dict:
    levels = {c["level"] for c in checks}
    if BLOQUANT in levels:
        status = "BLOQUE"
    elif artificial:
        status = "TEST TECHNIQUE (donnees artificielles) : NON LIVRABLE"
    elif ATTENTION in levels:
        status = "LIVRABLE AVEC RESERVES"
    else:
        status = "LIVRABLE"
    return {"model": str(model), "status": status, "artificial": artificial, "checks": checks}


def write_sums(model: Path, artificial: bool) -> Path:
    path = sums_path(model)
    guard_artificial_output(path, artificial)
    # Fins de ligne LF obligatoires : `sha256sum -c` refuse les noms suivis de \r (CRLF de Windows).
    path.write_text(sums_text(model), encoding="utf-8", newline="\n")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verifie un modele du protocole B avant livraison a E4.")
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES)
    parser.add_argument("--write-sums", action="store_true", help="ecrit <stem>.SHA256SUMS si rien n'est bloquant")
    args = parser.parse_args(argv)
    result = check_delivery(args.model, fixtures=args.fixtures)
    if args.write_sums and result["status"] != "BLOQUE":
        p = write_sums(args.model, bool(result["artificial"]))
        result = check_delivery(args.model, fixtures=args.fixtures)
        print(f"empreintes ecrites : {p}")
    for c in result["checks"]:
        print(f"[{c['level']:<9}] {c['id']:<16} {c['title']}")
        if c["level"] != OK and c["detail"]:
            print(f"{'':<13}{json.dumps(c['detail'], ensure_ascii=False, default=str)[:500]}")
    print(f"STATUT : {result['status']}")
    return 0 if result["status"].startswith("LIVRABLE") else 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
