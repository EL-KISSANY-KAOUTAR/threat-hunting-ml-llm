"""Executer l'API RAG-09 sur des alertes C1 et archiver chaque document C5.

Exemples (depuis la racine du depot) :
    py -3.11 copilot/run_c5_cases.py --only 06 --timeout 600
    py -3.11 copilot/run_c5_cases.py --alerts mes_alertes --c4 mes_verdicts --out results/copilot/val04

Sans --c4, le verdict ML est SIMULE et model_version vaut "simulated".
Une sortie existante n'est jamais ecrasee.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "copilot"))


def simulated_c4(alert):
    return {
        "alert_id": alert["id"],
        "alert_timestamp": alert["timestamp"],
        "agent_name": alert["agent"]["name"],
        "model_version": "simulated",
        "rf_label": "attack",
        "rf_proba": 0.8,
        "dbscan_cluster": None,
        "dbscan_noise": None,
        "route_to_copilot": True,
        "status": "done",
        "error_msg": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--alerts", type=Path, default=ROOT / "fixtures" / "c1_alerts")
    parser.add_argument("--c4", type=Path, help="dossier de C4 portant les memes noms de fichiers")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "copilot" / "rag09")
    parser.add_argument("--only", default="", help="debut du nom de fichier, ex. 06")
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--prompt", choices=["guide_v1", "guide_v2"], default="guide_v1")
    args = parser.parse_args()

    import api
    api.PROMPT_VERSION = args.prompt

    paths = sorted(args.alerts.glob(args.only + "*.json"))
    if not paths:
        raise SystemExit("Aucune alerte trouvee.")
    args.out.mkdir(parents=True, exist_ok=True)

    for path in paths:
        output = args.out / path.name
        if output.exists():
            print("Deja present, ignore :", output)
            continue

        alert = json.loads(path.read_text(encoding="utf-8-sig"))
        c4 = (
            json.loads((args.c4 / path.name).read_text(encoding="utf-8-sig"))
            if args.c4 else simulated_c4(alert)
        )
        document = api.generate_guide(alert, c4, timeout=args.timeout)
        output.write_text(
            json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(path.name, document["status"], document["latency_s"], "s",
              document["error_msg"] or "", flush=True)


if __name__ == "__main__":
    main()
