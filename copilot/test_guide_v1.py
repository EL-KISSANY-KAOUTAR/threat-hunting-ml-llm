import json
import sys
import time
from pathlib import Path

from sentence_transformers import SentenceTransformer

import benchmark_rag as rag
from citation_checker import check_citations, check_mitre_ids

FIXTURES_DIR = Path("fixtures/c1_alerts")
OUTPUT_DIR = Path("results/rag06")
PROMPT_PATH = Path("copilot/prompts/guide_v1.txt")


def generate_guide(path, embedding_model):
    alert = json.loads(path.read_text(encoding="utf-8-sig"))
    instructions = PROMPT_PATH.read_text(encoding="utf-8-sig")

    # Recherche documentaire MITRE existante
    win = (alert.get("data", {}).get("win") or {})
    eventdata = win.get("eventdata") or {}
    rule = alert.get("rule") or {}

    search_alert = {
        "description": rule.get("description", ""),
        "process": eventdata.get("image", ""),
        "parent_process": eventdata.get("parentImage", ""),
        "command_line": eventdata.get("commandLine", "")
    }

    retrieved = rag.retrieve_mitre(search_alert, embedding_model)
    # Reclassement apres retrieval : les ID Wazuh ne sont
    # pas injectes dans la requete vectorielle.
    wazuh_ids = set(
        (rule.get("mitre") or {}).get("id") or []
    )

    def priority(doc):
        attack_id = doc["attack_id"]
        match = any(
            attack_id == mid or attack_id.startswith(mid + ".")
            for mid in wazuh_ids
        )
        return (int(match), doc["score"])

    retrieved = sorted(
        retrieved,
        key=priority,
        reverse=True
    )[:3]

    print("Trois contextes selectionnes :")
    for doc in retrieved:
        print(doc["attack_id"], "-", doc["technique"])

    if len(retrieved) < 3:
        raise RuntimeError("Moins de trois contextes MITRE disponibles.")

    sources = []
    context_parts = []

    for index, doc in enumerate(retrieved, start=1):
        ref = f"S{index}"
        sources.append({
            "ref": ref,
            "attack_id": doc["attack_id"],
            "title": doc["technique"],
            "url": doc["source_url"]
        })
        context_parts.append(
            f"[{ref}] {doc['attack_id']} - {doc['technique']}\n"
            f"URL: {doc['source_url']}\n"
            f"Contenu: {doc['text'][:1400]}"
        )

    # Aucun verdict ML invente
    ml_context = {
        "status": "unavailable",
        "reason": "Aucun document C4 associe a cette fixture"
    }

    user_prompt = (
        "ALERTE C1 :\n"
        + json.dumps(alert, ensure_ascii=False, indent=2)
        + "\n\nVERDICT ML C4 :\n"
        + json.dumps(ml_context, ensure_ascii=False, indent=2)
        + "\n\nTROIS CONTEXTES DOCUMENTAIRES :\n"
        + "\n\n".join(context_parts)
    )

    payload = {
        "model": "qwen3:8b",
        "messages": [
            {"role": "system", "content": instructions},
            {"role": "user", "content": user_prompt}
        ],
        "stream": False,
        "think": False,
        "options": {
            "temperature": 0,
            "num_ctx": 4096,
            "num_predict": 650
        }
    }

    started = time.perf_counter()
    response = rag.http_json(
        "http://127.0.0.1:11434/api/chat",
        data=payload,
        timeout=600
    )

    guide = response["message"]["content"].strip()
    citation_check = check_citations(guide, sources)
    mitre_check = check_mitre_ids(guide, sources)

    return {
        "alert_id": alert["id"],
        "test_mode": "rag06_fixture_without_c4",
        "guide": guide,
        "sources": sources,
        "citation_check": citation_check, "mitre_check": mitre_check,
        "llm_model": "qwen3:8b",
        "latency_s": round(time.perf_counter() - started, 2)
    }


def main():
    paths = sorted(FIXTURES_DIR.glob("*.json"))
    selected = paths if "--all" in sys.argv else paths[-1:]

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("Chargement de BGE-small...", flush=True)
    embedding_model = SentenceTransformer(
        rag.EMBEDDING_MODEL,
        device="cpu",
        local_files_only=True
    )

    for path in selected:
        print("\nTraitement :", path.name, flush=True)
        result = generate_guide(path, embedding_model)

        output = OUTPUT_DIR / path.name
        output.write_text(
            json.dumps(result, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )

        print("Citations :", result["citation_check"], flush=True)
        print("Techniques MITRE :", result["mitre_check"], flush=True)
        print("Resultat :", output, flush=True)


if __name__ == "__main__":
    main()
