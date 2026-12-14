"""RAG-09 — Interface du copilote SOC (contrats C4/C5 v1.1)."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT = Path(__file__).resolve().parent.parent
C5_SCHEMA_PATH = ROOT / "schemas" / "C5_copilot_response_v1.schema.json"


class CopilotError(Exception):
    """Erreur metier du copilote SOC."""


class InvalidInputError(CopilotError):
    """Documents C1/C4 invalides ou incoherents."""


class RoutingError(CopilotError):
    """Alerte non eligible au traitement du copilote."""


class CopilotTimeoutError(CopilotError):
    """Delai maximal de traitement depasse."""


def validate_c5(document):
    """Verifier un document contre le contrat C5 officiel."""
    schema = json.loads(C5_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(document)
    return True


def validate_c4(document):
    """Valider un resultat ML contre le schema officiel C4 v1.1."""
    from jsonschema import ValidationError

    schema_path = ROOT / "schemas" / "C4_ml_alert_v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8-sig"))

    try:
        Draft202012Validator(schema).validate(document)
    except (ValidationError, TypeError) as exc:
        raise InvalidInputError(
            f"Document C4 invalide : {exc}"
        ) from exc

    return True


def check_routing(alert, ml_result):
    """Verifier la correspondance C1/C4 et le routage ML."""
    if not isinstance(alert, dict) or not isinstance(ml_result, dict):
        raise InvalidInputError("C1 et C4 doivent etre des objets JSON.")

    validate_c4(ml_result)
    if not alert.get("id") or alert["id"] != ml_result.get("alert_id"):
        raise InvalidInputError("Identifiants C1.id et C4.alert_id differents.")

    if ml_result.get("status") != "done":
        raise RoutingError("Traitement ML non termine.")

    if ml_result.get("route_to_copilot") is not True:
        raise RoutingError("Alerte non routee vers le copilote.")

    return True


def extract_alert_data(alert, timeout=120):
    """Extraire les informations SERC d'une alerte C1 en memoire."""
    from test_extract_v1 import validate_extraction
    import benchmark_rag as rag

    if not isinstance(alert, dict):
        raise InvalidInputError("L'alerte C1 doit etre un objet JSON.")

    prompt_path = ROOT / "copilot" / "prompts" / "extract_v1.txt"
    instructions = prompt_path.read_text(encoding="utf-8-sig")

    payload = {
        "model": "qwen3:8b",
        "messages": [
            {"role": "system", "content": instructions},
            {
                "role": "user",
                "content": json.dumps(alert, ensure_ascii=False)
            }
        ],
        "format": "json",
        "stream": False,
        "think": False,
        "options": {
            "temperature": 0,
            "num_ctx": 4096,
            "num_predict": 500
        }
    }

    response = rag.http_json(
        "http://127.0.0.1:11434/api/chat",
        data=payload,
        timeout=timeout
    )

    extracted = json.loads(response["message"]["content"])
    validate_extraction(extracted)

    return extracted


def retrieve_mitre_c5(alert, embedding_model, limit=20):
    """Rechercher les fragments MITRE avec leurs identifiants Qdrant."""
    import benchmark_rag as rag

    rule = alert.get("rule") or {}
    eventdata = ((alert.get("data") or {}).get("win") or {}).get("eventdata") or {}

    search_alert = {
        "description": rule.get("description", ""),
        "process": eventdata.get("image", ""),
        "parent_process": eventdata.get("parentImage", ""),
        "command_line": eventdata.get("commandLine", "")
    }

    query = rag.build_search_query(search_alert)

    if not query.strip():
        raise InvalidInputError("Aucune information pour la recherche MITRE.")

    vector = embedding_model.encode(
        query, normalize_embeddings=True
    ).tolist()

    url = (
        f"{rag.QDRANT_URL}/collections/"
        f"{rag.COLLECTION}/points/query"
    )

    response = rag.http_json(
        url,
        data={
            "query": vector,
            "limit": limit,
            "with_payload": True
        },
        timeout=30
    )

    if response.get("status") != "ok":
        raise CopilotError("Recherche Qdrant echouee.")

    results = []
    seen = set()

    for point in response.get("result", {}).get("points", []):
        payload = point.get("payload") or {}
        attack_id = payload.get("attack_id")

        if not attack_id or attack_id in seen:
            continue

        seen.add(attack_id)

        results.append({
            "chunk_id": str(point["id"]),
            "attack_id": attack_id,
            "technique": payload.get("technique", ""),
            "text": payload.get("text", ""),
            "source_url": payload.get("source_url", ""),
            "score": float(point.get("score", 0))
        })

    wazuh_ids = set((rule.get("mitre") or {}).get("id") or [])

    def priority(doc):
        match = any(
            doc["attack_id"] == mid
            or doc["attack_id"].startswith(mid + ".")
            for mid in wazuh_ids
        )
        return (int(match), doc["score"])

    return sorted(results, key=priority, reverse=True)[:3]


def build_c5_sources(retrieved):
    """Construire les sources C5 a partir des fragments Qdrant."""
    sources = []
    contexts = []

    for index, doc in enumerate(retrieved, start=1):
        ref = f"S{index}"

        source = {
            "ref": ref,
            "collection": "mitre",
            "chunk_id": doc["chunk_id"],
            "title": doc["technique"],
            "url": doc["source_url"]
        }

        sources.append(source)

        contexts.append(
            f"[{ref}] {doc['attack_id']} - {doc['technique']}\n"
            f"URL: {doc['source_url']}\n"
            f"Contenu: {doc['text'][:1400]}"
        )

    if len(sources) != 3:
        raise CopilotError("Trois contextes documentaires requis.")

    return sources, contexts


def generate_soc_text(alert, ml_result, extraction, sources, contexts, retrieved, timeout=120):
    """Generer un guide SOC avec les donnees C1, C4 et les sources MITRE."""
    import benchmark_rag as rag
    from citation_checker import check_citations, check_mitre_ids

    prompt_path = ROOT / "copilot" / "prompts" / "guide_v1.txt"
    instructions = prompt_path.read_text(encoding="utf-8-sig")

    user_prompt = (
        "ALERTE WAZUH C1 :\\n"
        + json.dumps(alert, ensure_ascii=False)
        + "\\n\\nRESULTAT ML C4 :\\n"
        + json.dumps(ml_result, ensure_ascii=False)
        + "\\n\\nEXTRACTION SERC :\\n"
        + json.dumps(extraction, ensure_ascii=False)
        + "\\n\\nSOURCES DOCUMENTAIRES :\\n"
        + "\\n\\n".join(contexts)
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
            "num_predict": 500
        }
    }

    response = rag.http_json(
        "http://127.0.0.1:11434/api/chat",
        data=payload,
        timeout=timeout
    )

    print("\n=== METRIQUES OLLAMA : GUIDE SOC ===", flush=True)
    print("Tokens prompt :", response.get("prompt_eval_count"))
    print("Temps traitement prompt (s) :", round(response.get("prompt_eval_duration", 0) / 1e9, 2))
    print("Tokens generes :", response.get("eval_count"))
    print("Temps generation (s) :", round(response.get("eval_duration", 0) / 1e9, 2))
    print("Raison arret :", response.get("done_reason"))
    print("===================================\n", flush=True)

    guide = response["message"]["content"].strip()

    if response.get("done_reason") == "length":
        raise CopilotError("Guide incomplet : limite de tokens atteinte.")

    if not guide:
        raise CopilotError("Le LLM a retourne un guide vide.")

    citation_check = check_citations(guide, sources)

    mitre_sources = [
        {"attack_id": doc["attack_id"]}
        for doc in retrieved
    ]

    mitre_check = check_mitre_ids(guide, mitre_sources)

    return guide, citation_check, mitre_check


def generate_guide(alert, ml_result, embedding_model=None, timeout=120):
    """
    Generer un document C5 depuis une alerte C1 et son resultat ML C4.

    Le worker INT-06 reste responsable du stockage et de la
    deduplication dans copilot-responses.
    """
    import time
    from datetime import datetime, timezone
    from sentence_transformers import SentenceTransformer
    import benchmark_rag as rag

    check_routing(alert, ml_result)

    started = time.monotonic()

    def remaining():
        seconds = timeout - (time.monotonic() - started)
        if seconds <= 0:
            raise CopilotTimeoutError("Delai global de 120 s depasse.")
        return seconds

    try:
        # 1. Extraction SERC
        extraction = extract_alert_data(
            alert,
            timeout=remaining()
        )

        # 2. Chargement du modele d'embeddings
        if embedding_model is None:
            embedding_model = SentenceTransformer(
                rag.EMBEDDING_MODEL,
                device="cpu",
                local_files_only=True
            )

        remaining()

        # 3. Recherche MITRE avec identifiants Qdrant
        retrieved = retrieve_mitre_c5(alert, embedding_model)

        remaining()

        # 4. Construction des sources documentaires C5
        sources, contexts = build_c5_sources(retrieved)

        # 5. Generation du guide avec le verdict ML C4
        guide, citation_check, mitre_check = generate_soc_text(
            alert,
            ml_result,
            extraction,
            sources,
            contexts,
            retrieved,
            timeout=remaining()
        )

        remaining()

        if not citation_check["passed"]:
            raise CopilotError("Le guide contient des citations invalides.")

        if not mitre_check["passed"]:
            raise CopilotError(
                "Techniques MITRE non justifiees : "
                + ", ".join(mitre_check["unsupported_ids"])
            )

        if not mitre_check["passed"]:
            raise CopilotError(
                "Techniques MITRE non justifiees : "
                + ", ".join(mitre_check["unsupported_ids"])
            )

        # 6. Construction du document C5 officiel
        document = {
            "alert_id": alert["id"],
            "status": "done",
            "guide": guide,
            "sources": sources,
            "citation_check": citation_check,
            "llm_model": "qwen3:8b",
            "prompt_version": "guide_v1",
            "latency_s": round(time.monotonic() - started, 2),
            "error_msg": None,
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        # 7. Validation contre le schema C5 v1.1
        validate_c5(document)

        return document


    except Exception as exc:
        elapsed = round(time.monotonic() - started, 2)

        return build_error_c5(
            alert_id=alert["id"],
            error=f"{type(exc).__name__}: {exc}",
            latency_s=elapsed
        )

def build_error_c5(alert_id, error, latency_s=None):
    """Construire un document C5 v1.1 en cas d'echec."""
    from datetime import datetime, timezone

    document = {
        "alert_id": alert_id,
        "status": "error",
        "guide": None,
        "sources": [],
        "citation_check": None,
        "llm_model": "qwen3:8b",
        "prompt_version": "guide_v1",
        "latency_s": latency_s,
        "error_msg": str(error) or "Erreur inconnue",
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    validate_c5(document)
    return document
