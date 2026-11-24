
import argparse
import csv
import json
import time
import urllib.request
from pathlib import Path

from sentence_transformers import SentenceTransformer


# ==========================================
# CONFIGURATION
# ==========================================

ROOT = Path(__file__).resolve().parents[1]

OUTPUT_DIR = ROOT / "benchmarks" / "rag04"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

MODEL_NAME = "qwen3:8b"
EMBEDDING_MODEL = "BAAI/bge-small-en-v1.5"

COLLECTION = "mitre_bge_small_v15"

QDRANT_URL = "http://localhost:6333"
OLLAMA_URL = "http://localhost:11434/api/chat"

TOP_K = 4
FETCH_LIMIT = 20


# ==========================================
# SCENARIOS SOC
# ==========================================

SCENARIOS = [
    {
        "alert_id": "SOC-01",
        "hostname": "PC-WIN01",
        "source": "Sysmon",
        "event_id": 1,
        "process": "powershell.exe",
        "parent_process": "winword.exe",
        "command_line": "powershell.exe -EncodedCommand ...",
        "severity": "high",
        "description": (
            "Suspicious PowerShell execution launched from "
            "Microsoft Word with an encoded command."
        ),
        "expected_mitre": "T1059.001",
    },
    {
        "alert_id": "SOC-02",
        "hostname": "SRV-LINUX01",
        "source": "Wazuh",
        "severity": "high",
        "description": (
            "45 failed SSH login attempts in 2 minutes "
            "from 192.0.2.25 targeting the admin account."
        ),
        "expected_mitre": "T1110.001",
    },
    {
        "alert_id": "SOC-03",
        "hostname": "SRV-WEB01",
        "source": "Suricata",
        "severity": "medium",
        "description": (
            "35 different TCP destination ports contacted "
            "in 20 seconds from 198.51.100.20."
        ),
        "expected_mitre": "T1046",
    },
]


# ==========================================
# PROMPT SYSTEME
# ==========================================

SYSTEM_PROMPT = """
Tu es un analyste SOC specialise en Threat Hunting.

Analyse uniquement les observations fournies.
N'invente pas de faits, d'actions ou de preuves.
Distingue observations et hypotheses.
Respecte exactement la severite fournie.
N'attribue pas de technique MITRE sans justification.

Ne retiens pas une technique MITRE simplement
parce qu'elle est presente dans les documents.

Reponds en francais avec cinq sections :

1. Resume de l'alerte
2. Trois indicateurs suspects
3. Techniques MITRE pertinentes et justification
4. Trois verifications recommandees
5. Conclusion et limites

Limite la reponse a environ 350 mots.
"""


# ==========================================
# COMMUNICATION HTTP
# ==========================================

def http_json(url, data=None, timeout=60):
    """
    Envoyer une requete HTTP et retourner du JSON.

    data=None : GET
    data fourni : POST
    """

    if data is None:
        request = urllib.request.Request(
            url,
            method="GET"
        )

    else:
        request = urllib.request.Request(
            url,
            data=json.dumps(data).encode("utf-8"),
            headers={
                "Content-Type": "application/json"
            },
            method="POST"
        )

    with urllib.request.urlopen(
        request,
        timeout=timeout
    ) as response:

        return json.loads(
            response.read().decode("utf-8")
        )


# ==========================================
# VERIFICATION DE QDRANT
# ==========================================

def check_qdrant():

    url = f"{QDRANT_URL}/collections/{COLLECTION}"

    result = http_json(url, timeout=15)

    if result.get("status") != "ok":
        raise RuntimeError(
            "La collection Qdrant est inaccessible."
        )

    points_count = result.get(
        "result", {}
    ).get("points_count", 0)

    print("Connexion Qdrant REST reussie.")
    print("Collection :", COLLECTION)
    print("Vecteurs :", points_count)


# ==========================================
# GENERATION QWEN3 VIA OLLAMA
# ==========================================

def call_ollama(prompt):

    request_data = {
        "model": MODEL_NAME,
        "messages": [
            {
                "role": "system",
                "content": SYSTEM_PROMPT
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "stream": False,
        "think": False,
        "options": {
            "temperature": 0,
            "num_predict": 900,
            "num_ctx": 4096,
            "seed": 42
        }
    }

    start = time.perf_counter()

    output = http_json(
        OLLAMA_URL,
        data=request_data,
        timeout=600
    )

    duration = time.perf_counter() - start

    return {
        "text": output.get(
            "message", {}
        ).get("content", ""),

        "duration_seconds": round(
            duration, 2
        ),

        "output_tokens": output.get(
            "eval_count", 0
        ),

        "eval_duration_ns": output.get(
            "eval_duration", 0
        )
    }


# ==========================================
# CONSTRUCTION REQUETE SEMANTIQUE
# ==========================================

def build_search_query(alert):

    # Ne jamais utiliser expected_mitre.
    # Ce champ est reserve au benchmark.

    relevant_fields = [
        "description",
        "process",
        "parent_process",
        "command_line"
    ]

    query_parts = [
        str(alert[field])
        for field in relevant_fields
        if alert.get(field)
    ]

    return ". ".join(query_parts)


# ==========================================
# RECHERCHE MITRE VIA API REST QDRANT
# ==========================================

def retrieve_mitre(alert, model):

    query = build_search_query(alert)

    print("\nRequete semantique :")
    print(query)

    # Generation du vecteur de recherche
    vector = model.encode(
        query,
        normalize_embeddings=True
    ).tolist()

    url = (
        f"{QDRANT_URL}/collections/"
        f"{COLLECTION}/points/query"
    )

    request_data = {
        "query": vector,
        "limit": FETCH_LIMIT,
        "with_payload": True
    }

    # Appel direct de Qdrant en HTTP
    output = http_json(
        url,
        data=request_data,
        timeout=60
    )

    if output.get("status") != "ok":
        raise RuntimeError(
            "Echec de la recherche Qdrant."
        )

    points = output.get(
        "result", {}
    ).get("points", [])

    # Suppression des doublons MITRE
    retrieved = []
    seen = set()

    for point in points:

        payload = point.get("payload") or {}

        attack_id = payload.get("attack_id")

        if not attack_id:
            continue

        if attack_id in seen:
            continue

        seen.add(attack_id)

        retrieved.append({
            "attack_id": attack_id,
            "technique": payload.get(
                "technique", ""
            ),
            "text": payload.get(
                "text", ""
            ),
            "source_url": payload.get(
                "source_url", ""
            ),
            "score": round(
                point.get("score", 0), 4
            )
        })

        if len(retrieved) >= TOP_K:
            break

    print("\nTechniques MITRE recuperees :")

    for rank, doc in enumerate(
        retrieved, start=1
    ):
        print(
            f"{rank}. {doc['attack_id']} "
            f"- {doc['technique']} "
            f"(score : {doc['score']})"
        )

    return retrieved


# ==========================================
# CONSTRUCTION DU PROMPT
# ==========================================

def build_prompt(alert, retrieved=None):

    # Exclure la reponse attendue des donnees
    # transmises au LLM.

    evidence = {
        key: value
        for key, value in alert.items()
        if key != "expected_mitre"
    }

    prompt = (
        "ALERTE SOC :\n"
        + json.dumps(
            evidence,
            ensure_ascii=False,
            indent=2
        )
    )

    if retrieved is not None:

        context = "\n\n".join(
            (
                f"Technique: {doc['attack_id']} "
                f"- {doc['technique']}\n"
                f"Source: {doc['source_url']}\n"
                f"Extrait: {doc['text'][:1600]}"
            )
            for doc in retrieved
        )

        prompt += (
            "\n\nDOCUMENTATION MITRE RECUPEREE :\n"
            + context
            + "\n\nUtilise ces documents comme "
              "references documentaires, pas comme "
              "preuves de compromission. "
              "N'inclus que les techniques soutenues "
              "par les observations. "
              "Cite les URL MITRE pertinentes."
        )

    return prompt


# ==========================================
# MODE 1 : TEST DE RECHERCHE UNIQUEMENT
# ==========================================

def test_retrieval(model):

    print("\n===== TEST DU RETRIEVAL =====")

    successes = 0

    for alert in SCENARIOS:

        print("\n" + "=" * 60)
        print("Scenario :", alert["alert_id"])
        print("=" * 60)

        retrieved = retrieve_mitre(
            alert,
            model
        )

        retrieved_ids = [
            doc["attack_id"]
            for doc in retrieved
        ]

        expected = alert["expected_mitre"]

        found = expected in retrieved_ids

        print("Technique attendue :", expected)

        print(
            "Resultat :",
            "RETROUVEE" if found else "NON RETROUVEE"
        )

        if found:
            successes += 1

    print("\n===== BILAN RETRIEVAL =====")

    print(
        f"Techniques retrouvees : "
        f"{successes}/{len(SCENARIOS)}"
    )

    print(
        "Aucune generation Ollama executee."
    )


# ==========================================
# MODE 2 : BENCHMARK COMPLET
# ==========================================

def run_benchmark(model):

    rows = []

    for alert in SCENARIOS:

        alert_id = alert["alert_id"]

        print("\n" + "=" * 60)
        print("Scenario :", alert_id)
        print("=" * 60)

        # LLM seul
        print("\nTest sans RAG...")

        without_rag = call_ollama(
            build_prompt(alert)
        )

        # Recuperation documentaire
        print("\nRecherche MITRE...")

        retrieved = retrieve_mitre(
            alert,
            model
        )

        # LLM avec documentation MITRE
        print("\nTest avec RAG...")

        with_rag = call_ollama(
            build_prompt(
                alert,
                retrieved
            )
        )

        # Enregistrement des resultats
        for mode, result in [
            ("sans_rag", without_rag),
            ("avec_rag", with_rag)
        ]:

            rows.append({
                "alert_id": alert_id,
                "mode": mode,

                "expected_mitre": alert[
                    "expected_mitre"
                ],

                "duration_seconds": result[
                    "duration_seconds"
                ],

                "output_tokens": result[
                    "output_tokens"
                ],

                "eval_duration_ns": result[
                    "eval_duration_ns"
                ],

                "retrieved_ids": (
                    ""
                    if mode == "sans_rag"
                    else ";".join(
                        doc["attack_id"]
                        for doc in retrieved
                    )
                ),

                "response": result["text"]
            })

            print(
                f"{mode} : "
                f"{result['duration_seconds']} s, "
                f"{result['output_tokens']} tokens"
            )

    # Nouveau fichier pour conserver
    # les resultats du benchmark initial.

    output_file = (
        OUTPUT_DIR /
        "benchmark_rag04_improved.csv"
    )

    with output_file.open(
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=list(rows[0].keys())
        )

        writer.writeheader()
        writer.writerows(rows)

    print("\n===== BENCHMARK TERMINE =====")
    print("Fichier :", output_file)
    print("Analyses generees :", len(rows))


# ==========================================
# PROGRAMME PRINCIPAL
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="Evaluation du copilote RAG SOC"
    )

    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Executer les six generations Qwen3"
    )

    args = parser.parse_args()

    print("Chargement de BGE-small...")

    embedding_model = SentenceTransformer(
        EMBEDDING_MODEL,
        device="cpu",
        local_files_only=True
    )

    check_qdrant()

    if args.benchmark:
        run_benchmark(embedding_model)

    else:
        test_retrieval(embedding_model)


if __name__ == "__main__":
    main()
