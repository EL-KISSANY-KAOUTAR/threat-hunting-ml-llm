
from sentence_transformers import SentenceTransformer

from benchmark_rag import (
    SCENARIOS,
    retrieve_mitre,
    EMBEDDING_MODEL,
    check_qdrant,
)

print("Chargement du modele BGE-small...")

model = SentenceTransformer(
    EMBEDDING_MODEL,
    device="cpu",
    local_files_only=True
)

check_qdrant()

# Recuperer une copie du scenario SOC-03
alert = next(
    a.copy()
    for a in SCENARIOS
    if a["alert_id"] == "SOC-03"
)

print("\n===== TEST 1 : REQUETE ORIGINALE =====")

original_results = retrieve_mitre(
    alert,
    model
)

print("\n===== TEST 2 : REQUETE ENRICHIE =====")

alert["description"] = (
    "One source contacts 35 different TCP destination ports "
    "within 20 seconds, potentially probing open ports and "
    "discovering available network services on a target host."
)

expanded_results = retrieve_mitre(
    alert,
    model
)

print("\n===== COMPARAISON =====")

print(
    "Original :",
    [doc["attack_id"] for doc in original_results]
)

print(
    "Enrichie :",
    [doc["attack_id"] for doc in expanded_results]
)

print(
    "T1046 retrouvee apres enrichissement :",
    any(
        doc["attack_id"] == "T1046"
        for doc in expanded_results
    )
)
print("\n===== DIAGNOSTIC TOP 100 =====")

import json
import urllib.request

query = alert["description"]

vector = model.encode(
    query,
    normalize_embeddings=True
).tolist()

request_data = {
    "query": vector,
    "limit": 100,
    "with_payload": True
}

request = urllib.request.Request(
    "http://localhost:6333/collections/mitre_bge_small_v15/points/query",
    data=json.dumps(request_data).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST"
)

with urllib.request.urlopen(request, timeout=60) as response:
    result = json.loads(response.read().decode("utf-8"))

points = result["result"]["points"]

found = False

for rank, point in enumerate(points, start=1):
    payload = point.get("payload") or {}

    if payload.get("attack_id") == "T1046":
        print("T1046 retrouvee au rang :", rank)
        print("Score :", round(point["score"], 4))
        found = True
        break

if not found:
    print("T1046 absente des 100 premiers passages.")