
from sentence_transformers import SentenceTransformer
from qdrant_client import QdrantClient

# ==========================================
# CONFIGURATION
# ==========================================

MODEL_NAME = "BAAI/bge-small-en-v1.5"
COLLECTION_NAME = "mitre_bge_small_v15"
QDRANT_URL = "http://localhost:6333"

TOP_K = 5
FETCH_LIMIT = 20

# ==========================================
# REQUETES DE TEST
# ==========================================

queries = [
    (
        "SOC-01 - PowerShell suspect",
        "Suspicious PowerShell execution with encoded commands"
    ),
    (
        "SOC-02 - Brute force SSH",
        "Repeated failed SSH login attempts against an administrator account"
    ),
    (
        "SOC-03 - Reconnaissance reseau",
        "Scanning many TCP ports to discover available network services"
    ),
    (
        "SOC-04 - Vol d'identifiants",
        "Dumping credentials and password hashes from Windows LSASS process memory"
    ),
    (
        "SOC-05 - Persistance",
        "Creating a new local user account to maintain persistent access"
    ),
]

# ==========================================
# CHARGEMENT DU MODELE
# ==========================================

print("Chargement du modele d'embeddings...")

embedding_model = SentenceTransformer(
    MODEL_NAME,
    device="cpu"
)

print("Modele charge avec succes.")

# ==========================================
# CONNEXION A QDRANT
# ==========================================

client = QdrantClient(url=QDRANT_URL)

if not client.collection_exists(COLLECTION_NAME):
    raise RuntimeError(
        f"La collection {COLLECTION_NAME} n'existe pas dans Qdrant."
    )

print("Connexion Qdrant reussie.")
print("Collection :", COLLECTION_NAME)

# ==========================================
# RECHERCHE SEMANTIQUE
# ==========================================

for title, query in queries:

    print("\n" + "=" * 65)
    print(title)
    print("=" * 65)

    print("Requete :", query)

    # Transformer la requete en vecteur
    query_vector = embedding_model.encode(
        query,
        normalize_embeddings=True
    ).tolist()

    # Recuperer les passages les plus similaires
    search_result = client.query_points(
        collection_name=COLLECTION_NAME,
        query=query_vector,
        limit=FETCH_LIMIT,
        with_payload=True
    )

    # Eliminer les doublons par identifiant MITRE
    seen_attack_ids = set()
    unique_results = []

    for point in search_result.points:

        payload = point.payload or {}
        attack_id = payload.get("attack_id")

        if not attack_id:
            continue

        if attack_id in seen_attack_ids:
            continue

        seen_attack_ids.add(attack_id)

        unique_results.append({
            "attack_id": attack_id,
            "technique": payload.get("technique", ""),
            "score": point.score,
            "source_url": payload.get("source_url", "")
        })

        if len(unique_results) >= TOP_K:
            break

    # Afficher les 5 techniques distinctes
    if not unique_results:
        print("Aucun resultat trouve.")
        continue

    print("\nTOP 5 DES TECHNIQUES MITRE :\n")

    for rank, result in enumerate(unique_results, start=1):

        print(
            f"{rank}. {result['attack_id']} - "
            f"{result['technique']}"
        )

        print(
            f"   Similarite : {result['score']:.4f}"
        )

        print(
            f"   Source : {result['source_url']}"
        )

        print("-" * 55)

print("\n===== TESTS DE RECHERCHE TERMINES =====")
