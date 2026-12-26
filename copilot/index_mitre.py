import re
import uuid
from pathlib import Path

import torch
from nltk.tokenize import RegexpTokenizer
from sentence_transformers import SentenceTransformer
from qdrant_client import QdrantClient, models


ROOT = Path(__file__).resolve().parents[1]
CORPUS_DIR = ROOT / "copilot" / "corpus" / "mitre"

MODEL_NAME = "BAAI/bge-small-en-v1.5"
COLLECTION_NAME = "mitre_bge_small_v15"

VECTOR_SIZE = 384
CHUNK_SIZE = 220
CHUNK_OVERLAP = 35
BATCH_SIZE = 16

QDRANT_URL = "http://localhost:6333"

# Découpage simple en unités séparées par des espaces,
# sans téléchargement supplémentaire de ressources NLTK.
tokenizer_nltk = RegexpTokenizer(r"\S+")


def split_text(text):
    """Découper un document en passages avec chevauchement."""

    tokens = tokenizer_nltk.tokenize(text)
    chunks = []

    step = CHUNK_SIZE - CHUNK_OVERLAP

    for start in range(0, len(tokens), step):
        chunk_tokens = tokens[start:start + CHUNK_SIZE]

        if not chunk_tokens:
            break

        chunks.append(" ".join(chunk_tokens))

        if start + CHUNK_SIZE >= len(tokens):
            break

    return chunks


def extract_metadata(text, filename):
    """Extraire les métadonnées du document MITRE."""

    def get_field(field):
        match = re.search(
            rf"^{re.escape(field)}:\s*(.*)$",
            text,
            flags=re.MULTILINE
        )
        return match.group(1).strip() if match else ""

    return {
        "attack_id": get_field("MITRE ATT&CK ID") or filename.stem,
        "technique": get_field("Technique"),
        "tactics": get_field("Tactics"),
        "source_url": get_field("Source"),
        "source_file": filename.name,
    }


def prepare_documents():
    """Lire les documents MITRE et préparer les chunks."""

    documents = []

    files = sorted(CORPUS_DIR.glob("T*.txt"))

    if not files:
        raise RuntimeError(
            f"Aucun document MITRE trouvé dans {CORPUS_DIR}"
        )

    for file in files:
        text = file.read_text(encoding="utf-8")
        metadata = extract_metadata(text, file)

        for index, chunk in enumerate(split_text(text)):
            documents.append({
                **metadata,
                "chunk_index": index,
                "text": chunk,
            })

    print("Documents MITRE :", len(files))
    print("Chunks préparés :", len(documents))

    return documents


def main():
    documents = prepare_documents()

    print("\nChargement du modèle d'embeddings...")

    embedding_model = SentenceTransformer(
        MODEL_NAME,
        device="cpu"
    )

    client = QdrantClient(url=QDRANT_URL)

    if not client.collection_exists(COLLECTION_NAME):
        client.create_collection(
            collection_name=COLLECTION_NAME,
            vectors_config=models.VectorParams(
                size=VECTOR_SIZE,
                distance=models.Distance.COSINE
            )
        )
        print("Collection Qdrant créée.")
    else:
        print("Collection Qdrant déjà existante.")

    print("\nGénération des embeddings et indexation...")

    for start in range(0, len(documents), BATCH_SIZE):
        batch = documents[start:start + BATCH_SIZE]

        texts = [doc["text"] for doc in batch]

        embeddings = embedding_model.encode(
            texts,
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False
        )

        points = []

        for doc, embedding in zip(batch, embeddings):
            unique_id = str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"{doc['attack_id']}:{doc['chunk_index']}"
            ))

            points.append(
                models.PointStruct(
                    id=unique_id,
                    vector=embedding.tolist(),
                    payload=doc
                )
            )

        client.upsert(
            collection_name=COLLECTION_NAME,
            points=points,
            wait=True
        )

        print(
            f"Chunks indexés : "
            f"{min(start + BATCH_SIZE, len(documents))}"
            f"/{len(documents)}"
        )

    info = client.get_collection(COLLECTION_NAME)

    print("\n===== INDEXATION TERMINÉE =====")
    print("Collection :", COLLECTION_NAME)
    print("Vecteurs enregistrés :", info.points_count)


if __name__ == "__main__":
    main()