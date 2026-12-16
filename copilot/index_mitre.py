import argparse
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


# RAG-08 (E3) : corpus NIST CSF 2.0 et SP 800-61r3, produits par
# copilot/prepare_nist_ir.py. Même découpage et même modèle que MITRE.
# Les champs "collection", "doc_id", "title" et "source_url" fournissent
# directement les champs de C5.sources (collection, chunk_id, title, url).

def _header_field(text, field):
    match = re.search(
        rf"^{re.escape(field)}:\s*(.*)$",
        text,
        flags=re.MULTILINE
    )
    return match.group(1).strip() if match else ""


def extract_metadata_nist(text, filename):
    """Métadonnées d'une catégorie NIST CSF 2.0 (ex. DE.CM)."""

    csf_id = _header_field(text, "NIST CSF 2.0 ID") or filename.stem
    category = _header_field(text, "Category")

    return {
        "collection": "nist",
        "doc_id": csf_id,
        "csf_id": csf_id,
        "title": f"{csf_id} {category}".strip(),
        "category": category,
        "function": _header_field(text, "Function"),
        "source_url": _header_field(text, "Source"),
        "source_file": filename.name,
    }


def extract_metadata_ir(text, filename):
    """Métadonnées d'une section du NIST SP 800-61r3 (ex. 2.2)."""

    section = _header_field(text, "Section")

    return {
        "collection": "ir",
        "doc_id": filename.stem,
        "section": section.split(" ", 1)[0],
        "title": f"NIST SP 800-61r3 {section}".strip(),
        "document": _header_field(text, "Document"),
        "source_url": _header_field(text, "Source"),
        "source_file": filename.name,
    }


# Profils de corpus. "mitre" reprend exactement le comportement d'origine :
# même motif de fichiers, même collection, mêmes métadonnées, mêmes
# identifiants de points.
CORPORA = {
    "mitre": {
        "dir": CORPUS_DIR,
        "pattern": "T*.txt",
        "collection": COLLECTION_NAME,
        "metadata": extract_metadata,
        "id_key": "attack_id",
        "label": "MITRE",
    },
    "nist": {
        "dir": ROOT / "copilot" / "corpus" / "nist",
        "pattern": "*.txt",
        "collection": "nist_bge_small_v15",
        "metadata": extract_metadata_nist,
        "id_key": "doc_id",
        "label": "NIST CSF 2.0",
    },
    "ir": {
        "dir": ROOT / "copilot" / "corpus" / "ir",
        "pattern": "*.txt",
        "collection": "ir_bge_small_v15",
        "metadata": extract_metadata_ir,
        "id_key": "doc_id",
        "label": "NIST SP 800-61r3",
    },
}


def point_id(doc, id_key):
    """Identifiant déterministe : même passage, même identifiant de point."""

    return str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"{doc[id_key]}:{doc['chunk_index']}"
    ))


def prepare_documents(corpus="mitre"):
    """Lire les documents d'un corpus et préparer les chunks."""

    profile = CORPORA[corpus]
    documents = []

    files = sorted(profile["dir"].glob(profile["pattern"]))

    if not files:
        raise RuntimeError(
            f"Aucun document {profile['label']} trouvé dans {profile['dir']}"
        )

    for file in files:
        text = file.read_text(encoding="utf-8")
        metadata = profile["metadata"](text, file)

        for index, chunk in enumerate(split_text(text)):
            documents.append({
                **metadata,
                "chunk_index": index,
                "text": chunk,
            })

    print(f"Documents {profile['label']} :", len(files))
    print("Chunks préparés :", len(documents))

    return documents


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Indexer un corpus du copilote dans Qdrant."
    )
    parser.add_argument(
        "--corpus",
        choices=sorted(CORPORA),
        default="mitre",
        help="Corpus à indexer (défaut : mitre, comportement d'origine).",
    )
    parser.add_argument(
        "--qdrant-url",
        default=QDRANT_URL,
        help=f"URL du serveur Qdrant (défaut : {QDRANT_URL}).",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    documents = prepare_documents(args.corpus)

    print("\nChargement du modèle d'embeddings...")

    embedding_model = SentenceTransformer(
        MODEL_NAME,
        device="cpu"
    )

    client = QdrantClient(url=args.qdrant_url)

    index_documents(client, embedding_model, documents, args.corpus)


def index_documents(client, embedding_model, documents, corpus="mitre"):
    """Créer la collection si elle manque, puis insérer les passages."""

    profile = CORPORA[corpus]
    collection_name = profile["collection"]

    if not client.collection_exists(collection_name):
        client.create_collection(
            collection_name=collection_name,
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
            unique_id = point_id(doc, profile["id_key"])

            points.append(
                models.PointStruct(
                    id=unique_id,
                    vector=embedding.tolist(),
                    payload=doc
                )
            )

        client.upsert(
            collection_name=collection_name,
            points=points,
            wait=True
        )

        print(
            f"Chunks indexés : "
            f"{min(start + BATCH_SIZE, len(documents))}"
            f"/{len(documents)}"
        )

    info = client.get_collection(collection_name)

    print("\n===== INDEXATION TERMINÉE =====")
    print("Collection :", collection_name)
    print("Vecteurs enregistrés :", info.points_count)

    return info.points_count


if __name__ == "__main__":
    main()