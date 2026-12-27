"""VAL-04 : mesurer les guides C5 archives.

    py -3.11 eval/eval_copilot.py results/copilot/val04
    py -3.11 eval/eval_copilot.py results/copilot/val04 --refs eval/references

--refs : dossier contenant <meme nom que le C5>.txt (texte de reference, meme langue que le guide).
"""

import argparse
import json
import statistics
from pathlib import Path


def summarize(documents):
    """Indicateurs calcules sans modele."""
    done = [d for d in documents if d["status"] == "done"]
    times = [d["latency_s"] for d in documents if d["latency_s"] is not None]
    return {
        "guides": len(documents),
        "done": len(done),
        "error": len(documents) - len(done),
        "latence_mediane_s": round(statistics.median(times), 2) if times else None,
        "latence_max_s": max(times) if times else None,
        "erreurs": [d["error_msg"] for d in documents if d["status"] == "error"],
    }


def cosine_scores(guides, references, model_name):
    from sentence_transformers import SentenceTransformer

    model = SentenceTransformer(model_name, device="cpu", local_files_only=True)
    a = model.encode(guides, normalize_embeddings=True)
    b = model.encode(references, normalize_embeddings=True)
    return [round(float((x * y).sum()), 4) for x, y in zip(a, b)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--refs", type=Path)
    parser.add_argument("--model", default="BAAI/bge-small-en-v1.5")
    args = parser.parse_args()

    paths = sorted(args.folder.glob("*.json"))
    if not paths:
        raise SystemExit("Aucun document C5 trouve.")
    documents = [json.loads(p.read_text(encoding="utf-8")) for p in paths]

    for path, d in zip(paths, documents):
        print(path.stem, d["status"], d["latency_s"], d["error_msg"] or "")
    print(json.dumps(summarize(documents), ensure_ascii=False, indent=2))

    if args.refs:
        pairs = [
            (p.stem, d["guide"], (args.refs / f"{p.stem}.txt").read_text(encoding="utf-8"))
            for p, d in zip(paths, documents)
            if d["status"] == "done" and (args.refs / f"{p.stem}.txt").exists()
        ]
        if not pairs:
            raise SystemExit("Aucune paire guide/reference a comparer.")
        names, guides, references = zip(*pairs)
        for name, score in zip(names, cosine_scores(list(guides), list(references), args.model)):
            print("cosinus", name, score)


if __name__ == "__main__":
    main()
