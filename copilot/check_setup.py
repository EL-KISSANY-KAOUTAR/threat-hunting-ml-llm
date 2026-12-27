"""Verifier l'installation du copilote sur un PC, sans rien modifier.

    copilot\\.venv\\Scripts\\python.exe copilot\\check_setup.py
"""

import json
import sys
import urllib.request
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OLLAMA = "http://127.0.0.1:11434"
QDRANT = "http://127.0.0.1:6333"
MODEL = "qwen3:8b"
MODEL_ID = "500a1f067a9f"
COLLECTION = "mitre_bge_small_v15"
POINTS = 943


def http_json(url, data=None, timeout=10):
    body = json.dumps(data).encode() if data is not None else None
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def check_packages():
    wrong = []
    for line in (ROOT / "copilot" / "requirements.txt").read_text(encoding="utf-8").splitlines():
        name, separator, expected = line.strip().partition("==")
        if not separator or name.startswith("#"):
            continue
        try:
            found = version(name).split("+")[0]
        except PackageNotFoundError:
            found = "absent"
        if found != expected:
            wrong.append(f"{name} {found} (attendu {expected})")
    return not wrong, "; ".join(wrong) or "versions conformes"


def check_bge():
    from sentence_transformers import SentenceTransformer

    model = SentenceTransformer("BAAI/bge-small-en-v1.5", device="cpu", local_files_only=True)
    size = len(model.encode("test"))
    return size == 384, f"vecteurs de taille {size}"


def check_qdrant():
    found = http_json(QDRANT)["version"]
    count = http_json(f"{QDRANT}/collections/{COLLECTION}")["result"]["points_count"]
    return found == "1.20.2" and count == POINTS, f"version {found}, {count} points"


def check_model():
    models = {m["name"]: m["digest"][:12] for m in http_json(f"{OLLAMA}/api/tags")["models"]}
    found = models.get(MODEL, "absent")
    return found == MODEL_ID, f"{MODEL} : {found} (attendu {MODEL_ID})"


def check_gpu():
    # Une requete sans prompt charge seulement le modele en memoire.
    http_json(f"{OLLAMA}/api/generate",
              {"model": MODEL, "options": {"num_ctx": 4096}}, timeout=300)
    loaded = next(m for m in http_json(f"{OLLAMA}/api/ps")["models"] if m["name"] == MODEL)
    share = round(100 * loaded.get("size_vram", 0) / loaded["size"])
    return share == 100, f"{share} % du modele dans la carte graphique"


def main():
    print("Python", sys.version.split()[0])
    failed = False
    for name, check, required in [
        ("Paquets", check_packages, True),
        ("BGE", check_bge, True),
        ("Qdrant", check_qdrant, True),
        ("Modele Qwen3", check_model, True),
        ("Carte graphique", check_gpu, False),
    ]:
        try:
            ok, detail = check()
        except Exception as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        failed = failed or (required and not ok)
        print(f"[{'OK' if ok else 'ERREUR' if required else 'ATTENTION'}] {name} : {detail}")
    print("Installation prete." if not failed else "Installation incomplete.")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
