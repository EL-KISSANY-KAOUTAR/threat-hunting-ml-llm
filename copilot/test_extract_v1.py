import json
import sys
import urllib.request
from pathlib import Path

from extraction_schema import validate_extraction

PROMPT_PATH = Path("copilot/prompts/extract_v1.txt")
FIXTURES_DIR = Path("fixtures/c1_alerts")
OUTPUT_DIR = Path("results/rag05")


def extract_alert(path):
    alert = json.loads(path.read_text(encoding="utf-8-sig"))
    prompt = PROMPT_PATH.read_text(encoding="utf-8-sig")

    payload = {
        "model": "qwen3:8b",
        "messages": [
            {"role": "system", "content": prompt},
            {"role": "user", "content": json.dumps(alert, ensure_ascii=False)}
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

    request = urllib.request.Request(
        "http://127.0.0.1:11434/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=600) as response:
        result = json.load(response)

    content = result["message"]["content"]
    extracted = json.loads(content)
    validate_extraction(extracted)

    return extracted


def main():
    paths = sorted(FIXTURES_DIR.glob("*.json"))
    if len(paths) != 6:
        raise RuntimeError(f"6 fixtures attendues, {len(paths)} trouvees")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    selected = paths if "--all" in sys.argv else paths[-1:]

    for path in selected:
        print("Analyse :", path.name, flush=True)
        extraction = extract_alert(path)

        output = OUTPUT_DIR / path.name
        output.write_text(
            json.dumps(extraction, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )
        print("JSON valide :", output, flush=True)


if __name__ == "__main__":
    main()
