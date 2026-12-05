import json
import sys
import urllib.request
from pathlib import Path

PROMPT_PATH = Path("copilot/prompts/extract_v1.txt")
FIXTURES_DIR = Path("fixtures/c1_alerts")
OUTPUT_DIR = Path("results/rag05")

REQUIRED_KEYS = {"problem", "severity", "mitre", "compliance"}
ALLOWED_LEVELS = {"low", "medium", "high", "critical", "unknown"}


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


def validate_extraction(data):
    if not isinstance(data, dict) or set(data) != REQUIRED_KEYS:
        raise ValueError("Champs principaux JSON invalides")

    severity = data["severity"]
    mitre = data["mitre"]
    compliance = data["compliance"]

    if not isinstance(data["problem"], str):
        raise ValueError("problem doit etre une chaine")

    if (
        not isinstance(severity, dict)
        or set(severity) != {"level", "justification"}
        or severity["level"] not in ALLOWED_LEVELS
        or not isinstance(severity["justification"], str)
    ):
        raise ValueError("Structure severity invalide")

    if (
        not isinstance(mitre, dict)
        or set(mitre) != {"tactics", "techniques"}
        or not isinstance(mitre["tactics"], list)
        or not isinstance(mitre["techniques"], list)
        or not all(isinstance(x, str) for x in mitre["tactics"] + mitre["techniques"])
    ):
        raise ValueError("Structure mitre invalide")

    if (
        not isinstance(compliance, dict)
        or set(compliance) != {"observations", "confirmed_violation"}
        or not isinstance(compliance["observations"], list)
        or not all(isinstance(x, str) for x in compliance["observations"])
        or type(compliance["confirmed_violation"]) is not bool
    ):
        raise ValueError("Structure compliance invalide")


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
