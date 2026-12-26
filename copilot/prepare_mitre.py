import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data" / "raw" / "enterprise-attack-20.1.json"
OUTPUT = ROOT / "copilot" / "corpus" / "mitre"
PROVENANCE = OUTPUT / "sources.csv"

OUTPUT.mkdir(parents=True, exist_ok=True)

with SOURCE.open("r", encoding="utf-8") as f:
    stix_data = json.load(f)

techniques = []

for obj in stix_data["objects"]:
    # Garder uniquement les techniques actives
    if obj.get("type") != "attack-pattern":
        continue

    if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
        continue

    # Récupérer l'identifiant officiel MITRE, ex. T1059.001
    attack_id = None
    attack_url = None

    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            candidate = ref.get("external_id", "")
            if re.fullmatch(r"T\d{4}(?:\.\d{3})?", candidate):
                attack_id = candidate
                attack_url = ref.get("url")
                break

    if not attack_id:
        continue

    name = obj.get("name", "")
    description = obj.get("description", "")

    tactics = [
        phase.get("phase_name", "")
        for phase in obj.get("kill_chain_phases", [])
        if phase.get("kill_chain_name") == "mitre-attack"
    ]

    document = (
        f"MITRE ATT&CK ID: {attack_id}\n"
        f"Technique: {name}\n"
        f"Tactics: {', '.join(tactics)}\n"
        f"Source: {attack_url or ''}\n\n"
        f"Description:\n{description}\n"
    )

    (OUTPUT / f"{attack_id}.txt").write_text(
        document, encoding="utf-8"
    )

    techniques.append({
        "attack_id": attack_id,
        "name": name,
        "source_url": attack_url or "",
        "stix_id": obj.get("id", ""),
        "source_file": SOURCE.name,
    })

with PROVENANCE.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=[
            "attack_id",
            "name",
            "source_url",
            "stix_id",
            "source_file",
        ],
    )
    writer.writeheader()
    writer.writerows(sorted(
        techniques, key=lambda item: item["attack_id"]
    ))

print(f"Techniques extraites : {len(techniques)}")
print(f"Documents générés dans : {OUTPUT}")
print(f"Provenance enregistrée : {PROVENANCE}")