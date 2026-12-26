"""Schema JSON attendu de l'extraction SERC (RAG-05)."""

REQUIRED_KEYS = {"problem", "severity", "mitre", "compliance"}
ALLOWED_LEVELS = {"low", "medium", "high", "critical", "unknown"}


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
