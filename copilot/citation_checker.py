import re


def check_citations(guide, sources):
    """
    Verifie les references citees dans un guide SOC.

    sources : liste de dictionnaires contenant une cle "ref".
    Exemple : [{"ref": "S1"}, {"ref": "S2"}].
    """
    if not isinstance(guide, str):
        raise TypeError("Le guide doit etre une chaine.")

    allowed = {
        source["ref"]
        for source in sources
    }

    citations = re.findall(r"\[S\d+\]", guide)
    malformed = re.findall(r"\(S\d+\)", guide)

    invalid = [
        citation
        for citation in citations
        if citation[1:-1] not in allowed
    ]

    invalid.extend(malformed)

    return {
        "passed": bool(citations) and not invalid,
        "n_citations": len(citations),
        "invalid_citations": invalid
    }


if __name__ == "__main__":
    sources = [{"ref": "S1"}, {"ref": "S2"}, {"ref": "S3"}]

    tests = {
        "valid": "Investigation SSH [S1] et controle [S2].",
        "unknown": "Technique non fournie [S4].",
        "malformed": "Reference incorrecte (S1).",
        "missing": "Guide sans reference."
    }

    for name, guide in tests.items():
        result = check_citations(guide, sources)
        print(name, ":", result)

    assert check_citations(tests["valid"], sources)["passed"]
    assert not check_citations(tests["unknown"], sources)["passed"]
    assert not check_citations(tests["malformed"], sources)["passed"]
    assert not check_citations(tests["missing"], sources)["passed"]

    print("Tests du verificateur reussis.")


def check_mitre_ids(guide, sources):
    """
    Controle les identifiants MITRE mentionnes dans le guide.

    Accepte les identifiants presents dans les sources
    et leurs techniques parentes explicites.

    Ne garantit pas la pertinence semantique des hypotheses.
    """
    if not isinstance(guide, str):
        raise TypeError("Le guide doit etre une chaine.")

    mentioned = set(
        re.findall(r"(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])", guide)
    )

    allowed = set()

    for source in sources:
        attack_id = source.get("attack_id", "")
        if re.fullmatch(r"T\d{4}(?:\.\d{3})?", attack_id):
            allowed.add(attack_id)
            allowed.add(attack_id.split(".")[0])

    unsupported = sorted(mentioned - allowed)

    return {
        "passed": not unsupported,
        "mentioned_ids": sorted(mentioned),
        "unsupported_ids": unsupported
    }
