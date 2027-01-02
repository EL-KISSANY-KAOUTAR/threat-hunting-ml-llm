"""[ARTIFICIEL] Jeu de donnees du smoke test ML-02.

Lignes conformes au contrat C3, ENTIEREMENT INVENTEES et deterministes (aucun
tirage aleatoire) : elles servent seulement a verifier que le banc
d'entrainement fonctionne de bout en bout. Elles ne proviennent ni du labo,
ni de la verite terrain C2, et ne permettent AUCUNE conclusion sur les
performances reelles.

Reperes :
- toutes les descriptions commencent par "[ARTIFICIEL]" ;
- les alert_id commencent par 1799 ; les run_id par "ART-" ;
- campagne 1 = train, campagne 2 = test (comme le futur protocole B, sans en
  etre l'implementation) ;
- quelques lignes unlabeled, validation et unassigned verifient qu'elles sont
  exclues ou ignorees, jamais reaffectees.
"""
from __future__ import annotations

DATA_ORIGIN = (
    "ARTIFICIEL : ml/smoke_data.py, lignes C3 inventees et deterministes ; "
    "ni labo, ni verite terrain"
)

# Mot present UNIQUEMENT dans le test : sert a verifier que transform n'apprend rien.
TEST_ONLY_WORD = "motartificielvuseulemententest"

_ATTACK = [  # (rule_level, description, groups, mitre, command_line)
    (12, "[ARTIFICIEL] PowerShell executed with an encoded command",
     ["sysmon", "sysmon_eid1_detections", "windows"], ["T1059.001"],
     "powershell.exe -NoProfile -EncodedCommand QQBSAFQASQBGAEkAQwBJAEUATAA="),
    (10, "[ARTIFICIEL] Discovery command executed",
     ["sysmon", "sysmon_eid1_detections", "windows"], ["T1033"],
     "cmd.exe /c whoami /all"),
    (11, "[ARTIFICIEL] Scheduled task created",
     ["sysmon", "sysmon_eid1_detections", "windows"], ["T1053.005"],
     "schtasks.exe /create /tn artificiel /tr notepad.exe /sc once /st 23:59"),
    (10, "[ARTIFICIEL] Multiple SSH authentication failures",
     ["syslog", "sshd", "authentication_failures"], ["T1110.001"], None),
]
_BENIGN = [
    (3, "[ARTIFICIEL] Windows Logon Success",
     ["windows", "windows_security", "authentication_success"], ["T1078"], None),
    (4, "[ARTIFICIEL] Process creation by user application",
     ["sysmon", "windows"], [],
     "notepad.exe C:\\Users\\analyst\\Documents\\notes.txt"),
    (3, "[ARTIFICIEL] Process creation by user application",
     ["sysmon", "windows"], [], "explorer.exe /select,C:\\Users\\analyst\\Desktop"),
    (5, "[ARTIFICIEL] PAM login session opened",
     ["pam", "syslog", "authentication_success"], ["T1078"], None),
]


def _a1_class(level: int) -> str:
    return "low" if level <= 6 else "medium" if level <= 11 else "high"


def _row(n: int, template, *, label_gt, split, campaign, run_id, day, command=None,
         id_prefix: str = "1799"):
    level, description, groups, mitre, cmd = template
    cmd = cmd if command is None else command
    linux = "syslog" in groups
    return {
        "alert_id": f"{id_prefix}{n:06d}.{n:06d}",
        "timestamp": f"2026-11-{day:02d}T{8 + n % 10:02d}:{(7 * n) % 60:02d}:00.000+0000",
        "agent_name": "ubuntu2204" if linux else "SOC-ENDPOINT",
        "rule_id": str(990000 + n),
        "rule_level": level,
        "rule_description": description,
        "rule_groups": list(groups),
        "mitre_ids": list(mitre),
        "event_id": None if linux else ("1" if cmd else "4624"),
        "command_line": None if linux else cmd,
        "image": None,
        "parent_image": None,
        "user": None,
        "run_id": run_id,
        "campaign": campaign,
        "label_gt": label_gt,
        "a1_class": _a1_class(level),
        "split": split,
    }


def make_smoke_rows() -> list[dict]:
    """Retourne les lignes C3 artificielles (toujours les memes, dans le meme ordre).

    train : 8 attack + 8 benign (campagne 1)  ; test : 4 attack + 4 benign (campagne 2)
    + 3 unlabeled (2 en train, 1 en test), 1 validation, 1 unassigned.
    """
    rows, n = [], 0
    plan = [("train", 1, 26, 2), ("test", 2, 27, 1)]  # split, campagne, jour, repetitions
    for split, campaign, day, reps in plan:
        for _ in range(reps):
            for label, templates in (("attack", _ATTACK), ("benign", _BENIGN)):
                for t in templates:
                    n += 1
                    rows.append(_row(n, t, label_gt=label, split=split, campaign=campaign,
                                     run_id=f"ART-R{campaign}{'A' if label == 'attack' else 'B'}",
                                     day=day))
    # Une ligne de test contient un mot jamais vu a l'entrainement.
    for r in rows:
        if r["split"] == "test" and r["label_gt"] == "attack" and r["command_line"]:
            r["command_line"] = f"{r['command_line']} {TEST_ONLY_WORD}"
            break
    # Lignes hors fenetre : unlabeled (pas de run_id), jamais converties en benign.
    for split, day in (("train", 26), ("train", 26), ("test", 27)):
        n += 1
        rows.append(_row(n, _BENIGN[1], label_gt="unlabeled", split=split, campaign=None,
                         run_id=None, day=day, command="svchost.exe -k artificiel"))
    # Lignes qui ne doivent etre ni en train ni en test.
    n += 1
    rows.append(_row(n, _ATTACK[1], label_gt="attack", split="validation", campaign=99,
                     run_id="ART-R99A", day=28))
    n += 1
    rows.append(_row(n, _BENIGN[0], label_gt="benign", split="unassigned", campaign=1,
                     run_id="ART-R1B", day=26))
    return rows


# --------------------------------------------------------------------------- protocole B
PROTOCOL_B_DATA_ORIGIN = (
    "ARTIFICIEL : ml/smoke_data.py:make_protocol_b_rows, lignes C3 inventees et "
    "deterministes pour tester le protocole B ; ni labo, ni verite terrain"
)


def make_protocol_b_rows() -> list[dict]:
    """[ARTIFICIEL] Lignes C3 pour tester le protocole B (ML-05). Deterministes.

    Repartition voulue (alert_id en 1798..., run_id en ART-B-...) :
    - campagnes 1 et 2 : 4 attack + 4 benign chacune ; campagne 3 : 4 + 4 ;
    - campagne 99 (validation V) : 1 attack + 1 benign, jamais en train ni en test ;
    - 3 lignes unlabeled (campaign = None) ;
    - INCOHERENCES VOLONTAIRES de la colonne split, pour verifier qu'elles sont signalees :
      * une ligne de campagne 3 avec split = train (desaccord avec le protocole B) ;
      * une ligne de campagne 99 avec split = test (campagne V sans split validation) ;
      * une ligne de campagne 2 avec split = validation (reservee hors campagne 99) ;
    - un mot present uniquement en campagne 3 (TEST_ONLY_WORD).
    Les autres lignes etiquetees ont split = unassigned (jeu non encore decoupe).
    """
    rows, n = [], 0

    def add(template, **kw):
        nonlocal n
        n += 1
        rows.append(_row(n, template, id_prefix="1798", **kw))

    for campaign, day in ((1, 26), (2, 27), (3, 28)):
        for label, templates in (("attack", _ATTACK), ("benign", _BENIGN)):
            for t in templates:
                add(t, label_gt=label, split="unassigned", campaign=campaign,
                    run_id=f"ART-B-R{campaign}{'A' if label == 'attack' else 'B'}", day=day)
    for label, t in (("attack", _ATTACK[0]), ("benign", _BENIGN[0])):
        add(t, label_gt=label, split="validation", campaign=99,
            run_id=f"ART-B-R99{'A' if label == 'attack' else 'B'}", day=29)
    for split in ("train", "test", "unassigned"):
        add(_BENIGN[1], label_gt="unlabeled", split=split, campaign=None, run_id=None, day=27,
            command="svchost.exe -k artificiel")

    by_campaign = lambda c, lbl: [r for r in rows if r["campaign"] == c and r["label_gt"] == lbl]  # noqa: E731
    by_campaign(3, "benign")[0]["split"] = "train"
    by_campaign(99, "attack")[0]["split"] = "test"
    by_campaign(2, "benign")[0]["split"] = "validation"
    for r in by_campaign(3, "attack"):
        if r["command_line"]:
            r["command_line"] = f"{r['command_line']} {TEST_ONLY_WORD}"
            break
    return rows


# --------------------------------------------------------------------------- protocole A
PROTOCOL_A_DATA_ORIGIN = (
    "ARTIFICIEL : ml/smoke_data.py:make_protocol_a_rows, lignes C3 inventees et "
    "deterministes pour tester le protocole A ; ni labo, ni verite terrain"
)
# Effectifs voulus par classe a1_class (desequilibres pour que SMOTE ait un role).
PROTOCOL_A_CLASS_SIZES = {"low": 40, "medium": 25, "high": 15}
_A_LEVELS = {"low": (3, 4, 5, 6), "medium": (7, 9, 10, 11), "high": (12, 13, 15)}
_A_TEMPLATES = {"low": _BENIGN, "medium": _ATTACK[1:], "high": _ATTACK[:1]}


def make_protocol_a_rows() -> list[dict]:
    """[ARTIFICIEL] Lignes C3 pour tester le protocole A (ML-04). Deterministes.

    - 80 lignes utilisables : low 40, medium 25, high 15 (a1_class coherente avec rule_level) ;
    - 1 ligne low sur 5 est ``unlabeled`` (campaign = None) : elle RESTE dans le protocole A,
      dont la cible a1_class existe pour toute alerte ;
    - les autres sont etiquetees (low -> benign, medium/high -> attack), campagnes 1 a 3 ;
    - 3 lignes de campagne 99 avec split=validation (une par classe) : jamais utilisees ;
    - aucune ambiguite de validation (les cas ambigus sont construits dans les tests).
    """
    rows, n = [], 0
    for cls, size in PROTOCOL_A_CLASS_SIZES.items():
        templates, levels = _A_TEMPLATES[cls], _A_LEVELS[cls]
        for i in range(size):
            n += 1
            level, desc, groups, mitre, cmd = templates[i % len(templates)]
            level = levels[i % len(levels)]
            template = (level, desc, groups, mitre, f"{cmd} /n{i}" if cmd else None)
            campaign = 1 + i % 3
            if cls == "low" and i % 5 == 4:
                label, run_id, campaign = "unlabeled", None, None
            else:
                label = "benign" if cls == "low" else "attack"
                run_id = f"ART-A-R{campaign}{'A' if label == 'attack' else 'B'}"
            rows.append(_row(n, template, label_gt=label, split="unassigned", campaign=campaign,
                             run_id=run_id, day=26 + (campaign or 0), id_prefix="1797"))
    for cls in PROTOCOL_A_CLASS_SIZES:
        n += 1
        level, desc, groups, mitre, cmd = _A_TEMPLATES[cls][0]
        rows.append(_row(n, (_A_LEVELS[cls][0], desc, groups, mitre, cmd),
                         label_gt="benign" if cls == "low" else "attack", split="validation",
                         campaign=99, run_id=f"ART-A-R99{cls[0].upper()}", day=29, id_prefix="1797"))
    return rows
