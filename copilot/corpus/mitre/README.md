# Corpus MITRE ATT&CK (RAG-02)

**Responsable :** E5 (Chaimaa) · **Mise à jour :** 26/12/2026

| Élément | Valeur |
|---|---|
| Source officielle | https://github.com/mitre-attack/attack-stix-data |
| Fichier d'origine | `enterprise-attack/enterprise-attack-20.1.json` |
| Matrice et version | MITRE ATT&CK Enterprise **20.1** (publiée le 05/11/2026) |
| Corpus ajouté au dépôt | 21/11/2026, commit `9e7fa21` |
| Contenu | **706** techniques et sous-techniques actives, une par fichier `T*.txt` |
| Provenance | `sources.csv` : identifiant, nom, URL, identifiant STIX, fichier d'origine |
| Script | `copilot/prepare_mitre.py` |

Les techniques révoquées ou obsolètes sont exclues. Le fichier JSON d'origine n'est pas versionné, car il est volumineux.

## Vérification

Le 26/12/2026, le fichier officiel 20.1 a été téléchargé de nouveau et le script relancé sur une copie séparée. Les 706 textes et `sources.csv` obtenus sont identiques à ceux du dépôt.

Empreinte SHA-256 du fichier JSON officiel :

```text
539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5
```

## Pourquoi rester en version 20.1

La version 20.2 est parue le 23/12/2026. Le corpus reste en 20.1, car toutes les mesures (RAG-03 à RAG-09) ont été faites avec cette version. Changer de corpus obligerait à réindexer Qdrant et à refaire les mesures.

## Absence de playbook d'évaluation

Ce corpus contient uniquement des descriptions MITRE ATT&CK. Aucun playbook servant à évaluer le copilote n'y figure : les réponses attendues ne sont donc pas données au modèle pendant la recherche. Vérification, qui ne doit rien afficher :

```bash
git grep -il socfortress -- "copilot/corpus/mitre/*.txt"
```

## Licence

Texte repris de `LICENSE.txt`, dans le dépôt officiel de MITRE :

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.
>
> "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

Les textes sont fournis par MITRE « AS IS », sans garantie. Texte complet : https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt
