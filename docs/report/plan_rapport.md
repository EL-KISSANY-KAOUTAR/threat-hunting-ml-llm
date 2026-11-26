# Plan du rapport et liste de contrôle des sections (DOC-01)

**Responsable :** E3 (Fatima Ezzahra) · **Relectrice prévue :** E2 (Sara), qui consolide le rapport (REL-01)
**État :** brouillon du 23/11/2026, **non encore relu ni accepté par E2** (critère de fin : acceptation par E2 le mer 25 nov).
Source : planning d'exécution, version finale du 18/11/2026 (sections 2, 11 et annexe A).

## 1. Modèle du rapport

- Le modèle de l'école est repris **tel quel**. Fichier du modèle et emplacement : **À confirmer**, car il n'est pas dans le dépôt.
- Format du rapport, durée de la soutenance et date officielle de remise : **À confirmer** par la réponse du professeur (GOV-01, voir `docs/decisions/D1_perimetre_A1_A2.md`).
- Articles de référence : A1 (Chamkar et al., 2025) et A2 (SERC, Ismail et al., 2025). Format des références : **À confirmer** par l'équipe.

## 2. Plan et responsabilités

| N° | Section | Ticket | Autrice | Relectrice (fiche) | Échéance |
|---|---|---|---|---|---|
| — | Résumé, conclusion, tableau des contributions | REL-01 (assemblage) | E2 pour l'assemblage ; rédaction du résumé et de la conclusion : **À confirmer** | — | **À confirmer** |
| 1 | Introduction, état de l'art, tableau reproduction / adaptation / extension | DOC-03 | E2 | E5 (lun 30) | mer 2 déc |
| 2 | Laboratoire et scénarios d'attaque | DOC-02 | E1 | E5 (ven 4) | mer 2 déc |
| 3 | Méthode ML supervisée : caractéristiques, étiquettes, découpages, contrôles de fuite, écarts avec A1 | DOC-04 | E3 | E4 (mer 2) | mer 2 déc |
| 4 | Méthode non supervisée | DOC-05 | E4 | **À confirmer** | mer 2 déc |
| 5 | Méthode du copilote : corpus, embeddings, prompts, citations, écarts avec SERC | DOC-06 | E5 | E4 (ven 4) | mer 2 déc |
| 6 | Résultats ML et discussion : protocoles A et B, contrôle RuleLevel (ML-11) | DOC-07 | E3 | E4 (lun 7) | lun 7 déc, 18 h |
| 7 | Résultats du copilote et comparaison avec SERC | DOC-09 | E5 | E1 (lun 7) | lun 7 déc, 18 h |
| 8 | Limites et menaces à la validité | DOC-08 | E4 | E5 (lun 7) | lun 7 déc, 18 h |
| — | Consolidation : contrôle d'entrée, numérotation, références, export | REL-01 | E2 | — | S3 |
| — | Relecture finale : chiffres comparés aux fichiers de résultats | REL-03 | E5 | — | S3 |

L'ordre des sections dans le document final suivra le modèle de l'école ; ce tableau fixe seulement le contenu et les responsabilités.

### Règles d'interprétation à respecter partout

- A et B sont **deux protocoles expérimentaux** : ils changent à la fois les étiquettes, la présence de RuleLevel et le découpage. **L'écart A − B n'isole ni l'effet de RuleLevel ni la fuite de données.**
- ML-11 (A sans RuleLevel, mêmes étiquettes, découpage, graine et paramètres) mesure la dépendance de A envers RuleLevel.
- Une technique MITRE n'est pas une preuve d'attaque ; un point isolé par DBSCAN n'est pas une attaque.
- Aucune métrique inventée ; aucun résultat issu des fixtures ou du smoke test (données artificielles).

## 3. Liste de contrôle d'entrée d'une section

Appliquée par E2 au contrôle d'entrée (REL-01). Chaque autrice la coche avant de remettre sa section.

- [ ] Texte complet, rédigé dans le modèle de l'école
- [ ] Figures et tableaux numérotés, avec légende et source
- [ ] Chaque résultat chiffré est rattaché à un fichier de `results/` (avec l'empreinte du jeu de données, la graine et les paramètres)
- [ ] Références au format convenu
- [ ] Chaque composant est marqué **reproduction**, **adaptation** ou **extension** (par rapport à A1 / A2)
- [ ] Chaque écart avec A1 ou A2 est signalé et expliqué
- [ ] Aucune conclusion non démontrée, en particulier sur l'écart A/B
- [ ] Les limites non bloquantes sont décrites et ont été acceptées par l'équipe
- [ ] Relue par la relectrice indiquée dans la fiche (**jamais E2**), relecture consignée
- [ ] Une ligne ajoutée dans `docs/report/evidence_log.md` pour chaque preuve citée
- [ ] Remise à l'échéance : sections du S2 le mer 2 déc ; sections du S3 le lun 7 déc à 18 h

## 4. Journal des preuves

Le journal est `docs/report/evidence_log.md` (emplacement indiqué par le modèle de pull request ; le planning écrit `docs/evidence_log.md` : **à harmoniser**). Une ligne par preuve : date, ticket, autrice, preuve, emplacement, état de relecture.

## 5. Points à confirmer

1. Le fichier du modèle de l'école et son emplacement.
2. Qui rédige le résumé et la conclusion.
3. La relectrice de DOC-05.
4. Le format des références.
5. Le chemin du journal des preuves (`docs/report/` ou `docs/`).
6. Le format du rapport et la date de remise (réponse du professeur, GOV-01).
