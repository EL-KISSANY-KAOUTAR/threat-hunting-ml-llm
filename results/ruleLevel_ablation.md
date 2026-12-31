# ML-11 — Contrôle ciblé de RuleLevel (ablation)

Protocole A relancé **sans `rule_level`**, avec les mêmes étiquettes `a1_class`, le même découpage 80/20 (mêmes alertes, même ordre), la même graine et les mêmes paramètres.

## Provenance

- Données : `fichier data/dataset_v1.csv` (hors Git) ; empreinte des lignes `0df7332b393e133f77e655077998c52489a4349bca1d255edaf781ebab835937` ; fichier SHA-256 `31a3e3988dfc78ff62183fb225d959c733058bb9339a2133ca42473e464ecac0`
- Protocole A de référence : `results/expA` (commit `da96bb872da69029407c9f37dd1ceb53198d9774`), même empreinte des lignes vérifiée
- Commit de ML-11 : `da96bb872da69029407c9f37dd1ceb53198d9774` ; créé le 2026-12-31T19:17:52Z
- Caractéristiques retirées : level__rule_level ; ajoutées : aucune
- Lignes : train = 6564, test = 1642

## Validation croisée (10 plis identiques pour A et ML-11)

| Mesure | A (moyenne) | ML-11 (moyenne) | Écart moyen ML-11 − A | Écart min / max par pli | Plis où ML-11 < A |
|---|---|---|---|---|---|
| accuracy | 0.999 | 0.994 | -0.005 | -0.009 / -0.002 | 10/10 |
| f1_macro | 0.992 | 0.979 | -0.012 | -0.028 / -0.002 | 10/10 |
| precision_macro | 0.999 | 0.992 | -0.007 | -0.018 / -0.001 | 10/10 |
| recall_macro | 0.986 | 0.970 | -0.016 | -0.040 / -0.001 | 10/10 |

## Test (20 %, une seule évaluation)

| Mesure | A | ML-11 |
|---|---|---|
| Exactitude | 0.999 | 0.995 |
| F1 macro | 0.999 | 0.988 |
| F1 low | 1.000 | 0.997 |
| F1 medium | 0.998 | 0.987 |
| F1 high | 1.000 | 0.981 |

## Diagnostics

- Lignes de test dont `rule_description`, vue en entraînement avec une seule classe, porte cette même classe : 57.2% (proche de 100 % : `a1_class` reste déductible sans `rule_level`).
- Exécutions présentes à la fois en entraînement et en test : 14 (131 ligne(s) de test).

## Lecture et limites

- Seul `rule_level` change : l'écart mesure la dépendance du protocole A envers cette variable, toutes choses égales par ailleurs, sur ce découpage.
- Ce contrôle ne corrige ni la cible dérivée des règles Wazuh, ni le mélange d'une même exécution entre entraînement et test : un score élevé sans `rule_level` ne prouve pas une détection indépendante.
- Un seul découpage et 10 plis : un écart moyen de l'ordre de l'écart entre plis n'est pas concluant. Aucun test statistique n'est appliqué.
- Le résultat ne se généralise pas au protocole B (ML-12, facultatif).
