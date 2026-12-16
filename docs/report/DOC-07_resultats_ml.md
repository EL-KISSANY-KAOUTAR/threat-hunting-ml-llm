# Section 6 — Résultats ML et discussion (DOC-07)

**Autrice :** E3 (Fatima Ezzahra) · **Relectrice prévue :** E4 (Kawtar) · **État :** structure du 15/12/2026, **non relue, sans résultat**. La remise était prévue le lun 7 déc à 18 h ; l'intégration de cette section au rapport (REL-01, E2) est à décider par l'équipe.

**Sources :** DOC-04 (méthode), les fichiers de `results/` (aucun n'existe à ce jour), `docs/report/evidence_log.md`, le planning final et l'article A1 (tableau 5).

**Règle de rédaction.** Chaque emplacement `[RÉSULTAT INDISPONIBLE …]` indique le fichier et la clé JSON d'où la valeur doit être recopiée, sans arrondi autre que trois décimales. Aucune valeur ne figure ici tant que le fichier n'existe pas. Les résultats sur données artificielles (tests, smoke test) n'y figurent jamais. La relecture finale (REL-03, E5) compare chaque chiffre à son fichier.

**État au 15/12/2026.** Les campagnes 1, 2, 3 et V ne sont pas jouées (PR #23, `PLANNED_NOT_EXECUTED`). Il n'existe ni jeu gelé, ni `results/expA`, ni `results/expB`, ni `rf_v1`, ni évaluation sur V (DOC-04, § 3.2). Le code de toutes les étapes est prêt et testé sur données artificielles.

---

## 6.1 Données évaluées

| Élément | Valeur | Source |
|---|---|---|
| Fichier du jeu gelé et SHA-256 | [RÉSULTAT INDISPONIBLE] | `results/reception/reception_dataset_v1.json` |
| Lignes, par `label_gt` et par `a1_class` | [RÉSULTAT INDISPONIBLE] | idem ; fiche du jeu (E2) |
| Lignes de V (campagne 99) et leurs exécutions | [RÉSULTAT INDISPONIBLE] | `results/ml09/final_ml.json`, clé `validation_set` |
| Statut du contrôle préalable et éligibilité de A et de B | [RÉSULTAT INDISPONIBLE] | `results/precheck/precheck_dataset_v1.json` |

Si un protocole n'est pas éligible, la raison exacte du contrôle préalable est recopiée ici, et le protocole est déclaré **non réalisé**, sans en changer les exigences.

## 6.2 Protocole A (reproduction du protocole de A1)

Cible `a1_class` (low / medium / high), `rule_level` en entrée, découpage aléatoire stratifié 80/20 par alerte, SMOTE dans chaque pli, Random Forest de 100 arbres.

**Tableau 6.1 — Validation croisée (10 plis, 80 %)**

| Mesure | Moyenne | Écart-type | Source |
|---|---|---|---|
| F1 macro | [RÉSULTAT INDISPONIBLE] | [RÉSULTAT INDISPONIBLE] | `results/expA/metrics.json`, `cross_validation.f1_macro` |
| Précision macro | [RÉSULTAT INDISPONIBLE] | [RÉSULTAT INDISPONIBLE] | `cross_validation.precision_macro` |
| Rappel macro | [RÉSULTAT INDISPONIBLE] | [RÉSULTAT INDISPONIBLE] | `cross_validation.recall_macro` |
| Exactitude | [RÉSULTAT INDISPONIBLE] | [RÉSULTAT INDISPONIBLE] | `cross_validation.accuracy` |

**Tableau 6.2 — Test (20 %, une seule évaluation)** : précision, rappel, F1 et support par classe, exactitude et matrice de confusion. [RÉSULTAT INDISPONIBLE] Source : `results/expA/metrics.json`, clé `test`.

**Transparence sur la fuite connue** : nombre d'exécutions présentes en entraînement et en test, et lignes de test concernées. [RÉSULTAT INDISPONIBLE] Source : `leakage_transparency`.

**Lecture attendue.** `a1_class` est dérivée de `rule_level`, aussi en entrée : un score élevé est attendu. Il mesure la reproduction du protocole de A1 sur nos données, pas une capacité de détection indépendante.

## 6.3 Protocole B (adapté au laboratoire)

Cible `label_gt` (attack / benign) issue de la vérité terrain C2, sans `rule_level`, entraînement sur les campagnes 1-2, test sur la campagne 3, sans SMOTE ni validation croisée.

**Tableau 6.3 — Test (campagne 3)** : précision, rappel, F1 et support par classe, exactitude, matrice de confusion. [RÉSULTAT INDISPONIBLE] Source : `results/expB/metrics.json`.

| Élément | Valeur | Source |
|---|---|---|
| Lignes `unlabeled` exclues (jamais converties) | [RÉSULTAT INDISPONIBLE] | `results/expB/metrics.json`, `selection` |
| Désaccords de la colonne `split` signalés | [RÉSULTAT INDISPONIBLE] | idem |
| Modèle remis : version, SHA-256, statut de livraison | [RÉSULTAT INDISPONIBLE] | `models/rf_v1.metadata.json`, sortie de `ml.check_delivery` |

**Lecture attendue.** Avec une seule campagne de test, aucun intervalle de confiance n'est disponible.

## 6.4 Contrôle ciblé de RuleLevel (ML-11)

Protocole A relancé sans `rule_level`, avec les mêmes alertes dans le même ordre, donc les mêmes plis, la même graine et les mêmes paramètres.

**Tableau 6.4 — A et ML-11 sur les mêmes plis** : moyennes de CV, écart moyen apparié, minimum et maximum par pli, nombre de plis où ML-11 est inférieur ; puis exactitude et F1 macro du test. [RÉSULTAT INDISPONIBLE] Source : `results/ruleLevel_ablation.md` et `results/ml11/comparison_with_A.json`.

**Diagnostic** : part du test dont `rule_description` suffit à retrouver `a1_class`. [RÉSULTAT INDISPONIBLE] Source : `results/ml11/metrics.json`, `rule_description_a1_class`.

**Lecture attendue** (règle du planning) :
- ML-11 mesure la dépendance de A envers la variable `rule_level`, toutes choses égales par ailleurs, sur ce découpage.
- Il ne corrige ni la cible dérivée des règles, ni le mélange d'exécutions.
- Il ne se généralise pas à B.
- Un écart de l'ordre de la dispersion entre plis n'est pas concluant.

## 6.5 Évaluation finale sur la campagne V (ML-09)

V n'a servi à ajuster ni à choisir aucun modèle. A est réajusté à l'identique, avec une reproduction prouvée ; B est évalué avec `rf_v1` tel quel.

**Tableau 6.5 — Protocole A sur V** : par classe, moyennes macro et pondérée, exactitude, matrice de confusion. [RÉSULTAT INDISPONIBLE] Source : `results/final_ml.md` et `results/ml09/final_ml.json`, `protocols.A`.

**Tableau 6.6 — Protocole B sur V** (lignes `attack` / `benign` seulement) : mêmes mesures. [RÉSULTAT INDISPONIBLE] Source : `protocols.B`.

Si un protocole est « non évalué » ou « refusé » par ML-09, sa raison est recopiée ici, et aucune métrique n'est donnée.

## 6.6 Face au tableau 5 de A1 — non directement comparable

| Ligne | Cible (classes) | Évaluation | Exactitude | Précision | Rappel | F1 |
|---|---|---|---|---|---|---|
| A1, Random Forest (tableau 5) | niveau de menace (3) | 20 % de leurs données | 0,972 | 0,982 | 0,975 | 0,978 |
| Protocole A (macro / pondérée) | `a1_class` (3) | campagne V | [RÉSULTAT INDISPONIBLE] | — | — | — |
| Protocole B (macro / pondérée) | `label_gt` (2) | campagne V | [RÉSULTAT INDISPONIBLE] | — | — | — |

Les chiffres de A1 sont cités tels que publiés ; l'article n'indique pas s'il s'agit de moyennes macro ou pondérées. Les jeux, cibles, seuils, variables et jeux d'évaluation diffèrent (DOC-04, § 3.13). Source de nos lignes : `results/final_ml.md`.

## 6.7 Discussion

À rédiger **uniquement** à partir des tableaux 6.1 à 6.6 remplis. Cadre imposé par le planning et par le plan du rapport :
1. **A et B sont deux protocoles.** Ils changent à la fois les étiquettes, la présence de `rule_level` et le découpage. Aucune phrase n'attribue l'écart A − B à la seule fuite de données ou au seul `rule_level`.
2. **ML-11 est la seule comparaison contrôlée.** Elle porte sur A et sur la variable `rule_level`.
3. **La reproduction de A1** se lit avec les écarts consignés au § 3.13 de DOC-04 (sélection de variables non reprise, normalisation, stratification, seuils), et avec les décisions D1 à D7, non tranchées à ce jour.
4. **Le protocole B** est le seul à évaluer la détection d'une activité réellement jouée, sur une campagne jamais vue, sans variable dérivée des règles.
5. **Aucune généralisation** au-delà du laboratoire : une seule infrastructure, peu d'exécutions par scénario, une seule campagne de test et une seule campagne de validation.

## 6.8 Menaces à la validité propres au ML

Elles sont traitées dans DOC-08 (section 8, autrice E4). Éléments fournis par E3 : DOC-04, § 3.11 (limites connues) et § 3.13 (écarts avec A1).

## 6.9 Ce qui reste à faire pour cette section

| Étape | Commande ou action | Dépend de |
|---|---|---|
| Campagnes jouées, jeu gelé et C2 | — | E1, E2 |
| Réception, éligibilité, A, B, ML-11, ML-09 | séquence de reprise de `ml/README.md` | jeu gelé |
| Remplir 6.1 à 6.6 depuis les fichiers cités | recopie, puis vérification par REL-03 | sorties ci-dessus |
| Rédiger 6.7 | E3 | tableaux remplis |
| Relecture | E4 | section complète |
