# Section 6 — Résultats ML et discussion (DOC-07)

**Autrice :** E3 (Fatima Ezzahra) · **Relectrice prévue :** E4 (Kawtar)

**État :** version du 31/12/2026, avec résultats réels **reproduits indépendamment** par E3. **Non relue** (E4). Aucune donnée brute, aucune prédiction individuelle ni aucun identifiant d'alerte n'est publié : seules des valeurs agrégées figurent ici.

**Données :**
- `dataset_v1.csv`, livré par E1 le 31/12/2026, SHA-256 `31a3e3988dfc78ff62183fb225d959c733058bb9339a2133ca42473e464ecac0` ;
- vérité terrain `ground_truth_E1.csv`, SHA-256 `bc3e3ea5…4c934c3`, identique au fichier de `main` (`9ed7334`).

**Code :** commit `da96bb872da69029407c9f37dd1ceb53198d9774` (`feature/e3-ml-11`), dans un worktree isolé.

**Environnement :** Python 3.12.10, scikit-learn 1.9.1, imbalanced-learn 0.14.2, pandas 3.1.1, numpy 2.5.5 ; `pip check` sans erreur.

**Règle de rédaction.** Chaque valeur est recopiée depuis le fichier cité, arrondie à trois décimales sauf mention contraire. Les fichiers `results/…` publiés sont des agrégats. Les fichiers non publiables (prédictions individuelles, affectation du découpage, configurations contenant le vocabulaire des lignes de commande, comptes rendus de réception) sont conservés hors Git ; leur existence et leurs empreintes sont listées dans `results/README_resultats_reels.md`.

---

## 6.1 Données évaluées

| Élément | Valeur | Source |
|---|---|---|
| Fichier et SHA-256 | `dataset_v1.csv`, `31a3e398…ecac0` (calculée = annoncée = fiche) | compte rendu de réception (hors Git) |
| Lignes | 8 206 alertes, dont **609 étiquetées** (attack 241, benign 368) et 7 597 `unlabeled` ; `a1_class` : low 6 730, medium 1 340, high 136 | idem ; fiche du jeu |
| Période couverte (UTC) | 25/12/2026 22:42 → 26/12/2026 22:29 | fiche du jeu |
| Machines | SOC-ENDPOINT 7 943 ; ubuntu-2204 263 | idem |
| Exécutions C2 représentées | 22 sur 24 ; **R-117 et R-118 (campagne 3) n'ont aucune alerte** (file de l'agent saturée, d'après les notes de C2) | fiche ; C2 |
| Validation V (campagne 99) | **0 ligne : campagne non jouée** | contrôle préalable, `v.reservation` |
| Contrôle préalable | statut « À COMPLÉTER » : 19 OK, 3 INFO, 1 À VÉRIFIER | rapport du contrôle préalable (hors Git) |
| Éligibilité | **B éligible** ; **A conditionnel** (`v.unlabeled_provenance` À VÉRIFIER, voir ci-dessous) | règle `elig` de `ml/README.md` |

**Le point « À VÉRIFIER ».**
- **Constat.** A utilise les 7 597 lignes `unlabeled` (92,6 % du jeu). Comme C2 ne contient aucune exécution de la campagne 99, la période de V ne peut pas être située à partir des données. L'absence de V parmi ces lignes ne peut donc pas être prouvée par le fichier.
- **Ce qui rend le risque faible :** aucune ligne n'est de campagne 99, le plan de campagnes marque V « non exécutée », et le fichier s'arrête le 26/12 à 22:29 UTC.
- **Conséquence.** Les résultats de A et de ML-11 ci-dessous sont **conditionnels** à une déclaration écrite de E1 ou E2 : « V jouée après le 26/12/2026 22:29 UTC et livrée à part ».
- **B n'est pas concerné** : il exclut les lignes `unlabeled`.

## 6.2 Protocole A (reproduction du protocole de A1) — résultat conditionnel

Cible `a1_class`, `rule_level` en entrée, découpage aléatoire stratifié 80/20 par alerte (graine 42), SMOTE `k = 5` dans chaque pli, Random Forest de 100 arbres.
- Entraînement : 6 564 lignes (low 5 383, medium 1 072, high 109). Après SMOTE : 5 383 par classe.
- Test : 1 642 lignes.

**Tableau 6.1 — Validation croisée (10 plis, 80 %)**

| Mesure | Moyenne | Écart-type | Source |
|---|---|---|---|
| F1 macro | **0,992** | 0,016 | `results/expA/metrics.json`, `cross_validation.f1_macro` |
| Précision macro | 0,999 | 0,003 | `cross_validation.precision_macro` |
| Rappel macro | 0,986 | 0,026 | `cross_validation.recall_macro` |
| Exactitude | 0,999 | 0,002 | `cross_validation.accuracy` |

Huit plis sur dix ont un F1 macro de 1,000. Les plis 5 et 6 sont à 0,958 et 0,964.

**Tableau 6.2 — Test (20 %, une seule évaluation)**

| Classe | Précision | Rappel | F1 | Support |
|---|---|---|---|---|
| low | 0,999 | 1,000 | 1,000 | 1 347 |
| medium | 1,000 | 0,996 | 0,998 | 268 |
| high | 1,000 | 1,000 | 1,000 | 27 |

- Exactitude : 0,999.
- Matrice (réel × prédit, ordre low, medium, high) : [[1347, 0, 0], [1, 267, 0], [0, 0, 27]] (figure 6.2).
- Source : `results/expA/metrics.json`, clé `test`.

**Fuite connue, comptée :** 14 exécutions sont présentes à la fois en entraînement et en test, ce qui concerne 131 lignes de test (`leakage_transparency`).

**Lecture.** Ce score est attendu : `a1_class` est une fonction de `rule_level`, qui est aussi une entrée du modèle. Il montre que le protocole de A1 se reproduit sur nos données. Il ne mesure pas une capacité de détection indépendante.

## 6.3 Protocole B (adapté au laboratoire)

Cible `label_gt`, sans `rule_level`, entraînement sur les campagnes 1-2 (464 lignes : attack 197, benign 267), test sur la campagne 3 (145 lignes : attack 44, benign 101), sans SMOTE ni validation croisée.

**Tableau 6.3 — Test (campagne 3)**

| Classe | Précision | Rappel | F1 | Support |
|---|---|---|---|---|
| attack | 1,000 | **0,727** | 0,842 | 44 |
| benign | 0,894 | 1,000 | 0,944 | 101 |

- Exactitude : 0,917 ; F1 macro : 0,893.
- Matrice (réel × prédit, ordre attack, benign) : **[[32, 12], [0, 101]]** (figures 6.1 et 6.3).
- Source : `results/expB/metrics.json`.

| Élément | Valeur | Source |
|---|---|---|
| Lignes `unlabeled` exclues (jamais converties) | 7 597 | `results/expB/metrics.json`, `selection` |
| Désaccords de la colonne `split` | aucun | idem |
| Modèle reproduit | `rf_v1.joblib` (hors Git), SHA-256 `903ccb0c…0063` ; `check_delivery` : **LIVRABLE** (9/9 contrôles, 5/5 C4 valides), y compris depuis un clone neuf avec chemins relatifs | `results/expB/rf_v1.card.md` ; sortie de `ml.check_delivery` |
| Modèle livré par E1 | SHA-256 `a8d2b0d2…4f89` ; `SHA256SUMS` vérifié ; **mêmes 100 arbres et mêmes `predict_proba`** sur test, train et `unlabeled` que le modèle reproduit ; octets différents (sérialisation) | comparaison E3 du 31/12 |

**Les 12 faux négatifs** (figure 6.6). Les étiquettes `label_gt` **ne sont pas modifiées** : les métriques ci-dessus les utilisent telles quelles. La colonne « Hypothèse » est une piste d'analyse, à vérifier par E1 et E2, pas une correction.

| Exécution (scénario) | Faux négatifs | Règles Wazuh en cause (descriptions publiques) | Hypothèse, non vérifiée |
|---|---|---|---|
| R-116 (S02) | 1 / 1 | 203 « Agent event queue is full » (niveau 9) | alerte de santé de l'agent, tombée dans la fenêtre de l'exécution : **étiquette potentiellement discutable** |
| R-119 (S05) | 6 / 14 | 92106 « Windows System process activity over SMB port » (niveau 3) | description présente 58 fois en benign et 24 fois en attack à l'entraînement : **étiquette potentiellement discutable** (effet de bord fréquent) |
| R-127 (S02, rattrapage) | 1 / 1 | 60228 « A scheduled task was created » (niveau 4) | aucune hypothèse d'étiquette ; description vue 2 fois à l'entraînement |
| R-128 (S03, rattrapage) | 2 / 2 | 92057 (PowerShell, commande encodée, niveau 12) ; 92213 (exécutable déposé, niveau 15) | aucune hypothèse d'étiquette |
| R-129 (S04, rattrapage) | 2 / 3 | 92036 (binaire système lancé par l'interpréteur, niveau 3) ; 92031 « Discovery activity executed » (niveau 3) | aucune hypothèse d'étiquette |

- **7 cas** (R-116 et R-119) relèvent d'une hypothèse d'étiquetage potentiellement discutable par la règle de fenêtre.
- **5 cas** ne relèvent d'aucune hypothèse d'étiquette. Ils sont tous dans les exécutions de rattrapage, jouées vers 13 h UTC (voir 6.5).

**Représentation des campagnes (couverture du test B).**
- R-117 et R-118 n'ont aucune alerte.
- 32 des 44 alertes d'attaque viennent de deux exécutions : R-119 (S05, 14 alertes) et R-120 (S06, 18 alertes).
- Au niveau des exécutions, S02 et S03 ne sont jamais détectés en test.
- **Les 101 alertes benign du test viennent d'une seule session (R-902)** : la précision de 1,000 pour `attack` repose sur cette seule session.
- Chaque scénario n'est joué qu'une à trois fois par campagne, et les volumes d'alertes sont très inégaux (de 1 à 101 alertes par exécution, R-107 et R-901 dominant l'entraînement). Les métriques par alerte pèsent donc surtout sur quelques exécutions.

## 6.4 Contrôle ciblé de RuleLevel (ML-11) — résultat conditionnel (comme A)

Protocole A relancé sans `rule_level`, avec les mêmes 6 564 / 1 642 lignes dans le même ordre, les mêmes plis, la même graine et les mêmes paramètres (vérifiés par `ml.ml11` avant exécution).

**Tableau 6.4 — A et ML-11 sur les mêmes plis**

| Mesure (CV, moyenne) | A | ML-11 | Écart apparié moyen Δ = ML-11 − A | Min / max de Δ par pli | Plis où ML-11 < A |
|---|---|---|---|---|---|
| F1 macro | 0,992 | **0,979** | −0,012 | −0,028 / −0,002 | 10 / 10 |
| Précision macro | 0,999 | 0,992 | −0,007 | −0,018 / −0,001 | 10 / 10 |
| Rappel macro | 0,986 | 0,970 | −0,016 | −0,040 / −0,001 | 10 / 10 |
| Exactitude | 0,999 | 0,994 | −0,005 | −0,009 / −0,002 | 10 / 10 |

- **Test :** exactitude 0,999 pour A contre 0,995 pour ML-11 ; F1 macro 0,999 contre 0,988.
- **Matrice ML-11 :** [[1343, 4, 0], [3, 265, 0], [1, 0, 26]].
- Sources : `results/ruleLevel_ablation.md`, `results/ml11/comparison_with_A.json`, `results/ml11/metrics.json` (figure 6.4).

**Diagnostic.** 57,2 % des lignes de test ont une `rule_description` vue en entraînement avec une seule `a1_class`, la même que la leur (`results/ml11/metrics.json`).

**Convention de signe.** Dans tout ce document, dans `results/ruleLevel_ablation.md`, dans `results/ml11/comparison_with_A.json` (clés `ML-11_minus_A`, `cv_paired_fold_differences`) et sur la figure 6.4, l'écart est **Δ = ML-11 − A**. Il est négatif quand ML-11 est inférieur à A.

**Écart exact** (valeurs non arrondies) :
- F1 macro en CV : A 0,9917849425 ; ML-11 0,9794224139 ;
- Δ = ML-11 − A = **−0,0123625286** (écart des moyennes = moyenne des écarts appariés), soit **A − ML-11 = +0,0123625286** ;
- écart-type des 10 écarts appariés : 0,0104 ; écart-type de A entre plis : 0,0156.
- Au test : F1 macro de A 0,9993, de ML-11 0,9884, soit Δ = −0,0109. Rappel de `high` : 1,000 pour A, 0,963 pour ML-11, soit 1 alerte sur 27.

**Lecture : influence réelle de `rule_level`.**
- Retirer `rule_level` fait baisser le F1 macro **dans les 10 plis**, d'environ 1,2 point (A − ML-11 = +0,0124). Cette baisse est de l'ordre de la dispersion de A entre plis.
- **Sans `rule_level`, `a1_class` reste presque entièrement retrouvée** : F1 macro de ML-11 de 0,979 en CV.
- **Hypothèse, compatible avec les données mais non démontrée :** d'autres variables, notamment `rule_description` et `rule_groups`, servent de substituts à `rule_level`. Le niveau d'une règle Wazuh est fixe. Une seule preuve est descriptive : 57,2 % des lignes de test ont une description vue en entraînement avec une seule classe, la leur. Aucune analyse d'importance ni d'ablation de ces variables n'a été faite. Leur contribution respective n'est donc pas mesurée.
- Conclusion limitée à ce que ML-11 établit : `rule_level` n'est pas indispensable pour retrouver `a1_class` dans ce jeu. ML-11 ne permet pas de dire quelle autre variable porte l'information.
- Aucun test statistique n'est appliqué : les plis partagent 8/9 de leurs données d'entraînement, donc les écarts ne sont pas indépendants.
- ML-11 ne corrige ni la cible dérivée des règles ni le mélange des exécutions, et ne se généralise pas à B.

## 6.5 Analyse exploratoire du biais temporel de B (extension proposée, non validée)

Branche `feature/e3-ml-b-temporal` (`091f1db`), non intégrée.

**Comparaison.** B original face à B sans ses 4 composantes temporelles (mois, jour, heure, minute), sur les mêmes lignes, étiquettes, partitions, graine et paramètres. La reproduction exacte de `expB` a été vérifiée avant comparaison. V n'est pas utilisée. **Aucun modèle n'est remplacé.**

| | B original | B sans temps |
|---|---|---|
| Matrice | [[32, 12], [0, 101]] | [[37, 7], [4, 97]] |
| attack : précision / rappel / F1 | 1,000 / 0,727 / 0,842 | 0,902 / 0,841 / 0,871 |
| F1 macro, exactitude | 0,893 / 0,917 | 0,908 / 0,924 |

- **Prédictions modifiées : 9.**
  - 5 attaques retrouvées sans le temps : R-116, R-127, R-128 et deux de R-129.
  - 4 alertes benign de R-902 deviennent des faux positifs.
- **McNemar exact** (complémentaire) : p = 1,000, pour 4 discordances contre 5.
- **Importance totale des 4 composantes temporelles dans B original** (impureté, entraînement) : **0,585**.
- **Heures UTC :**
  - en entraînement, attack à 0, 22 et 23 h, benign à 11, 12 et 23 h ;
  - en test, les deux classes entre 12 et 13 h.

Source : `results/b_temporal/metrics.json` (figure 6.5).

**Lecture.**
- B original s'appuie fortement sur l'heure, apprise dans des campagnes où attaques et activité normale n'ont pas été jouées aux mêmes heures.
- Les manques des exécutions de rattrapage (vers 13 h, une heure associée à l'activité normale en entraînement) disparaissent sans le temps, au prix de 4 faux positifs.
- Le biais temporel signalé par E4 est donc **réel dans ce jeu**. Il n'est pas démontré qu'il dégrade globalement B sur ce test.
- Cette analyse ne justifie aucun changement de `rf_v1` : ce serait choisir un modèle d'après le test. Toute décision relève de l'équipe (G2), avant ML-09 et sans V.

**Limites de cette analyse.**
- **Une p-value de 1,0 ne démontre pas que les deux configurations sont équivalentes.** Elle indique seulement que 4 et 5 discordances ne permettent pas de conclure à une différence ; aucun test d'équivalence n'a été fait.
- **Le test de McNemar suppose des paires indépendantes.** Or les alertes d'une même exécution sont corrélées : même scénario, mêmes heures, souvent mêmes règles. Ici, les 9 prédictions qui changent viennent de 5 exécutions seulement. La p-value n'est donc pas calibrée ; elle est donnée à titre indicatif.
- **L'importance d'impureté (0,585) est indicative.** Elle est calculée sur l'entraînement, favorise les variables à nombreuses valeurs (heure, minute) et ne prouve pas une causalité.
- **Le reste est inchangé.** Une seule campagne de test, une seule graine, et des étiquettes par fenêtre ; le temps peut aussi subsister dans d'autres variables (texte des lignes de commande).

## 6.6 Évaluation finale sur la campagne V (ML-09) — non réalisée

**V (campagne 99) n'est pas jouée.** ML-09 ne peut pas s'exécuter : son code renvoie « rien d'évalué » (code 2) en l'absence de V. Les tableaux 6.5 et 6.6 restent vides, et aucune valeur de test n'est substituée à V.

| Ligne | Cible (classes) | Évaluation | Exactitude | Précision | Rappel | F1 |
|---|---|---|---|---|---|---|
| A1, Random Forest (tableau 5) | niveau de menace (3) | 20 % de leurs données | 0,972 | 0,982 | 0,975 | 0,978 |
| Protocole A | `a1_class` (3) | campagne V | non réalisé | — | — | — |
| Protocole B | `label_gt` (2) | campagne V | non réalisé | — | — | — |

## 6.7 Discussion

1. **Deux protocoles.** A (F1 macro en CV de 0,992) et B (F1 macro de 0,893 sur la campagne 3) changent à la fois les étiquettes, la présence de `rule_level` et le découpage. Leur écart **ne s'attribue ni à la fuite ni à `rule_level` seuls**.
2. **ML-11**, seule comparaison contrôlée, montre une dépendance de A envers `rule_level` faible mais systématique (Δ = ML-11 − A = −0,012 en F1 macro, 10 plis sur 10). Sans `rule_level`, la performance reste très élevée : d'autres variables portent donc l'information de classe, sans que ML-11 permette de dire lesquelles.
3. **B** est le seul protocole qui évalue la détection d'une activité réellement jouée, sur une campagne jamais vue. Il détecte 32 des 44 alertes d'attaque, sans fausse alerte sur la seule session normale du test.
   - Pour 7 manques, une hypothèse d'étiquetage discutable par la règle de fenêtre est plausible (santé de l'agent, SMB). Elle reste à vérifier.
   - Les 5 autres concernent des signatures rares à l'entraînement, jouées à une heure associée à l'activité normale.
4. **La reproduction de A1** se lit avec les écarts de DOC-04 (§ 3.13) et les décisions D1-D7, dont la validation d'équipe n'est pas consignée.
5. **Aucune généralisation** au-delà du laboratoire : une infrastructure, deux machines, 1 à 3 exécutions par scénario et par campagne, une seule campagne de test, et pas de campagne de validation à ce jour.

## 6.8 Limites propres à ces résultats

- A et ML-11 sont **conditionnels** à la déclaration sur la période de V (6.1).
- La campagne de test 3 est **dégradée** : file de l'agent saturée, 2 exécutions sans alerte, rattrapages.
- Le test benign de B est une seule session (R-902) : la précision de `attack` n'est pas généralisable.
- Les **étiquettes par fenêtre** peuvent inclure des alertes sans lien avec l'activité jouée. C'est une hypothèse pour 7 faux négatifs, non vérifiée.
- **Corrélation des alertes :** une même exécution produit des alertes liées. Les métriques par alerte et le test de McNemar surestiment la quantité d'information indépendante.
- **Biais temporel** observé (6.5).
- Pas d'intervalle de confiance ; une seule graine ; un seul découpage pour A ; **pas de validation indépendante (V non jouée)**.

Les menaces à la validité générales relèvent de DOC-08 (E4).

## 6.9 Reproductibilité

```bash
python -m ml.reception --data data/dataset_v1.csv --sha256 31a3e398…ecac0 --ground-truth data/ground_truth_E1.csv --card data/dataset_v1_card.md --out results/reception/reception_dataset_v1.md
python -m ml.precheck  --data data/dataset_v1.csv --expected-sha256 31a3e398…ecac0 --ground-truth data/ground_truth_E1.csv --out results/precheck/precheck_dataset_v1.json
python -m ml.protocol_b run --data data/dataset_v1.csv --out-dir results/expB --model-out models/rf_v1.joblib
python -m ml.protocol_a run --data data/dataset_v1.csv --out-dir results/expA
python -m ml.ml11 run --data data/dataset_v1.csv --exp-a results/expA --out-dir results/ml11 --report results/ruleLevel_ablation.md
python -m ml.check_delivery --model models/rf_v1.joblib --write-sums
# extension (branche feature/e3-ml-b-temporal) :
python -m ml.temporal_sensitivity run --data data/dataset_v1.csv --exp-b results/expB --out-dir results/b_temporal
```

**Résultats concordants avec ceux annoncés par E1 :** matrice de B, effectifs, F1 macro en CV de A (0,992) et de ML-11 (0,979).

**Figures** (`docs/report/figures/`, agrégées) :
- 6.1 : matrice de B ;
- 6.2 : matrice de A ;
- 6.3 : B par classe ;
- 6.4 : écart ML-11 pli par pli ;
- 6.5 : biais temporel ;
- 6.6 : détection par exécution.
