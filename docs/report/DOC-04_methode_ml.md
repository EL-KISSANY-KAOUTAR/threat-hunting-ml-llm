# Section 3 — Méthode ML supervisée (DOC-04)

**Autrice :** E3 (Fatima Ezzahra) · **Relectrice prévue :** E4 (Kawtar), mer 2 déc · **État :** brouillon du 01/12/2026, mis à jour le 16/12/2026. **Relu par E4 le 16/12/2026** sur le commit `3054f53` (méthodologie jugée fidèle au code, six corrections demandées et appliquées ; voir « Relecture E4 du 16/12/2026 » en fin de section). Ce n'est pas une approbation GitHub de la PR #16.

**Sources de cette section :** le code du dépôt (`ml/features.py`, `ml/protocol_a.py`, `ml/protocol_b.py`, `ml/precheck.py`, `ml/check_delivery.py`), les contrats `schemas/` (C2, C3 v1.1), le planning final et l'article A1, **relu le 05/12/2026** dans sa version publiée. Référence : S. A. Chamkar, M. Zaydi, Y. Maleh, N. Gherabi, « Improving Threat Detection in Wazuh Using Machine Learning Techniques », *J. Cybersecur. Priv.* 2025, 5, 34, DOI 10.3390/jcp5020034. Le titre et les auteurs ont été vérifiés sur la première page du PDF local `jcp-05-00034.pdf` (SHA-256 `38fd6b89…b354`). Ils concordent avec les renvois du planning (« Chamkar et al., 2025 », tableaux 3 et 5). L'équipe doit encore confirmer que c'est bien l'article A1 de GOV-01. La comparaison détaillée est au § 3.13.

**Résultats :** les résultats réels de A, B et ML-11 (jeu v1 livré le 31/12/2026, reproduits indépendamment par E3) sont présentés dans DOC-07. Aucune évaluation sur V : la campagne 99 n'est pas jouée.

---

## 3.1 Objectif : deux protocoles, pas une comparaison contrôlée

Nous entraînons un classifieur Random Forest sur des alertes Wazuh selon deux protocoles expérimentaux (tableau 3.1).

**Tableau 3.1 — Les deux protocoles expérimentaux.**

| | Protocole A (ML-04) | Protocole B (ML-05) |
|---|---|---|
| Rôle | Reproduire le protocole de A1 sur nos données | Protocole plus strict, adapté à notre laboratoire |
| Étiquettes | `a1_class` (low / medium / high), dérivées du niveau de la règle Wazuh | `label_gt` (attack / benign), issues du journal de vérité terrain |
| `rule_level` en entrée | Oui | Non |
| Découpage | Aléatoire stratifié 80/20 par alerte | Par campagne : entraînement 1-2, test 3 |
| Rééquilibrage | SMOTE sur l'entraînement | Aucun |
| Validation croisée | 10 plis sur les 80 % | Aucune |
| Modèle exporté | Non | Oui : `rf_v1`, utilisé par le service ML (E4) |

*Source : planning final (tickets ML-04 et ML-05) ; `ml/protocol_a.py`, `ml/protocol_b.py`.*

A et B changent **trois éléments à la fois** (étiquettes, présence de `rule_level`, découpage). **L'écart A − B compare deux protocoles ; il n'isole ni l'effet de `rule_level` ni celui de la fuite de données.** La seule comparaison contrôlée prévue est ML-11 (§ 3.7).

### Schéma du pipeline

**Figure 3.1 — Chaîne de traitement, du jeu gelé aux évaluations.**

```
 Alertes Wazuh (C1) ──┐
                      ├─► build_dataset.py (E2, DATA-07) ──► jeu C3 gelé + SHA-256 + fiche
 Vérité terrain (C2) ─┘                                         │
                                                                ▼
                                  ml.reception / ml.precheck (sans entraînement) : PRÊT ?
                                                                │
                 ┌──────────────────────────────────────────────┴───────────────────────────┐
                 ▼                                                                          ▼
   Protocole A (ml.protocol_a)                                           Protocole B (ml.protocol_b)
   toutes alertes sauf V, cible a1_class                                 attack/benign sauf V, cible label_gt
   80/20 stratifié (graine 42) ─► split_assignment.csv                   train = campagnes 1-2 / test = 3
   CV 10 plis : [ML-01 + rule_level → SMOTE → RF 100] par pli            [ML-01 sans rule_level → RF 100] sur train
   test 20 % → results/expA/                                             test → results/expB/ + rf_v1 (+ fiche)
                 │                                                                          │
                 ▼                                                                          ▼
   ML-11 (ml.ml11) : même découpage, sans rule_level                     ml.check_delivery → service ML (E4) → C4
   → results/ml11/                                                       
                 └──────────────── ML-09 (S3) : évaluation finale sur la campagne V ────────┘
```

*Source : code du dépôt (`ml/reception.py`, `ml/precheck.py`, `ml/protocol_a.py`, `ml/protocol_b.py`, `ml/ml11.py`, `ml/ml09.py`, `ml/check_delivery.py`) ; DATA-07 de E2 pour la production du jeu.*

## 3.2 Données

**Source.** Le jeu C3 gelé est produit par E2 (`build_dataset.py`). Il contient une ligne par alerte Wazuh (C1 aplatie), rapprochée de la vérité terrain C2. Le fichier est diffusé hors Git ; son empreinte SHA-256 est enregistrée dans chaque configuration d'expérience.

**Étiquettes.**
- `label_gt` vaut `attack` ou `benign` si l'alerte tombe dans la fenêtre d'une exécution C2 (même machine `host = agent_name`, entre `start_utc` et `end_utc`) ; l'étiquette est alors le `kind` de cette exécution. Sinon, elle vaut `unlabeled`.
- `a1_class` est une fonction fixe de `rule_level` : low 0-6, medium 7-11, high 12 et plus (contrat C3 v1.1). Ces seuils suivent les catégories du tableau de bord Wazuh, High et Critical étant regroupés.

**Campagnes.** C2 réserve les campagnes 1, 2 et 3 à l'apprentissage et la campagne 99 à la validation V. V est l'évaluation finale de ML-09 (S3).

**Exclusions communes à A et B.**
- La **validation V** est retirée des deux protocoles : lignes de campagne 99 **ou** lignes `split = validation`.
- Si ces deux marques ne concordent pas (campagne 99 sans `split = validation`, ou l'inverse), **l'exécution réelle s'arrête** (`reserve_validation`, partagée par A et B).

**Exclusions propres à B.**
- Les lignes `unlabeled` sont exclues ; elles ne sont jamais converties en `benign`.
- Une ligne étiquetée hors des campagnes 1, 2, 3 et 99 provoque une erreur.

**A garde les lignes `unlabeled`.** La cible de A est `a1_class`, définie pour toute alerte. Le filtre de B ne s'applique donc pas (`label_gt` n'est pas lu par A).

**Contrôle préalable (sans entraînement).** Avant toute exécution, `python -m ml.precheck` vérifie et classe chaque point en BLOQUANT, À VÉRIFIER ou OK :
- l'empreinte annoncée par E2 ;
- le schéma C3 et les doublons d'`alert_id` ;
- la cohérence `run_id` / campagne ;
- le recoupement avec C2 (campagne, étiquette, machine, fenêtre) ;
- la réservation de V ;
- les effectifs de A après découpage et dans chaque pli, et ceux de B par campagne et par classe.

**État des données (vérifié le 09/12/2026).**
- **Jeu gelé v1 : non livré.** Le planning prévoyait le gel le lundi 30 novembre à 18 h, avec empreinte publiée et fiche complète.
- **Emplacements vérifiés par E3.** Aucun fichier C3 réel n'a été trouvé :
  - toutes les branches distantes et l'historique Git complet : aucun `*.parquet` ni source C1 jamais commité ; aucun `.dvc`, LFS ou manifeste ;
  - le profil utilisateur de E3 (y compris OneDrive, Téléchargements, Bureau, Documents) ;
  - le Google Drive accessible à E3.
- **v0 technique : diffusé par E2, reçu par E4.** La fiche du v0 (branche `data-07-build-dataset`, commit `d80e456`, 03/12) annonce `data/dataset_v0.parquet`, avec une empreinte SHA-256 abrégée `a128aaa5…a6ad`. Le fichier a été diffusé par E2 (Sara) hors Git. E4 (Kawtar) confirme, le 16/12/2026, l'avoir reçu, avec une empreinte qui commence par `a128` et se termine par `a6ad`, comme dans la fiche. E3 n'a pas reçu ce fichier : l'empreinte complète n'est donc pas reproduite ici et ne doit pas être reconstituée à partir de sa forme abrégée. Les sources C1 du v0 (`data/int02/j1_int02.json`, `../alertes_windows.json`) ne sont pas dans le dépôt, si bien que le v0 n'est pas reproductible à partir de Git.
- **Même reçu, le v0 ne permettrait aucun des deux protocoles tel que défini.** D'après sa fiche :
  - 18 lignes : 8 `attack` (une seule exécution, R-101, campagne 1), 10 `unlabeled`, aucune `benign`, aucune campagne 3. B n'a donc ni seconde classe ni campagne de test.
  - `a1_class` : low 17, medium 1, high 0. A exige au moins 13 alertes par classe.
- **Conséquence.** Les exigences de A et B ne sont pas abaissées. Aucune exécution réelle n'a été lancée.
- **Mise à jour du 15/12/2026.** Le plan de campagnes de E1 (PR #23, `data/campaign_plan.csv`, 14/12) marque les 28 exécutions des campagnes 1, 2, 3 et 99 `PLANNED_NOT_EXECUTED`. Sans campagnes jouées, il n'existe ni vérité terrain C2 réelle ni jeu gelé v1. Le plan prévoit, par campagne, six exécutions d'attaque et une exécution normale (`R-90x`) : la forme nécessaire à B. Les effectifs par classe `a1_class` utiles à A ne peuvent pas être prévus.
- **Mise à jour du 31/12/2026.**
  - Campagnes 1, 2 et 3 jouées les 25 et 26/12 ; vérité terrain `data/ground_truth_E1.csv` (PR #23, fusionnée le 30/12) : 24 exécutions, conforme à C2, sans chevauchement sur une même machine.
  - **Campagne V (99) non jouée.**
  - `dataset_v1.csv` livré par E1 le 31/12 hors Git (SHA-256 `31a3e398…ecac0`) : 8 206 alertes, dont 609 étiquetées. Réception conforme ; contrôle préalable : B éligible, A conditionnel (`v.unlabeled_provenance`, période de V non située).
  - R-117 et R-118 n'ont produit aucune alerte (file de l'agent saturée).

## 3.3 Caractéristiques (ML-01)

Un même pipeline scikit-learn (`build_feature_pipeline`) sert à A, à B et à ML-11. D'après la mise en œuvre ML-01, il suit le tableau 3 de A1, adapté au contrat C3 (tableau 3.2).

**Tableau 3.2 — Caractéristiques produites par ML-01.**

| Colonne C3 | Caractéristiques | Apprentissage |
|---|---|---|
| `timestamp` | mois, jour, heure, minute (convertis en UTC) | aucun |
| `rule_description` | one-hot ; une valeur inconnue au test donne une ligne de 0 | catégories |
| `rule_groups` | une colonne 0/1 par groupe vu à l'entraînement (multi-hot) | liste des groupes |
| `command_line` | TF-IDF (paramètres par défaut de scikit-learn) ; `null` donne une ligne de 0 | vocabulaire, IDF |
| `rule_level` | valeur brute (A seulement) | aucun |

*Source : `ml/features.py` (`build_feature_pipeline`) ; en-tête de l'échantillon du tableau 3 de A1.*

Les colonnes `label_gt`, `a1_class`, `split`, `run_id`, `campaign` et `alert_id` **ne sont jamais lues** par le pipeline (`remainder = "drop"`, vérifié par des tests). Toutes les transformations apprises sont ajustées sur l'entraînement seulement (`fit`), puis appliquées sans réapprentissage (`transform`).

## 3.4 Protocole A (ML-04)

1. **Sélection.**
   - Toutes les alertes sauf la validation V.
   - Une ligne dont `a1_class` ne correspond pas aux seuils de `rule_level` provoque une erreur.
2. **Découpage.**
   - `train_test_split` aléatoire, **stratifié sur `a1_class`**, 20 % en test, graine 42.
   - La colonne `split` du fichier n'est pas utilisée.
   - L'affectation de chaque alerte (et l'ordre des lignes) est écrite dans `split_assignment.csv`.
3. **Pipeline.** Un seul pipeline imbalanced-learn : caractéristiques ML-01 → SMOTE (`k_neighbors = 5`, `sampling_strategy = "auto"`, graine 42) → Random Forest (100 arbres, graine 42).
4. **Validation croisée.**
   - `StratifiedKFold` à 10 plis (mélange, graine 42), sur les 80 % d'entraînement.
   - Le pipeline entier est cloné et réajusté **dans chaque pli, sur la partie entraînement du pli** : prétraitement et SMOTE ne voient jamais la partie évaluation.
   - Un test le vérifie pli par pli (vocabulaire TF-IDF et quantités générées par SMOTE).
5. **Test final.**
   - Le pipeline est ajusté sur les 80 %, puis évalué **une seule fois** sur les 20 %.
   - SMOTE n'agit qu'à l'ajustement, jamais en prédiction.
6. **Effectifs.**
   - L'exécution s'arrête si une classe manque, si une classe a moins de 10 lignes d'entraînement (10 plis), ou moins de 6 lignes dans l'entraînement d'un pli (SMOTE k = 5).
   - Il faut au moins 13 alertes par classe hors validation. Ce seuil a été **démontré** avec les fonctions réelles du protocole : 0 échec sur 3 750 essais à 13, 40 % d'échecs à 12, 100 % à 11 ou moins (50 graines, autres classes de 13 à 400 lignes ; détail dans `ml/README.md`). La contrainte limitante est la validation croisée à 10 plis, pas SMOTE.
   - **Le protocole n'est jamais réduit automatiquement** : un changement exige une décision d'équipe consignée.
7. **Sorties** (`results/expA/`) : `config.json`, `metrics.json`, `predictions_test.csv`, `split_assignment.csv`. Aucun modèle n'est exporté : les classes low / medium / high ne correspondent pas au contrat C4.

## 3.5 Protocole B (ML-05)

1. **Sélection.** Lignes `attack` / `benign` hors validation V.
2. **Découpage par campagne.**
   - Entraînement = campagnes 1 et 2, test = campagne 3.
   - **La campagne fait foi** : la colonne `split` n'est pas utilisée pour l'affectation ; ses désaccords sont signalés sans bloquer.
3. **Disjonction.** Erreur si un `alert_id` ou un `run_id` est commun à l'entraînement et au test, ou si un `run_id` apparaît dans deux campagnes.
4. **Pipeline.**
   - Caractéristiques ML-01 **sans `rule_level`** (vérifié dans les noms de caractéristiques), puis Random Forest (100 arbres, graine 42).
   - Ajusté sur l'entraînement seulement, sans SMOTE ni validation croisée.
5. **Sorties.**
   - `results/expB/` : configuration, métriques, prédictions.
   - `models/rf_v1.joblib` (hors Git), avec `rf_v1.metadata.json` et la fiche `rf_v1.card.md`.
6. **Livraison au service ML.**
   - `python -m ml.check_delivery` vérifie, sans réentraîner, la compatibilité avec `ml/worker.py` : classes, colonnes d'entrée, `include_rule_level = false`, versions, chargement, sortie C4 validée.
   - Il vérifie aussi les empreintes.

## 3.6 Métriques

**Tableau 3.3 — Métriques calculées par protocole.**

| | A | B |
|---|---|---|
| Validation croisée (10 plis) | exactitude, précision, rappel et F1 **macro** : valeur par pli, moyenne, écart-type | — |
| Test | précision, rappel, F1 par classe, exactitude, matrice de confusion (ordre low, medium, high) | précision, rappel, F1 par classe, exactitude, matrice de confusion (ordre attack, benign) |
| Évaluation finale | campagne V (ML-09, S3) | campagne V (ML-09, S3) |

*Source : `ml/train.py` (`compute_metrics`), `ml/protocol_a.py` (`CV_SCORING`), `ml/ml09.py` ; planning final (ML-09).*

Dans les matrices, les lignes sont les classes réelles et les colonnes les classes prédites. Le tableau final face au tableau 5 de A1 sera marqué « non directement comparable » (planning, ML-09).

**Évaluation finale sur V (ML-09, `ml/ml09.py`, branche `feature/e3-ml-09`).**
- V n'est lue qu'une fois, en prédiction, après que A et B ont été figés.
- **A** n'exporte pas de modèle. Il est réajusté sur exactement les mêmes 80 %, avec la même graine. La reproduction est prouvée par des scores de validation croisée pli par pli et des prédictions de test identiques à `results/expA` ; sinon A est refusé.
- **B** est évalué avec `rf_v1` tel quel, après vérification de son empreinte, de la version de scikit-learn et de ses prédictions sur le test de `results/expB`. Les lignes `unlabeled` de V sont exclues.
- **Moyennes** : macro **et** pondérée, car A1 n'indique pas laquelle il rapporte.
- **A et B dans des tableaux séparés.** Cibles, classes et variables diffèrent : aucun écart A − B n'est calculé.

**Choix des métriques.** Les classes sont déséquilibrées : l'exactitude seule récompenserait la classe majoritaire. Le F1 par classe et le F1 macro donnent le même poids à chaque classe, en particulier à `high` (A) et à `attack` (B). L'exactitude est conservée pour la ligne face à A1, qui la rapporte.

## 3.7 Contrôle ciblé de RuleLevel (ML-11, S3)

ML-11 relance le protocole A **sans `rule_level`**, avec :
- les mêmes étiquettes `a1_class` ;
- les mêmes alertes en entraînement et en test, **dans le même ordre**, donc les mêmes plis ;
- la même graine et les mêmes paramètres.

Le code (`ml/ml11.py`, branche `feature/e3-ml-11`, PR séparée) relit `results/expA/`. Il refuse de s'exécuter si l'empreinte des données, le découpage, l'ordre des lignes ou un paramètre diffère.

ML-11 mesure la dépendance de A envers la variable `rule_level`, toutes choses égales par ailleurs. **Il ne corrige pas les deux autres faiblesses de A** (§ 3.10) :
- la cible reste dérivée des règles Wazuh ;
- les alertes d'une même exécution restent des deux côtés du découpage.

Livrable : `results/ruleLevel_ablation.md`. Les plis étant identiques pour A et ML-11, le rapport donne l'écart **apparié pli par pli** (moyenne, minimum, maximum, nombre de plis où ML-11 est inférieur). Aucun test statistique n'est appliqué : avec un seul découpage et 10 plis, un écart de l'ordre de la dispersion entre plis n'est pas concluant. Un diagnostic sans modèle mesure la part du test dont `rule_description` suffit à retrouver `a1_class`, seule voie de dérivation indirecte de `rule_level` parmi les entrées.

## 3.8 Contrôles de fuite mis en œuvre

**Tableau 3.4 — Contrôles de fuite et tests associés.**

| Risque | Contrôle | Preuve technique |
|---|---|---|
| Prétraitement appris sur le test | Pipeline complet ajusté sur l'entraînement seulement (A, B), et dans chaque pli (A) | `test_preprocessing_fitted_on_train_only`, `test_preprocessing_and_smote_fitted_on_each_fold_train_only` |
| SMOTE appliqué hors de l'entraînement | SMOTE dans le pipeline imbalanced-learn, réajusté par pli | même test ; `test_smote_not_applied_to_test` |
| Étiquette ou identifiant utilisé comme caractéristique | Colonnes interdites jamais lues | `test_colonnes_interdites_absentes_et_sans_effet` |
| `rule_level` dans B | Vérifié dans les noms de caractéristiques | `test_rule_level_not_used` |
| Validation V utilisée | Exclue de A et B ; ambiguïté bloquante | `test_validation_ambiguity_blocks*`, `ml.precheck` |
| Même alerte ou même exécution des deux côtés (B) | Erreur | `test_alerts_and_runs_are_disjoint`, `test_run_in_two_campaigns_is_refused` |
| Données artificielles prises pour des résultats | Refus d'écrire dans `models/`, `results/` ou un modèle `rf_v1*` | `test_artificial_*` |
| Comptage des effectifs après SMOTE qui réajusterait l'étape du modèle (A) | Comptage avec un clone de l'étape SMOTE ; modèle et sorties inchangés (relecture E4, 16/12) | `test_smote_count_uses_clone_and_never_refits_model_step` |
| Fenêtres C2 qui se chevauchent sur une machine, exécution V réétiquetée, `unlabeled` pendant V, `run_id` partagé avec V | `ml.precheck` : `gt.overlaps`, `gt.campaign`, `v.unlabeled_provenance`, `runs.single_campaign` ; A et B non éligibles tant que le point n'est pas levé | `tests/test_precheck.py` (tests de régression du 16/12) |

*Source : `tests/` ; suite exécutée par E4 le 16/12/2026 sur `3054f53` (141 tests réussis), puis par E3 après les corrections (voir `docs/report/evidence_log.md`).*

Ces contrôles ont été vérifiés par l'autrice sur données artificielles. **La relecture indépendante des fuites (ML-08) revient à E4.** Le 16/12/2026, E4 a communiqué un verdict « conforme, aucune fuite identifiée » sur `features`, `protocol_a`, `protocol_b`, `precheck` et `check_delivery` ; `ml/train.py` n'a pas été relu. La liste de contrôle et sa signature restent à remplir par E4 (`docs/report/ML-08_checklist_fuites.md`).

## 3.9 Reproductibilité

- **Graine 42** pour le découpage, les plis, SMOTE et le Random Forest (`n_jobs = 1`). Deux exécutions donnent les mêmes résultats (tests de déterminisme).
- **Versions fixées** dans `requirements.txt` : scikit-learn 1.9.1, imbalanced-learn 0.14.2, pandas, numpy, scipy, joblib.
- Chaque `config.json` enregistre :
  - les paramètres et la commande ;
  - le commit Git ;
  - les versions ;
  - le SHA-256 du fichier de données et celui des lignes.
- Une commande par expérience :
  - `python -m ml.protocol_a run --data <jeu>` ;
  - `python -m ml.protocol_b run --data <jeu>` ;
  - `python -m ml.ml11 run --data <jeu> --exp-a results/expA` ;
  - `python -m ml.ml09 run --data <jeu> [--validation <fichier V>]`.
- La séquence complète, où chaque protocole peut échouer sans bloquer l'autre, est dans `ml/README.md` (« Séquence de reprise »).

## 3.10 Choix confirmés et hypothèses à confirmer

**Tableau 3.5 — Choix confirmés et hypothèses à confirmer.**

| Élément | Valeur | Statut |
|---|---|---|
| Cible `a1_class`, `rule_level` inclus, découpage aléatoire 80/20, SMOTE sur l'entraînement, CV 10 plis, RF 100 arbres (A) | — | **Confirmé par le planning** |
| Cible `label_gt`, sans `rule_level`, entraînement 1-2 / test 3, export `rf_v1` (B) | — | **Confirmé par le planning** |
| Campagne 99 = validation V | — | **Confirmé par C2** |
| Définition de ML-11 | — | **Confirmé par le planning** |
| Seuils `a1_class` 0-6 / 7-11 / 12+ | — | Fixés par C3 v1.1 ; listés comme « à confirmer par E3 » dans `schemas/README.md` |
| Stratification du découpage 80/20 et des plis | stratifiés sur `a1_class` | **Choix d'implémentation à confirmer** (le planning dit « aléatoire ») |
| Paramètres de SMOTE | `k_neighbors = 5`, `sampling_strategy = "auto"` (défauts d'imbalanced-learn) | **Choix d'implémentation** : A1 ne publie pas ces paramètres (§ 3.13) ; décision d'équipe à consigner |
| CV sur les 80 % seulement, puis test unique sur les 20 % | — | Choix d'implémentation à confirmer |
| Graine 42, autres paramètres du RF par défaut (scikit-learn 1.9.1) | — | Choix d'implémentation |
| Paramètres TF-IDF par défaut, one-hot de la description, composantes temporelles | — | Variables conformes à l'en-tête du tableau 3 de A1 ; **TF-IDF non indiqué dans A1** (choix ML-01) ; sélection ExtraTrees de A1 non reprise (§ 3.13) |
| Lignes `unlabeled` conservées dans A | — | Choix d'implémentation (la cible de A n'est pas `label_gt`) ; à confirmer |
| Priorité à `campaign` sur la colonne `split` (B) | — | Choix d'implémentation ; C3 n'a qu'une colonne `split` pour deux protocoles |
| Ni SMOTE ni CV dans B | — | Lecture du planning (non mentionnés pour B) ; à confirmer |

*Source : planning final ; contrats `schemas/` C2 et C3 v1.1 ; code du dépôt.*

### Justification des choix confirmés

- **Deux protocoles au lieu d'un.**
  - A reproduit la démarche de A1 pour que nos chiffres soient lisibles face à l'article.
  - B supprime les trois sources de fuite que A conserve : la cible dérivée des règles, `rule_level` en entrée, et des alertes d'une même exécution des deux côtés.
  - Le planning (« Lecture correcte des expériences ML ») impose de les présenter comme deux protocoles.
- **`label_gt` pour B.** L'étiquette vient du journal d'exécution (C2), indépendant des règles Wazuh. Elle mesure donc la détection d'une activité réellement jouée, et non la reproduction d'un niveau de règle.
- **Découpage par campagne pour B.** Aucune exécution n'est à la fois en entraînement et en test : le modèle ne peut pas reconnaître une exécution déjà vue.
- **Campagne V réservée.** L'évaluation finale (ML-09) porte sur des données jamais utilisées pour ajuster ou choisir quoi que ce soit.
- **`unlabeled` exclues de B, jamais converties en `benign`.** Une alerte hors fenêtre C2 n'a pas de vérité terrain. La compter comme normale ajouterait des étiquettes non vérifiées (C3).
- **Prétraitement dans le pipeline.** Catégories, groupes, vocabulaire TF-IDF et SMOTE sont appris sur l'entraînement seulement, et dans chaque pli pour A. Aucune information du test n'entre dans l'ajustement.
- **Random Forest.**
  - Le modèle est imposé par le planning, au titre de la reproduction de A1, et il est le modèle principal de A1.
  - Il n'a pas été choisi par comparaison sur nos données, ce qui aurait été une sélection de modèle sans jeu dédié.
  - Il convient au mélange de variables (one-hot, TF-IDF clairsemé, entiers temporels) sans mise à l'échelle.
  - Les autres modèles de A1 sont hors périmètre (ML-06 facultatif).
- **Déséquilibre des classes.**
  - A suit A1 : SMOTE sur l'entraînement seulement, à l'intérieur du pipeline.
  - B n'a pas de rééquilibrage (planning) : son déséquilibre se lit dans les métriques par classe.
  - Aucune pondération de classes n'a été ajoutée, car elle modifierait les deux protocoles sans décision d'équipe.
- **RF 100 arbres, SMOTE, CV 10 plis, 80/20 pour A.** Ces paramètres sont fixés par le planning au titre de la reproduction de A1. Ils sont conformes à l'article pour 80/20, SMOTE sur l'entraînement, 10 plis et 100 arbres. Les écarts restants sont au § 3.13.

## 3.11 Limites connues (avant résultats)

1. **Cible de A dérivée des règles.**
   - `a1_class` est une fonction de `rule_level`, aussi présent en entrée : des scores élevés sont attendus et ne prouvent pas une détection indépendante.
   - Même sans `rule_level` (ML-11), `rule_description` et `rule_groups` peuvent permettre de retrouver la règle, dont le niveau est fixe. C'est une hypothèse : le résultat de ML-11 (F1 macro 0,979) y est compatible, mais la contribution de ces variables n'est pas mesurée (DOC-07, § 6.4).
   - `ml.precheck` et `ml.ml11` mesurent cette part de manière descriptive.
2. **Découpage aléatoire par alerte (A).**
   - Des alertes d'une même exécution se retrouvent en entraînement et en test.
   - Les composantes temporelles (jour, heure, minute) et la ligne de commande peuvent alors suffire à reconnaître l'exécution.
   - Le nombre d'exécutions partagées est compté (`leakage_transparency`) sans bloquer : c'est le protocole reproduit.
3. **Provenance des lignes `unlabeled`.**
   - Elles n'ont pas de campagne. Une alerte `unlabeled` survenue pendant la campagne V ne peut donc pas être reconnue par la colonne `campaign` et serait utilisée par A.
   - Le contrôle préalable exige la vérité terrain C2 ou une déclaration de E2 (V jouée après le gel, livrée à part).
4. **Étiquettes de B.**
   - Le rapprochement par machine et fenêtre de temps peut mal étiqueter une alerte normale survenue pendant une attaque sur la même machine (`schemas/README.md`).
   - **Contrainte de collecte : sur une même machine, les fenêtres des activités normales et celles des attaques ne doivent pas se chevaucher.** Sinon, une alerte tombe dans deux fenêtres d'étiquettes contraires et son `label_gt` dépend de la règle de rapprochement, pas de l'activité.
   - `ml.precheck` signale tout chevauchement de fenêtres C2 sur une même machine (`gt.overlaps`, À VÉRIFIER) et toute exécution portant les deux étiquettes (`runs.single_label`). La séquence de reprise rend alors A et B non éligibles. Tests de régression ajoutés le 16/12/2026.
5. **Une seule campagne de test (B).**
   - Pas d'intervalle de confiance.
   - Les composantes temporelles prennent en test des valeurs (jours) jamais vues à l'entraînement.
6. **SMOTE** interpole aussi les colonnes one-hot, TF-IDF et temporelles. Les lignes synthétiques ne correspondent pas à des alertes réalistes.
7. **Format du jeu.** Parquet (écrit par `tools/build_dataset.py` de E2), CSV UTF-8 sans BOM ou JSONL. En Parquet, `campaign` est relu en flottant quand la colonne contient des valeurs nulles ; il est reconverti en entier, et la conversion est comptée.
8. **Biais temporel possible (B)** (signalé par E4, relecture du 16/12/2026).
   - `label_gt` est construit à partir des fenêtres temporelles de C2. Si les activités normales et les attaques sont jouées à des horaires ou des jours différents, mois, jour, heure et minute peuvent devenir des **indicateurs artificiels de la classe** : le modèle apprendrait l'horaire des exécutions plutôt que leur contenu.
   - Avec une seule campagne de test, ce risque ne peut pas être écarté par les seules métriques de B.
   - **Observé dans les données du 31/12** : en entraînement, attaques à 0, 22 et 23 h UTC, activité normale à 11, 12 et 23 h ; au test, les deux classes à 12-13 h. Les 4 composantes temporelles pèsent 0,585 de l'importance de B (indicatif ; DOC-07, § 6.5).
   - **Analyse de sensibilité proposée** : B sans composantes temporelles, avec les mêmes lignes, étiquettes, partitions, graine et paramètres. Elle est distincte de ML-11, sur une branche séparée soumise à validation (`feature/e3-ml-b-temporal`). Le protocole B et `rf_v1` ne sont pas modifiés.

## 3.12 Résultats

**Obtenus le 31/12/2026 pour A, B et ML-11** sur `dataset_v1` ; présentés et discutés dans DOC-07 (section 6), chaque valeur rattachée à son fichier `results/`. A et ML-11 sont conditionnels à la déclaration sur la période de V (§ 3.2). **ML-09 n'est pas réalisée** : la campagne V n'est pas jouée.

## 3.13 Comparaison avec l'article A1 (relu le 05/12/2026)

Constats tirés du texte de l'article. « Non indiqué » signifie que l'article ne donne pas l'information. **Aucun paramètre du code n'a été modifié à la suite de cette lecture** : chaque écart est à trancher en équipe. Cette comparaison a été faite par E3 seule : E4 n'a pas relu l'article (relecture du 16/12/2026).

**Tableau 3.6 — Protocole A face à l'article A1.**

| Élément | Article A1 (section, tableau) | Notre protocole A | Constat |
|---|---|---|---|
| Données | `alerts.json` de Wazuh, 15 427 événements, 12 machines (8 Windows, 3 Linux, 1 macOS), trois mois, attaques simulées d'après MITRE ATT&CK et activité légitime simultanée (§ 3.2) | Jeu C3 du laboratoire (E2), non encore gelé | Contexte différent ; les volumes ne sont pas comparables |
| Cible | Trois classes « Unknown / Questionable / Dangerous Threat » (danger faible, modéré, élevé), affectées par une « fonction de correspondance » sur le niveau de menace (§ 3.4) | `a1_class` low / medium / high : seuils 0-6 / 7-11 / 12+ de C3 | Trois classes dérivées du niveau : **conforme**. **Seuils non indiqués** dans l'article : les nôtres viennent de C3 (tableau de bord Wazuh), pas de A1 |
| Variables | **Incohérence interne.** Le tableau 2 liste jour, heure, minute, type et nom d'événement, IP source et destination, port, sévérité. L'en-tête de l'échantillon du tableau 3 est « Month Day Hour Minute RuleDescription Groups CommandLine RuleLevel ». Le texte réduit ensuite « de 9 à 7 » variables (§ 3.2, 3.6) | ML-01 suit l'en-tête du tableau 3 : mois, jour, heure, minute, `rule_description`, `rule_groups`, `command_line`, `rule_level` | Conforme au tableau 3, comme le prévoit le planning. Les variables réseau du tableau 2 ne sont pas reprises ; nos alertes C3 n'en ont pas |
| `rule_level` en entrée et source de la cible | « RuleLevel » figure dans le tableau 3 ; la classe est issue du niveau de menace (§ 3.4) | Inclus (A), exclu (B) ; ML-11 mesure son effet | Conforme pour A. L'article ne discute pas cette dépendance entre variable et cible |
| Encodage | One-hot pour les catégories sans ordre, codage entier pour les identifiants à forte cardinalité, MinMaxScaler sur les variables numériques (§ 3.2, 3.5) | One-hot de la description, multi-hot des groupes, TF-IDF de la ligne de commande, pas de mise à l'échelle | **TF-IDF non indiqué** dans l'article : c'est un choix de ML-01. La mise à l'échelle est sans effet sur un Random Forest |
| Ordre normalisation / découpage | Normalisation MinMax **avant** le découpage (§ 3.5) | Toutes les transformations sont ajustées sur l'entraînement seulement | Écart volontaire : évite une fuite (min et max calculés sur le test) |
| Découpage | `train_test_split`, 80 % / 20 % (§ 3.5) ; stratification et graine **non indiquées** | 80/20 stratifié, graine 42 | 80/20 **conforme** ; stratification et graine sont nos choix |
| SMOTE | Sur le jeu d'entraînement, `fit_resample` d'imbalanced-learn (§ 3.5) ; **paramètres non indiqués** | `k_neighbors=5`, `sampling_strategy="auto"`, dans chaque pli | SMOTE sur l'entraînement : **conforme**. `k=5` reste un choix d'implémentation, que l'article ne permet **pas** de confirmer |
| Validation croisée | `KFold(n_splits = 10)` sur les données d'entraînement, pour estimer l'exactitude moyenne (§ 3.6). L'ordre entre SMOTE et la validation croisée n'est pas explicite | `StratifiedKFold(10)`, SMOTE et prétraitement réajustés dans chaque pli | 10 plis **conforme**. Plis stratifiés et SMOTE par pli : nos choix, plus stricts |
| Sélection de variables | « ExtraTrees classifier » + `SelectFromModel` avant le RF (§ 3.6.2) ; « early stopping » mentionné (§ 3.6) | **Aucune** sélection de variables | **Écart non tranché** : à décider en équipe (reproduire ou consigner l'écart) |
| Random Forest | `n_estimators = 100` ; autres paramètres non indiqués (§ 3.6.2) | 100 arbres, graine 42, autres paramètres par défaut | **Conforme** sur le nombre d'arbres |
| Autres modèles | KNN (GridSearchCV, 10 plis), régression logistique, Naive Bayes gaussien, SVM (§ 3.6, tableau 5) | Random Forest seul | Hors périmètre du planning (ML-06 facultatif) |
| Métriques | Exactitude, précision, rappel, F1, TP/TN/FP/FN, TPR, FPR (tableaux 4 et 5) ; RF : exactitude 0,972, précision 0,982, F1 0,978, rappel 0,975. **Moyenne (macro ou pondérée) non indiquée** | Précision, rappel, F1 par classe, F1 macro en CV, exactitude, matrice de confusion | Comparable seulement en partie. Pour le RF, TP + TN + FP + FN = 200 dans le tableau 5, alors que 20 % de 15 427 événements font environ 3 085 : la base de ces comptes n'est pas précisée. Le tableau final restera marqué « non directement comparable » (ML-09) |

*Source : Chamkar et al., 2025 (A1), sections et tableaux cités dans la deuxième colonne ; code du dépôt.*

### Décisions scientifiques ouvertes (à trancher en équipe)

Le code applique aujourd'hui l'option recommandée de chaque ligne ; **aucune n'est validée en équipe**. Le 16/12/2026, E4 a exprimé son accord avec les recommandations D2 à D7 : c'est l'avis d'une relectrice, pas la décision collective attendue. D1 reste à confirmer. Une décision contraire se traduira par un commit explicite et une mise à jour de ce tableau, avant toute exécution réelle.

**Tableau 3.7 — Décisions scientifiques ouvertes.**

| # | Choix | Options | Recommandation E3 et justification | Conséquence |
|---|---|---|---|---|
| D1 | Identité de l'article A1 | Confirmer que A1 = Chamkar *et al.*, *J. Cybersecur. Priv.* 2025, 5, 34 / autre article | Confirmer : c'est le seul article Wazuh + RF + SMOTE + 10 plis + 80/20 trouvé, et il correspond aux paramètres du planning | Si un autre article est visé, le § 3.13 est à refaire |
| D2 | Sélection de variables ExtraTrees + `SelectFromModel` | Reproduire (dans le pipeline, réajustée à chaque pli) / ne pas reproduire et consigner l'écart | **Ne pas reproduire.** L'article ne publie ni les paramètres d'ExtraTrees ni le seuil de `SelectFromModel` : il faudrait inventer deux réglages de plus. Le RF fait déjà sa propre sélection | A est une reproduction partielle sur ce point ; l'écart figure dans le tableau final (ML-09) |
| D3 | SMOTE `k_neighbors` | 5 (défaut) / valeur réglée sur les données | **Garder 5.** Valeur non publiée ; la régler sur nos données ajouterait une sélection de modèle hors protocole | Si une classe a moins de 6 lignes dans la partie entraînement d'un pli, A s'arrête explicitement, sans contournement (contrôle de `ml/protocol_a.py`) |
| D4 | Stratification du découpage 80/20 et des plis | Stratifié / aléatoire simple | **Garder la stratification.** La classe `high` est rare ; un tirage simple peut la retirer du test ou d'un pli. Le tirage reste aléatoire à l'intérieur de chaque classe | Écart mineur, consigné ; à citer comme choix d'implémentation |
| D5 | Seuils `a1_class` 0-6 / 7-11 / 12+ | Seuils de C3 / autres seuils | **Garder C3.** A1 ne publie pas ses seuils ; changer exigerait une nouvelle version de C3 (E2) | Les classes de A ne sont pas celles de A1 au sens strict, seulement de même nature |
| D6 | Lignes `unlabeled` dans A | Conservées / exclues | **Conserver**, à condition que leur absence de la période V soit prouvée (C2 ou déclaration E2, contrôlée par `ml.precheck`). La cible de A est `a1_class`, pas `label_gt`, et A1 utilise toutes les alertes | A et B n'utilisent pas les mêmes lignes ; leurs scores ne sont pas directement comparables (déjà dit au § 3.1) |
| D7 | Ni SMOTE ni CV dans B | Comme aujourd'hui / ajouter SMOTE et CV | **Comme aujourd'hui** : le planning ne les prévoit pas pour B, et le découpage par campagne interdit une CV aléatoire | Le déséquilibre de B se lit dans les métriques par classe, pas dans l'exactitude |

*Source : recommandations de E3 ; avis de E4 du 16/12/2026 (accord sur D2 à D7). Décisions d'équipe non consignées.*

## Relecture E4 du 16/12/2026

- **Relectrice :** E4 (Kawtar). **Date :** 16/12/2026. **Commit examiné :** `3054f53` (PR #16).
- **Verdict communiqué à E3 (message, non signé sur GitHub) :** méthodologie fidèle au code ; six corrections demandées.
- **Corrections et résolution** (E3, 16/12/2026) :
  1. § 3.12 replacé avant le § 3.13 ;
  2. tableaux 3.1 à 3.7 et figure 3.1 numérotés, avec légende et source ;
  3. § 3.2 : le v0 a bien été diffusé par E2 et reçu par E4 (empreinte `a128…a6ad` confirmée par E4, non complétée) ;
  4. § 3.11, point 8 : biais temporel possible du protocole B ;
  5. § 3.11, point 4 : contrainte de non-chevauchement des activités normales et des attaques sur une même machine ;
  6. cette mention de relecture et les preuves associées (`docs/report/evidence_log.md`).
- **Hors du périmètre relu par E4 :** l'article A1 (le § 3.13 reste vérifié par E3 seule) et `ml/train.py`.
- **Accords de E4 consignés comme avis individuels :** recommandations D2 à D7 ; classement A = reproduction, B = adaptation, autres travaux = extensions. Ils ne valent pas décision d'équipe.
- **À revérifier par E4 :** les corrections ci-dessus, appliquées après le commit relu.

## Liste de contrôle d'entrée (plan du rapport, § 3)

- [ ] Texte rédigé dans le modèle de l'école (modèle non disponible dans le dépôt)
- [x] Figures et tableaux numérotés, avec légende et source (16/12/2026)
- [x] Aucun résultat chiffré (rien à rattacher à `results/` pour l'instant)
- [ ] Références au format convenu (format à confirmer)
- [ ] Chaque composant marqué reproduction / adaptation / extension. **Proposition :**
  - A = reproduction ;
  - B = adaptation ;
  - ML-11, contrôle préalable et vérification de livraison = extensions.

  Accord de E4 le 16/12/2026 ; à valider en équipe et face à l'article.
- [x] Écarts avec A1 signalés et vérifiés dans l'article : voir § 3.10 et § 3.13 (identité de l'article à confirmer en équipe)
- [x] Aucune conclusion sur l'écart A/B
- [ ] Limites acceptées par l'équipe
- [x] Relue par E4 le 16/12/2026 sur `3054f53` (voir « Relecture E4 du 16/12/2026 ») ; **corrections à revérifier par E4**
