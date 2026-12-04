# Section 3 — Méthode ML supervisée (DOC-04)

**Autrice :** E3 (Fatima Ezzahra) · **Relectrice prévue :** E4 (Kawtar), mer 2 déc · **État :** brouillon du 01/12/2026, **non relu**.

**Sources de cette section :** le code du dépôt (`ml/features.py`, `ml/protocol_a.py`, `ml/protocol_b.py`, `ml/precheck.py`, `ml/check_delivery.py`), les contrats `schemas/` (C2, C3 v1.1) et le planning final. **L'article A1 (Chamkar et al., 2025) n'est pas dans le dépôt et n'a pas été relu pour rédiger cette section.** Référence probable, trouvée par recherche le 04/12 et **à confirmer par l'équipe** : S. A. Chamkar, M. Zaydi, Y. Maleh, N. Gherabi, « Improving Threat Detection in Wazuh Using Machine Learning Techniques », *Journal of Cybersecurity and Privacy* 5(2):34, 2025, DOI 10.3390/jcp5020034. Le texte intégral n'a pas pu être lu : le site de l'éditeur refuse l'accès automatisé. La comparaison code ↔ article (cible, variables, découpage, SMOTE, modèle, métriques) reste donc à faire, PDF en main. Toute mention « comme A1 » reprend le planning ou la mise en œuvre ML-01. Elle doit être vérifiée dans l'article avant la remise.

**Résultats :** aucun résultat réel n'est encore disponible. Le jeu gelé de E2 n'a pas été reçu et aucune expérience n'a été lancée. Les chiffres obtenus sur données artificielles ne vérifient que le code ; ils ne figurent pas ici. Les résultats et leur discussion relèvent de DOC-07 (S3).

---

## 3.1 Objectif : deux protocoles, pas une comparaison contrôlée

Nous entraînons un classifieur Random Forest sur des alertes Wazuh selon deux protocoles expérimentaux :

| | Protocole A (ML-04) | Protocole B (ML-05) |
|---|---|---|
| Rôle | Reproduire le protocole de A1 sur nos données | Protocole plus strict, adapté à notre laboratoire |
| Étiquettes | `a1_class` (low / medium / high), dérivées du niveau de la règle Wazuh | `label_gt` (attack / benign), issues du journal de vérité terrain |
| `rule_level` en entrée | Oui | Non |
| Découpage | Aléatoire stratifié 80/20 par alerte | Par campagne : entraînement 1-2, test 3 |
| Rééquilibrage | SMOTE sur l'entraînement | Aucun |
| Validation croisée | 10 plis sur les 80 % | Aucune |
| Modèle exporté | Non | Oui : `rf_v1`, utilisé par le service ML (E4) |

A et B changent **trois éléments à la fois** (étiquettes, présence de `rule_level`, découpage). **L'écart A − B compare deux protocoles ; il n'isole ni l'effet de `rule_level` ni celui de la fuite de données.** La seule comparaison contrôlée prévue est ML-11 (§ 3.7).

### Schéma du pipeline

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

## 3.3 Caractéristiques (ML-01)

Un même pipeline scikit-learn (`build_feature_pipeline`) sert à A, à B et à ML-11. D'après la mise en œuvre ML-01, il suit le tableau 3 de A1, adapté au contrat C3.

| Colonne C3 | Caractéristiques | Apprentissage |
|---|---|---|
| `timestamp` | mois, jour, heure, minute (convertis en UTC) | aucun |
| `rule_description` | one-hot ; une valeur inconnue au test donne une ligne de 0 | catégories |
| `rule_groups` | une colonne 0/1 par groupe vu à l'entraînement (multi-hot) | liste des groupes |
| `command_line` | TF-IDF (paramètres par défaut de scikit-learn) ; `null` donne une ligne de 0 | vocabulaire, IDF |
| `rule_level` | valeur brute (A seulement) | aucun |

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
   - En pratique, il faut au moins 13 alertes par classe hors validation.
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

| | A | B |
|---|---|---|
| Validation croisée (10 plis) | exactitude, précision, rappel et F1 **macro** : valeur par pli, moyenne, écart-type | — |
| Test | précision, rappel, F1 par classe, exactitude, matrice de confusion (ordre low, medium, high) | précision, rappel, F1 par classe, exactitude, matrice de confusion (ordre attack, benign) |
| Évaluation finale | campagne V (ML-09, S3) | campagne V (ML-09, S3) |

Dans les matrices, les lignes sont les classes réelles et les colonnes les classes prédites. Le tableau final face au tableau 5 de A1 sera marqué « non directement comparable » (planning, ML-09).

## 3.7 Contrôle ciblé de RuleLevel (ML-11, S3)

ML-11 relance le protocole A **sans `rule_level`**, avec :
- les mêmes étiquettes `a1_class` ;
- les mêmes alertes en entraînement et en test, **dans le même ordre**, donc les mêmes plis ;
- la même graine et les mêmes paramètres.

Le code (`ml/ml11.py`, branche `feature/e3-ml-11`, PR séparée) relit `results/expA/`. Il refuse de s'exécuter si l'empreinte des données, le découpage, l'ordre des lignes ou un paramètre diffère.

ML-11 mesure la dépendance de A envers la variable `rule_level`, toutes choses égales par ailleurs. **Il ne corrige pas les deux autres faiblesses de A** (§ 3.10) :
- la cible reste dérivée des règles Wazuh ;
- les alertes d'une même exécution restent des deux côtés du découpage.

## 3.8 Contrôles de fuite mis en œuvre

| Risque | Contrôle | Preuve technique |
|---|---|---|
| Prétraitement appris sur le test | Pipeline complet ajusté sur l'entraînement seulement (A, B), et dans chaque pli (A) | `test_preprocessing_fitted_on_train_only`, `test_preprocessing_and_smote_fitted_on_each_fold_train_only` |
| SMOTE appliqué hors de l'entraînement | SMOTE dans le pipeline imbalanced-learn, réajusté par pli | même test ; `test_smote_not_applied_to_test` |
| Étiquette ou identifiant utilisé comme caractéristique | Colonnes interdites jamais lues | `test_colonnes_interdites_absentes_et_sans_effet` |
| `rule_level` dans B | Vérifié dans les noms de caractéristiques | `test_rule_level_not_used` |
| Validation V utilisée | Exclue de A et B ; ambiguïté bloquante | `test_validation_ambiguity_blocks*`, `ml.precheck` |
| Même alerte ou même exécution des deux côtés (B) | Erreur | `test_alerts_and_runs_are_disjoint`, `test_run_in_two_campaigns_is_refused` |
| Données artificielles prises pour des résultats | Refus d'écrire dans `models/`, `results/` ou un modèle `rf_v1*` | `test_artificial_*` |

Ces contrôles ont été vérifiés par l'autrice sur données artificielles. **La relecture indépendante des fuites (ML-08) revient à E4** ; la liste de contrôle proposée est `docs/report/ML-08_checklist_fuites.md`.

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
  - `python -m ml.ml11 run --data <jeu> --exp-a results/expA`.

## 3.10 Choix confirmés et hypothèses à confirmer

| Élément | Valeur | Statut |
|---|---|---|
| Cible `a1_class`, `rule_level` inclus, découpage aléatoire 80/20, SMOTE sur l'entraînement, CV 10 plis, RF 100 arbres (A) | — | **Confirmé par le planning** |
| Cible `label_gt`, sans `rule_level`, entraînement 1-2 / test 3, export `rf_v1` (B) | — | **Confirmé par le planning** |
| Campagne 99 = validation V | — | **Confirmé par C2** |
| Définition de ML-11 | — | **Confirmé par le planning** |
| Seuils `a1_class` 0-6 / 7-11 / 12+ | — | Fixés par C3 v1.1 ; listés comme « à confirmer par E3 » dans `schemas/README.md` |
| Stratification du découpage 80/20 et des plis | stratifiés sur `a1_class` | **Choix d'implémentation à confirmer** (le planning dit « aléatoire ») |
| Paramètres de SMOTE | `k_neighbors = 5`, `sampling_strategy = "auto"` (défauts d'imbalanced-learn) | **Hypothèse à confirmer face à A1** ; une autre valeur change l'effectif minimal |
| CV sur les 80 % seulement, puis test unique sur les 20 % | — | Choix d'implémentation à confirmer |
| Graine 42, autres paramètres du RF par défaut (scikit-learn 1.9.1) | — | Choix d'implémentation |
| Paramètres TF-IDF par défaut, one-hot de la description, composantes temporelles | — | Mise en œuvre ML-01 ; **correspondance avec le tableau 3 de A1 non revérifiée ici** |
| Lignes `unlabeled` conservées dans A | — | Choix d'implémentation (la cible de A n'est pas `label_gt`) ; à confirmer |
| Priorité à `campaign` sur la colonne `split` (B) | — | Choix d'implémentation ; C3 n'a qu'une colonne `split` pour deux protocoles |
| Ni SMOTE ni CV dans B | — | Lecture du planning (non mentionnés pour B) ; à confirmer |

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
- **RF 100 arbres, SMOTE, CV 10 plis, 80/20 pour A.** Ces paramètres sont fixés par le planning au titre de la reproduction de A1. Leur conformité à l'article reste à vérifier (voir l'en-tête).

## 3.11 Limites connues (avant résultats)

1. **Cible de A dérivée des règles.**
   - `a1_class` est une fonction de `rule_level`, aussi présent en entrée : des scores élevés sont attendus et ne prouvent pas une détection indépendante.
   - Même sans `rule_level` (ML-11), `rule_description` et `rule_groups` identifient souvent la règle, dont le niveau est fixe.
   - `ml.precheck` et `ml.ml11` mesurent cette part de manière descriptive.
2. **Découpage aléatoire par alerte (A).**
   - Des alertes d'une même exécution se retrouvent en entraînement et en test.
   - Les composantes temporelles (jour, heure, minute) et la ligne de commande peuvent alors suffire à reconnaître l'exécution.
   - Le nombre d'exécutions partagées est compté (`leakage_transparency`) sans bloquer : c'est le protocole reproduit.
3. **Provenance des lignes `unlabeled`.**
   - Elles n'ont pas de campagne. Une alerte `unlabeled` survenue pendant la campagne V ne peut donc pas être reconnue par la colonne `campaign` et serait utilisée par A.
   - Le contrôle préalable exige la vérité terrain C2 ou une déclaration de E2 (V jouée après le gel, livrée à part).
4. **Étiquettes de B.** Le rapprochement par machine et fenêtre de temps peut mal étiqueter une alerte normale survenue pendant une attaque sur la même machine (`schemas/README.md`).
5. **Une seule campagne de test (B).**
   - Pas d'intervalle de confiance.
   - Les composantes temporelles prennent en test des valeurs (jours) jamais vues à l'entraînement.
6. **SMOTE** interpole aussi les colonnes one-hot, TF-IDF et temporelles. Les lignes synthétiques ne correspondent pas à des alertes réalistes.
7. **Format du jeu.** Parquet (écrit par `tools/build_dataset.py` de E2), CSV UTF-8 sans BOM ou JSONL. En Parquet, `campaign` est relu en flottant quand la colonne contient des valeurs nulles ; il est reconverti en entier, et la conversion est comptée.

## 3.12 Résultats

**En attente** du jeu gelé, du contrôle préalable au statut PRÊT et des exécutions réelles. Aucun score n'est rapporté dans cette section. Les résultats de A, B et ML-11, rattachés aux fichiers de `results/` (empreinte, graine, paramètres), seront présentés dans DOC-07.

## Liste de contrôle d'entrée (plan du rapport, § 3)

- [ ] Texte rédigé dans le modèle de l'école (modèle non disponible dans le dépôt)
- [ ] Figures et tableaux numérotés
- [x] Aucun résultat chiffré (rien à rattacher à `results/` pour l'instant)
- [ ] Références au format convenu (format à confirmer)
- [ ] Chaque composant marqué reproduction / adaptation / extension. **Proposition :**
  - A = reproduction ;
  - B = adaptation ;
  - ML-11, contrôle préalable et vérification de livraison = extensions.

  À valider en équipe et face à l'article.
- [x] Écarts avec A1 signalés : voir § 3.10 (non vérifiés dans l'article)
- [x] Aucune conclusion sur l'écart A/B
- [ ] Limites acceptées par l'équipe
- [ ] Relue par E4 (relecture à consigner)
