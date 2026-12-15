# ML supervisé (E3)

## ML-01 — Pipeline de caractéristiques (`ml/features.py`)

**Statut :** implémenté sur `feature/e3-ml-01-ml-02`, **relecture par E4 attendue** (ML-01 et ML-02 dans une seule pull request).

Le pipeline transforme des lignes du contrat **C3** (`schemas/C3_dataset_row_v1.schema.json`) en une matrice numérique, selon le tableau 3 de l'article A1.

| Colonne C3 | Caractéristiques | Cas particuliers |
|---|---|---|
| `timestamp` | `month`, `day`, `hour`, `minute` | Converties en **UTC** (`+0000`, `+01:00` et `Z` sont acceptés). Une heure absente ou illisible déclenche une erreur. |
| `rule_description` | one-hot | Une description inconnue en test donne une ligne de 0. |
| `rule_groups` | une colonne 0/1 par groupe | Plusieurs groupes par alerte sont possibles. Un groupe inconnu est ignoré, `null` ou `[]` donne une ligne de 0, et une chaîne `"a;b"` est refusée (il faut une liste). |
| `command_line` | TF-IDF (paramètres par défaut de scikit-learn) | `null` est traité comme un texte vide, donc une ligne de 0. Un mot inconnu en test est ignoré. |
| `rule_level` | valeur brute | Seulement avec `include_rule_level=True`. |

**Corpus vide :** si toutes les `command_line` d'entraînement sont nulles (ou sans mot), aucun vocabulaire n'est appris. La partie TF-IDF produit alors **0 colonne**, en fit comme en transform (`vocabulary_empty_ = True`), et le reste du pipeline fonctionne normalement.

**Jamais utilisées :** `label_gt`, `a1_class`, `split`, `run_id`, `campaign`, `alert_id` (`FORBIDDEN_COLUMNS`), ni aucune autre colonne non listée. Elles peuvent être présentes ou absentes, cela ne change pas la sortie.

### Utilisation

```python
import pandas as pd
from ml.features import build_feature_pipeline, feature_names

train = pd.read_parquet("data/dataset_v1.parquet")   # lignes C3 (listes = vraies listes)
pipe = build_feature_pipeline(include_rule_level=True)   # option obligatoire : True ou False
X_train = pipe.fit_transform(train)    # apprend catégories, groupes, vocabulaire, IDF
X_test = pipe.transform(test)          # n'apprend rien ; même nombre de colonnes
feature_names(pipe)                    # ex. "time__hour", "groups__group=windows", "cmd__tfidf=powershell"
```

- La sortie est un `numpy.ndarray` dense de `float`, une ligne par alerte d'entrée.
- **Aucune ligne n'est filtrée.** Le choix des lignes d'entraînement (par exemple exclure `unlabeled` pour la cible `label_gt`) revient au banc d'entraînement (ML-02 et suivants).
- **Depuis un CSV C3**, les listes sont écrites `a;b`. Il faut d'abord les convertir, par exemple avec `tools/validate.py:load_documents(path, load_schema("C3"))`, comme dans les tests.
- **Sauvegarde :** `joblib.dump(pipe, ...)`. Le programme qui recharge le pipeline doit pouvoir faire `import ml.features` (lancé depuis la racine du dépôt, ou avec la racine dans `PYTHONPATH`) et utiliser **la même version de scikit-learn** (fixée dans `requirements.txt`).

### Tests

```bash
.venv/Scripts/python.exe -m pytest -v
```

Les tests ML-01 se trouvent dans `tests/test_features.py` (ceux de ML-02 dans `tests/test_train.py`). Ils utilisent `fixtures/c3_dataset_example.csv` et quelques lignes marquées `[ARTIFICIEL]`, qui ne servent qu'à tester le code.

### Limites connues

- Les seuls exemples C3 disponibles sont 3 lignes : 1 synthétique et 2 réelles `unlabeled`. Le pipeline **n'a pas encore été exécuté sur `data/dataset_v1.parquet`** (pas encore livré).
- La sortie est dense : avec un très grand vocabulaire TF-IDF, la mémoire peut devenir un problème. On peut limiter le vocabulaire avec `build_feature_pipeline(..., tfidf_max_features=N)` (aucune limite par défaut).
- Le découpage TF-IDF par défaut ne garde que les mots d'au moins 2 caractères alphanumériques. Les options d'une seule lettre (`/c`, `-e`) sont donc ignorées. Ce choix n'est pas encore validé.
- `rule_level` est passé tel quel, sans mise à l'échelle (inutile pour un Random Forest).
- `rule_description` est un one-hot exact : deux descriptions qui ne diffèrent que d'un caractère donnent deux catégories distinctes.

## ML-02 — Banc Random Forest et modèle de test (`ml/train.py`)

**Statut :** implémenté sur `feature/e3-ml-01-ml-02`, **relecture par E4 attendue**. Le modèle n'a pas encore été intégré dans le service de E4.

> **SMOKE TEST — DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES**

### Commande

```bash
.venv/Scripts/python.exe -m ml.train smoke              # écrit dans models/
.venv/Scripts/python.exe -m ml.train smoke --out-dir D  # ou dans un autre dossier
```

Fichiers produits, **ignorés par Git et à ne jamais committer** :

| Fichier | Contenu |
|---|---|
| `models/rf_smoke.joblib` | Le **Pipeline complet** : étape `features` (ML-01) puis étape `rf` (Random Forest) |
| `models/rf_smoke.metadata.json` | Cible, `classes_`, noms des caractéristiques, `include_rule_level`, graine, paramètres du RF, versions de Python et des paquets, origine et empreinte SHA-256 des données, empreinte du modèle |
| `models/rf_smoke.metrics.json` | Précision, rappel, F1, effectifs train et test par classe, matrice de confusion, lignes exclues ou ignorées |

### Ce que fait le banc

1. **Données** : `ml/smoke_data.py` génère 29 lignes C3 **inventées**, toujours identiques. Leurs descriptions commencent par `[ARTIFICIEL]`. Elles sont vérifiées contre le schéma C3 avec `tools/validate.py`.
2. **Sélection** pour la cible `label_gt` :
   - les lignes `unlabeled` sont **exclues** et comptées, jamais converties en `benign` ;
   - seules les lignes `split=train` et `split=test` sont utilisées ;
   - les lignes `validation` et `unassigned` sont comptées et **ignorées**, sans être réaffectées.
3. **Contrôles** : l'exécution s'arrête avec une erreur explicite si train ou test est vide, s'il manque `attack` ou `benign` dans l'un des deux, ou si une ligne viole C3.
4. **Entraînement** : `RandomForestClassifier(n_estimators=100, random_state=42)` avec les autres paramètres par défaut de scikit-learn 1.9.1. Le Pipeline complet est ajusté sur **train uniquement**, et test ne sert qu'aux prédictions et aux métriques.
5. **Métriques** : elles sont calculées dans l'ordre explicite `["attack", "benign"]`. Dans la matrice de confusion, les lignes sont les classes réelles et les colonnes les classes prédites.

**Graine :** `RANDOM_SEED = 42` dans `ml/train.py`. Elle fixe les tirages du Random Forest. Deux exécutions donnent les mêmes probabilités, ce qui est vérifié par un test.

**Réglage du smoke test :** cible `label_gt` et `include_rule_level=False`. Ce réglage prépare le protocole B mais **n'est pas le protocole B**. Il n'y a ici ni protocole A, ni ML-11, ni validation croisée, ni SMOTE.

**Scores du smoke test :** les lignes de test reprennent les mêmes modèles de lignes que l'entraînement. Des scores parfaits sont donc attendus et ne prouvent rien, sauf que le banc fonctionne de bout en bout.

## Livraison du jeu gelé attendue pour ML-04 / ML-05 (E2 → E3)

**Aucune expérience réelle n'est lancée avant réception et vérification de ces éléments.** Formats vérifiés le 01/12/2026 avec `tools/validate.py C3` et `ml.protocol_a` / `ml.protocol_b` (112 lignes artificielles) :

| Format | Accepté ? | Remarque |
|---|---|---|
| **CSV** UTF-8 **sans BOM**, en-tête = noms des colonnes C3, listes séparées par `;`, cellule vide = `null`, `campaign` entier (`1`, pas `1.0`) | ✅ | Format recommandé |
| **JSONL** (un objet C3 par ligne, listes en vraies listes JSON) ou JSON | ✅ | Le plus sûr pour les listes |
| CSV avec BOM (Excel, `Export-Csv -Encoding UTF8` de PowerShell 5.1) | ❌ | Toutes les lignes refusées (1re colonne lue `﻿alert_id`) |
| `DataFrame.to_csv()` de pandas sans préparation | ❌ | Listes écrites `['a', 'b']`, `campaign` écrit `1.0` |
| `to_csv()` après `";".join` des listes et `campaign.astype("Int64")` | ✅ | |
| Parquet | ❌ | Ni `pyarrow` ni `fastparquet` dans l'environnement (le validateur échoue) ; possible seulement après ajout d'une version fixée |

Avant l'envoi : `python tools/validate.py C3 <fichier>` doit afficher `n/n document(s) valide(s)`.

À fournir avec le fichier (hors Git : `data/dataset_v*.csv` et `*.parquet` sont ignorés) :

1. Emplacement, date et heure du gel, commit de `build_dataset.py`, fichier C2 utilisé et fiche du jeu.
2. **SHA-256 du fichier exact** et commande utilisée (`Get-FileHash -Algorithm SHA256` ou `sha256sum`) ; vérifié par E3 avant toute exécution.
3. Les 18 colonnes obligatoires de C3 (le schéma complet est validé).
4. **Validation V sans ambiguïté** : si des lignes de campagne 99 sont présentes, `campaign = 99` ⇔ `split = validation` sur chaque ligne (sinon arrêt). Les lignes `unlabeled` ont `campaign = null` : elles ne peuvent pas être reconnues comme appartenant à V. Il faut donc confirmer qu'**aucune alerte du jeu v1, même `unlabeled`, ne date de la période de V** (heures de fin de la campagne 3 et de début de V), et livrer V dans un fichier séparé avec sa propre empreinte.
5. Effectifs : tableau campagne × `label_gt` (B exige attack **et** benign dans les campagnes 1-2 et dans la campagne 3) ; tableau `a1_class` hors validation (A exige **au moins 13 alertes par classe** avec SMOTE k=5 et 10 plis).
6. Un `run_id` n'appartient qu'à une campagne ; aucun `alert_id` en double.

### Contrôle préalable à réception (`ml/precheck.py`) — n'entraîne aucun modèle

```bash
.venv/Scripts/python.exe -m ml.precheck --data data/dataset_v1.csv     --expected-sha256 <empreinte annoncée par E2> --ground-truth data/ground_truth.csv     --out results/precheck/precheck_dataset_v1.json
```

Statut global : **BLOQUÉ** (code 1), **À COMPLÉTER** (code 2 : preuve absente) ou **PRÊT** (code 0). Seul PRÊT autorise les commandes `run`.

| Contrôle | Niveau si échec | Comment |
|---|---|---|
| Format lisible, pas de BOM, empreinte = celle annoncée | BLOQUANT (empreinte non fournie : À VÉRIFIER) | SHA-256 du fichier exact |
| Schéma C3, `alert_id` en double | BLOQUANT | `tools/validate.py` réutilisé |
| Lignes artificielles, type et valeurs de `campaign`, `a1_class` ↔ `rule_level` | BLOQUANT | |
| Un `run_id` dans une seule campagne | BLOQUANT | une seule étiquette par `run_id`, `unlabeled` sans `run_id` : À VÉRIFIER |
| Avec C2 (`--ground-truth`) : `run_id` connus, campagne, `label_gt` = `kind`, `agent_name` = `host`, horodatage dans la fenêtre | BLOQUANT | fenêtres qui se chevauchent : À VÉRIFIER |
| Réservation de V (`campaign 99` ⇔ `split=validation`) | BLOQUANT | même fonction que A et B |
| **Lignes `unlabeled` et période de V** | sans C2 : **À VÉRIFIER** ; avec C2 : BLOQUANT si une ligne `unlabeled` tombe dans la période des exécutions 99 | `campaign = null` ne prouve **rien** sur la provenance ; preuves à recueillir listées dans le bilan |
| Effectifs A **après découpage 80/20 et dans chaque pli** (entraînement et évaluation du pli) | BLOQUANT | mêmes fonctions que `run` (aucun ajustement) |
| Effectifs B par campagne × classe, train et test | BLOQUANT si une classe manque | désaccords de `split` : À VÉRIFIER |
| Exécutions des deux côtés en A ; `rule_description` → `a1_class` | INFO | à lire pour ML-11 |

## ML-04 — Protocole A (`ml/protocol_a.py`)

**Statut (01/12/2026) : ML-04 N'EST PAS TERMINÉE.**

| | ML-04 (protocole A) | ML-05 (protocole B) |
|---|---|---|
| **Tests techniques** (code vérifié sur données ARTIFICIELLES) | ✅ réussis (`tests/test_protocol_a.py`) | ✅ réussis (`tests/test_protocol_b.py`) |
| **Résultats expérimentaux** (jeu gelé de E2) | ❌ absents : `results/expA` non produit | ❌ absents : `results/expB` et `rf_v1` non produits |
| **Relecture des fuites** (E4, ML-08) | ❌ à faire | ❌ à faire |

Les chiffres obtenus sur données artificielles prouvent seulement que le code fonctionne ; ce ne sont **pas** des résultats expérimentaux. Aucune expérience réelle n'est lancée avant réception et vérification du jeu gelé (empreinte, colonnes, effectifs, identification de la validation V).

### Règles appliquées (planning final : « reproduction du protocole de A1 »)

| Règle | Mise en œuvre |
|---|---|
| Cible `a1_class` (low 0-6 / medium 7-11 / high 12+) | Cohérence avec `rule_level` vérifiée (erreur sinon). 3 classes obligatoires : jamais réduites automatiquement |
| Avec `rule_level` | Inclus dans les caractéristiques (vérifié) |
| Lignes utilisées | **Toutes**, y compris `label_gt = unlabeled` : la cible n'est pas `label_gt`, le filtre du protocole B ne s'applique pas. `label_gt` n'est pas lu |
| Validation V | Exclue (campagne 99 ou `split=validation`) ; ambiguïté **bloquante** (même règle que B, `reserve_validation`) |
| Découpage | Aléatoire stratifié 80/20 sur `a1_class`, graine 42 ; colonne `split` non utilisée (désaccords comptés). Affectation écrite dans `split_assignment.csv` pour que ML-11 réutilise **exactement** le même découpage |
| Validation croisée | `StratifiedKFold(10, shuffle, graine 42)` sur les 80 % ; F1/précision/rappel macro et exactitude par pli, moyenne et écart-type |
| SMOTE | Dans **un seul pipeline imbalanced-learn** : caractéristiques ML-01 → SMOTE (`k_neighbors=5`, `auto`, graine 42 — **choix d'implémentation à confirmer**) → RF 100 arbres. `cross_validate` re-ajuste ce pipeline dans chaque pli sur la partie entraînement du pli : le prétraitement et SMOTE ne voient jamais la partie évaluation. SMOTE n'agit pas en prédiction |
| Test final | Modèle ajusté sur les 80 %, évalué une seule fois sur les 20 % |
| Effectifs | Arrêt explicite (`InsufficientDataError`) si une classe a moins de 10 lignes d'entraînement (10 plis) ou moins de 6 dans l'entraînement d'un pli (SMOTE k=5). En pratique il faut **au moins 13 alertes par classe** hors validation. Le protocole n'est jamais modifié en silence |
| Modèle | **Non exporté** (classes low/medium/high, pas le format attendu par le service C4) |

### Commandes

```bash
.venv/Scripts/python.exe -m ml.protocol_a run --data data/dataset_v1.csv     # écrit results/expA/
.venv/Scripts/python.exe -m ml.protocol_a artificial --out-dir <dossier temporaire>
.venv/Scripts/python.exe -m pytest tests/test_protocol_a.py -v
```

Sorties : `config.json` (paramètres, empreintes, commit, versions dont imbalanced-learn), `metrics.json` (effectifs avant/après SMOTE, CV par pli, test, contrôles d'effectifs, indicateurs de fuite), `predictions_test.csv`, `split_assignment.csv`.

### Pourquoi les scores de A ne prouvent pas une détection indépendante

`a1_class` est **calculée à partir de `rule_level`** (seuils fixes), et `rule_level` est **aussi une entrée** du modèle. Le Random Forest peut donc retrouver la classe en apprenant les seuils, sans rien apprendre du comportement de l'alerte : un score proche de 1 est attendu. De plus, le découpage aléatoire place des alertes d'une même exécution des deux côtés (compté dans `leakage_transparency`). Ce résultat reproduit le protocole de A1 ; il ne mesure pas notre capacité à détecter une attaque. ML-11 (S3) mesurera la dépendance envers `rule_level` en relançant A **sans** `rule_level`, avec les mêmes étiquettes, découpage, graine et paramètres.

### Tests techniques constatés le 01/12/2026 (données ARTIFICIELLES — pas un résultat expérimental)

- 83 lignes, 80 utilisées (low 40, medium 25, high 15 ; dont 8 `unlabeled`), 3 de validation exclues ; train 64 → 96 après SMOTE (32 par classe), test 16.
- CV 10 plis : F1 macro 1,000 ± 0,000 ; test : matrice diagonale. **Score parfait attendu** : il illustre la fuite décrite ci-dessus.
- 6 exécutions présentes à la fois en train et en test (14 lignes de test concernées).

### Limites

- SMOTE interpole aussi les colonnes one-hot, TF-IDF et temporelles : les lignes synthétiques ne correspondent pas à des alertes réalistes (comme dans A1).
- **SMOTE `k_neighbors=5` (et `sampling_strategy='auto'`) est un choix d'implémentation à confirmer** : ni le planning ni nos notes ne donnent les paramètres de A1 ; ce sont les valeurs par défaut d'imbalanced-learn 0.14.2. À vérifier dans l'article A1 et à valider en équipe avant l'exécution réelle ; une autre valeur change aussi l'effectif minimal par classe.
- Même blocage que B pour le Parquet (pas de `pyarrow`).

## ML-05 — Protocole B (`ml/protocol_b.py`)

**Statut (01/12/2026) : ML-05 N'EST PAS TERMINÉE** (voir le tableau de statut de la section ML-04 : tests techniques réussis, résultats expérimentaux absents, relecture ML-08 à faire).

### Règles appliquées

| Règle | Mise en œuvre |
|---|---|
| Cible `label_gt` (attack / benign) | `unlabeled` exclues et comptées, jamais converties |
| Sans `rule_level` | `include_rule_level=False` ; vérifié dans les noms de caractéristiques (erreur sinon) |
| Train = campagnes 1-2, test = campagne 3 | Affectation **calculée depuis `campaign`** (options `--train-campaigns`, `--test-campaigns`) |
| Validation V réservée (ML-09, S3) | Exclues du train **et** du test : `campaign == 99` (C2) **ou** `split == validation` |
| **Priorité à `campaign`** | L'affectation train/test est calculée depuis `campaign`. C3 n'a qu'une colonne `split` « selon le protocole » : elle ne peut pas servir à la fois à A et à B. Une ligne `split=train` en campagne 3 (ou `split=test` en campagne 1-2) est donc affectée selon sa campagne ; le désaccord est **signalé** (console, `metrics.json`, fiche) mais **non bloquant** |
| **Ambiguïté sur la validation V : bloquante** | Campagne 99 sans `split=validation`, ou `split=validation` hors campagne 99 → erreur `ValidationReservationAmbiguity` : **l'exécution réelle s'arrête** jusqu'à clarification par E2. Seule la sous-commande `artificial` (jeu qui contient ces cas exprès) les exclut avec un avertissement ; cette option est refusée pour des données non artificielles |
| Campagne inconnue (ni 1-3 ni 99) sur une ligne étiquetée | **Erreur** |
| Type de `campaign` | Entier attendu ; un flottant entier (1.0, cas du Parquet avec des nuls) est converti **et compté** ; texte, booléen ou 1.5 → erreur |
| Disjonction | Erreur si un `alert_id` ou un `run_id` est commun à train et test, ou si un `run_id` apparaît dans deux campagnes |
| Prétraitement | Pipeline complet (ML-01 + RF 100 arbres, graine 42) ajusté **sur train seulement** ; X = colonnes d'entrée ML-01 uniquement |
| Garde-fou | Des données artificielles (`[ARTIFICIEL]`, `[FIXTURE…`) ne peuvent écrire ni dans `models/` ni un modèle nommé `rf_v1*` ; `run` refuse un fichier artificiel |

### Commandes

```bash
# Données réelles (jeu gelé de E2) : écrit results/expB/ et models/rf_v1.{joblib,metadata.json,card.md}
.venv/Scripts/python.exe -m ml.protocol_b run --data data/dataset_v1.csv

# Vérification du code sur données ARTIFICIELLES (dossier temporaire obligatoire)
.venv/Scripts/python.exe -m ml.protocol_b artificial --out-dir <dossier temporaire>

.venv/Scripts/python.exe -m pytest tests/test_protocol_b.py -v
```

Sorties : `config.json` (configuration complète, SHA-256 du fichier et des lignes, commit Git, versions, commande), `metrics.json` (effectifs, exclusions, incohérences, métriques), `predictions_test.csv` ; à côté du modèle : `.metadata.json` (lu par `ml/worker.py` : `model_version`, `include_rule_level=false`) et `.card.md` (fiche du modèle).

### Tests techniques constatés le 01/12/2026 (données ARTIFICIELLES — pas un résultat expérimental)

- `ml.protocol_b artificial` : 29 lignes ; train 15 (campagnes 1-2), test 8 (campagne 3) ; 3 `unlabeled` et 3 lignes de validation exclues ; les 3 incohérences de `split` placées volontairement sont signalées.
- `ml.worker --fixtures fixtures/c1_alerts --model <rf_b_ARTIFICIEL.joblib>` : 5 alertes `done`, 0 erreur ; `tools/validate.py C4` : 5/5 valides. Le worker de E4 charge donc un modèle du protocole B **sans modification**.
- `pytest tests` : 76 réussis (31 pour ML-05) le 01/12 au commit ML-05 ; 92 avec ML-04. Le smoke test ML-02 est inchangé (même empreinte `67531e0e…`).

### Limites et points ouverts

- **Lecture Parquet impossible** dans l'environnement actuel : ni `pyarrow` ni `fastparquet` (absents de `requirements.txt`). Formats acceptés : voir « Livraison du jeu gelé attendue » ci-dessus.
- **Git** (modèle de PR : « aucune donnée brute, aucun modèle commité ») : `*.joblib` et `*.parquet` sont ignorés globalement, donc `models/rf_v1.joblib` n'est jamais commité ; il est recréé par la commande ci-dessus ou transmis à E4 hors Git. Un jeu C3 en CSV (`data/dataset_v*.csv`) est aussi ignoré. **Versionnables** : `models/rf_v1.metadata.json`, `models/rf_v1.card.md` (fiche du modèle, livrable du planning) et `results/expB/` (configuration, métriques, prédictions par `alert_id` : pas de contenu d'alerte brute).
- Une seule campagne de test : pas d'intervalle de confiance. La comparaison avec A compare **deux protocoles** (étiquettes, RuleLevel et découpage changent ensemble).
- Les étiquettes dépendent du rapprochement machine + fenêtre de temps de E2 (voir `schemas/README.md`).

## ML-11 — Contrôle ciblé de RuleLevel (`ml/ml11.py`, Sprint 3)

**Statut : code prêt et testé sur données ARTIFICIELLES ; aucune exécution réelle** (elle suppose `results/expA/` produit sur le jeu gelé).

Définition (planning, fiche S3-E3) : protocole A relancé **sans `rule_level`**, avec les mêmes étiquettes `a1_class`, le même découpage 80/20, la même graine et les mêmes paramètres.

```bash
.venv/Scripts/python.exe -m ml.protocol_a run --data data/dataset_v1.csv                 # d'abord : results/expA/
.venv/Scripts/python.exe -m ml.ml11 run --data data/dataset_v1.csv --exp-a results/expA   # écrit results/ml11/ et results/ruleLevel_ablation.md
.venv/Scripts/python.exe -m ml.ml11 artificial --out-dir <dossier temporaire>             # A puis ML-11, artificiel
```

| Règle | Mise en œuvre |
|---|---|
| Mêmes lignes et même découpage | Relit `results/expA/split_assignment.csv` : mêmes alertes en train et en test, **dans le même ordre** (l'ordre fixe les 10 plis). Refus si une alerte manque, est en trop, en double, change de côté, ou si l'ordre change |
| Mêmes données | L'empreinte des lignes doit être égale à `data_rows_sha256` de `results/expA/config.json` |
| Même graine et mêmes paramètres | 80/20, CV 10 plis, SMOTE, RF 100 arbres : les valeurs de `config.json` de A doivent égaler les constantes du code, sinon refus |
| Découpage authentique | Le découpage enregistré doit être exactement celui que la graine reproduit sur ces données |
| Seule différence | `include_rule_level=False`. Même fonction `fit_evaluate` que A. Un test prouve qu'avec `include_rule_level=True` elle redonne **exactement** les résultats de A |

Sorties : `config.json` (références et empreintes des fichiers de A, paramètres partagés, `differences_vs_A`), `metrics.json`, `predictions_test.csv`, `comparison_with_A.json` (moyennes de CV, **écarts appariés pli par pli**, exactitude, F1 macro et F1 par classe de A et de ML-11).

**Livrable du planning : `results/ruleLevel_ablation.md`** (option `--report`). Il contient la provenance, le tableau de validation croisée avec les écarts pli par pli, le test, les diagnostics et les limites de lecture. Les plis sont identiques pour A et ML-11 : l'écart pli par pli est donc une comparaison appariée. Aucun test statistique n'est appliqué, car avec un seul découpage et 10 plis, un écart de l'ordre de l'écart entre plis n'est pas concluant. Sur données artificielles, le rapport porte la bannière « DONNÉES ARTIFICIELLES » et ne peut pas être écrit dans `results/`.

**Ce que ML-11 ne corrige pas.**

- **La cible reste dérivée des règles Wazuh.** `rule_description` et `rule_groups` identifient souvent la règle, dont le niveau est fixe : `a1_class` peut rester déductible sans `rule_level`. Le diagnostic `rule_description_a1_class` mesure cette part sans modèle.
- **Le découpage reste aléatoire par alerte.** Des alertes d'une même exécution restent en entraînement et en test.

ML-11 mesure la dépendance de A envers la **variable** `rule_level`, toutes choses égales par ailleurs ; ce n'est pas une mesure de détection indépendante.

Sur données artificielles, les scores de A et de ML-11 sont tous deux parfaits, et chaque description du test a été vue en entraînement avec une seule classe. Ce n'est **pas** un résultat : cela illustre la première limite.

## ML-09 — Évaluation finale sur la campagne V (`ml/ml09.py`, Sprint 3)

**Statut (15/12/2026) : code prêt et testé sur données ARTIFICIELLES ; aucune évaluation réelle** (pas de jeu gelé, pas de campagne V jouée). Proposition préparée **après le gel du code du 08/12** : son intégration à la version remise est une décision de l'équipe.

```bash
# Après protocol_b run et/ou protocol_a run sur le MÊME fichier :
.venv/Scripts/python.exe -m ml.ml09 run --data data/dataset_v1.parquet                 # V dans le même fichier
.venv/Scripts/python.exe -m ml.ml09 run --data data/dataset_v1.parquet --validation data/dataset_v1_V.parquet
.venv/Scripts/python.exe -m ml.ml09 artificial --out-dir <dossier temporaire>          # A, B puis ML-09, artificiel
```

| Règle | Mise en œuvre |
|---|---|
| Rôle de V | Lignes `campaign = 99` **et** `split = validation` (même fonction `reserve_validation` que A et B ; toute ambiguïté arrête). V n'est lue qu'ici, en prédiction : elle n'a servi à ajuster ni à choisir aucun modèle |
| Fichier V séparé | `--validation` : il ne doit contenir que V ; ses `alert_id` et `run_id` doivent être absents des campagnes d'apprentissage (sinon arrêt) |
| A et B indépendants | Chaque protocole est **évalué**, **non évalué** (entrée absente) ou **refusé** (provenance incohérente) sans bloquer l'autre |
| Provenance de A | Même empreinte des lignes, mêmes paramètres que le code, même découpage (repris de ML-11). A n'exporte pas de modèle : il est réajusté sur **exactement** les mêmes 80 %, et la reproduction est **prouvée** (CV pli par pli et prédictions de test égales à `results/expA`), sinon refus |
| Provenance de B | Empreinte du modèle = métadonnées (et `SHA256SUMS` s'il existe), même version de scikit-learn, colonnes d'entrée sans `rule_level`, prédictions de test de `results/expB` recalculées et identiques |
| B sur V | Lignes `attack`/`benign` seulement ; les `unlabeled` sont exclues et comptées, jamais converties |
| Métriques | Précision, rappel, F1 par classe, moyennes macro **et** pondérée, exactitude, matrice de confusion. Une classe absente de V est signalée : ses métriques valent 0 par convention et ne mesurent rien |
| A ≠ B | Cibles, classes et variables différentes : tableaux séparés, jamais d'écart A − B |
| Tableau 5 de A1 | Ligne RF de A1 citée telle quelle (0,972 / 0,982 / 0,975 / 0,978), marquée **non directement comparable** |
| Codes de sortie | 0 : au moins un protocole évalué, aucun refus ; 1 : un refus de provenance ; 2 : rien d'évalué (V ou entrées absentes) |

Sorties : `results/final_ml.md` (livrable du planning, option `--report`), `results/ml09/final_ml.json` (métriques, empreintes, statuts), `results/ml09/predictions_V_A.csv` et `predictions_V_B.csv`. Sur données artificielles, tout porte la bannière « DONNÉES ARTIFICIELLES » et rien ne peut être écrit dans `results/`.

## Livraison de `rf_v1` à E4 (ML-05 → service ML)

Vérification **sans réentraînement** (`ml/check_delivery.py`) : fichiers, métadonnées (protocole B, `label_gt`, classes `attack`/`benign`, `include_rule_level=false`, colonnes d'entrée = celles que construit `ml/worker.py`), empreintes, versions (scikit-learn identique obligatoire), chargement par `ml.worker.SklearnModel`, chaîne C1 → C4 sur `fixtures/c1_alerts` validée par `tools/validate.py C4`.

Procédure (à exécuter **seulement** après un contrôle préalable PRÊT et `ml.protocol_b run`) :

1. **E3** : `python -m ml.check_delivery --model models/rf_v1.joblib --write-sums` → statut `LIVRABLE` attendu ; écrit `models/rf_v1.SHA256SUMS`.
2. **E3** : transmettre **hors Git** (`*.joblib` est ignoré) `rf_v1.joblib`, `rf_v1.metadata.json`, `rf_v1.card.md`, `rf_v1.SHA256SUMS` ; annoncer par écrit les empreintes et le commit (`git_commit` des métadonnées). La fiche, les métadonnées et `results/expB/` sont versionnables (commit séparé).
3. **E4** : copier les quatre fichiers dans `models/` puis `python -m ml.check_delivery --model models/rf_v1.joblib` sur sa machine (mêmes versions que `requirements.txt`) → `LIVRABLE`.
4. **E4** : `python ml/worker.py --fixtures fixtures/c1_alerts --model models/rf_v1.joblib --out <fichier>` puis `python tools/validate.py C4 <fichier>`.

Un modèle entraîné sur données artificielles obtient au mieux « TEST TECHNIQUE (données artificielles) : NON LIVRABLE » ; nommé `rf_v1*`, il est BLOQUÉ. Vérifié le 01/12/2026 sur `rf_b_ARTIFICIEL` (dossier temporaire) : 8 contrôles OK, 5/5 C4 valides, provenance « NON LIVRABLE ».

**Hors du périmètre de ce contrôle (décisions E2/E4)** : la conversion C1 → colonnes du modèle reste dans `ml/worker.py` (voir « Inférence » ci-dessous) ; la règle `route_to_copilot = rf_label != benign` est marquée « à confirmer en équipe » dans le worker.

## Inférence : utiliser le modèle de test (pour E4)

*Interface proposée par E3, **à valider avec E4**. Le chargement dans le service de E4 (INT-01) **n'a pas encore été testé**.*

### 1. Recréer le modèle (il n'est pas versionné)

Depuis la racine du dépôt, sous Windows :

```bash
py -3.12 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m ml.train smoke   # crée models/rf_smoke.joblib (+ métadonnées, métriques)
```

### 2. Charger et prédire

```python
import joblib
import pandas as pd
from ml.train import predict_label_and_proba

model = joblib.load("models/rf_smoke.joblib")
X = pd.DataFrame([{
    "timestamp": "2026-11-21T19:39:03.600+0000",
    "rule_description": "Windows Logon Success",
    "rule_groups": ["windows", "windows_security", "authentication_success"],
    "command_line": None,
}])
rf_label, rf_proba = predict_label_and_proba(model, X)   # tableaux numpy, une valeur par ligne
# -> rf_label[0] = "attack" ou "benign" ; rf_proba[0] = probabilité de cette classe
```

- `joblib.load` a besoin de pouvoir importer `ml.features`. Le processus doit donc être lancé depuis la racine du dépôt, ou avoir cette racine dans `PYTHONPATH`.
- Il faut utiliser les mêmes versions que `versions` dans `models/rf_smoke.metadata.json`, en particulier scikit-learn 1.9.1.
- Ne charger qu'un fichier `.joblib` de confiance : un fichier joblib peut exécuter du code au chargement.

### 3. Entrée attendue

Un `pandas.DataFrame`, une ligne par alerte. Les colonnes nécessaires sont listées dans `inference_input_columns` des métadonnées. **Aucune étiquette, aucun `split`, aucun identifiant n'est nécessaire.** Les colonnes en plus (`alert_id`, `agent_name`...) sont acceptées et ignorées.

| Colonne | Type | Obligatoire | Valeur absente | Inconnue à l'entraînement |
|---|---|---|---|---|
| `timestamp` | texte ISO (`2026-11-21T19:39:03.600+0000`, `...Z`, `+01:00`) | oui, non nul | **erreur** `ValueError` | — |
| `rule_description` | texte | colonne oui | `None` : traité comme inconnu (ligne de 0) | ligne de 0 |
| `rule_groups` | **liste** de textes | colonne oui | `None` ou `[]` : ligne de 0 ; une chaîne `"a;b"` : **erreur** `TypeError` | groupe ignoré |
| `command_line` | texte ou `None` | colonne oui | `None`, `NaN` ou `""` : ligne TF-IDF de 0 | mot ignoré |
| `rule_level` | entier 0–16 | seulement si le modèle a `include_rule_level=True` (**pas `rf_smoke`**) | non prévu (C3 l'impose) ; comportement non testé | — |

Une colonne nécessaire **absente** du DataFrame provoque `ValueError: columns are missing`. Ces comportements ont été observés sur `rf_smoke` le 23/11/2026.

### 4. Lire `rf_proba` (C4)

`rf_proba` est **la probabilité de la classe prédite**, lue dans la colonne de `predict_proba` qui correspond à `rf_label` dans `model.classes_`. Pour `rf_smoke`, `classes_ = ["attack", "benign"]`, mais il ne faut **pas** supposer cet ordre : `predict_label_and_proba` le lit dans le modèle. `rf_label` est toujours égal à `model.predict(X)`.

Le contrat C4 ne définit aucun score composite RF + DBSCAN. Le champ `route_to_copilot` relève de E4 et n'est pas calculé ici.

### 5. Passer d'une alerte C1 aux colonnes du modèle : **à coordonner**

**Aucune conversion C1 → C3 n'existe dans le dépôt** (vérifié le 23/11/2026 sur `main` et sur toutes les branches distantes ; le `build_dataset.py` de E2 n'est pas encore livré). Le service de E4 lit des alertes C1 dans `wazuh-alerts-*` : il doit donc construire ces colonnes. Correspondance proposée, d'après `schemas/README.md` et les descriptions du schéma C3 :

| Colonne du modèle | Champ C1 | Remarque |
|---|---|---|
| `timestamp` | `timestamp` | Texte tel quel (pas `@timestamp`) |
| `rule_description` | `rule.description` | Tel quel |
| `rule_groups` | `rule.groups` | Déjà une liste en C1 |
| `command_line` | `data.win.eventdata.commandLine` | `None` si absent (Linux, événements non Sysmon). C3 prévoit de normaliser les doubles barres obliques. Sur les 5 fixtures C1, les caractéristiques TF-IDF sont identiques avec ou sans cette normalisation, car les `\` ne font pas partie des mots. |
| `rule_level` | `rule.level` | Seulement pour un modèle avec `include_rule_level=True` |

**Décision à prendre avec E2 (Sara) et E4 (Kawtar) :** soit E4 écrit cette conversion dans `ml/worker.py`, soit E2 expose dans son constructeur une fonction « une alerte C1 → une ligne C3 » réutilisée par l'entraînement et le service. La seconde option garantit que l'entraînement et l'inférence utilisent exactement les mêmes règles. **Cette intégration n'est pas validée.**
