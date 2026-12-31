# ML supervisé (E3)

## ML-01 — Pipeline de caractéristiques (`ml/features.py`)

**Statut :** fusionné dans `main` avec ML-02 (PR #3). Une relecture individuelle de ML-01 par E4 n'est pas établie (voir `docs/report/evidence_log.md`, 16/12/2026).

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

**Statut :** fusionné dans `main` (PR #3). E4 déclare l'avoir reproduit le 23/11/2026 : 43 tests réussis, même empreinte (déclaration écrite du 16/12/2026). Le modèle n'a pas encore été intégré dans le service de E4.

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
| **Parquet** écrit avec un schéma pyarrow typé (listes `list<string>`, `campaign` `int64` nullable), comme `tools/build_dataset.py` de E2 (branche `data-07-build-dataset`) | ✅ depuis le 04/12/2026 | Nécessite `pyarrow==26.0.1` (`requirements.txt`). Relu par pandas, `campaign` revient en `1.0` : converti en entier **et compté** par `normalize_campaigns`. Vérifié par `tests/test_parquet_c3.py` |

Avant l'envoi : `python tools/validate.py C3 <fichier>` doit afficher `n/n document(s) valide(s)`.

À fournir avec le fichier (hors Git : `data/dataset_v*.csv` et `*.parquet` sont ignorés) :

1. Emplacement, date et heure du gel, commit de `build_dataset.py`, fichier C2 utilisé et fiche du jeu.
2. **SHA-256 du fichier exact** et commande utilisée (`Get-FileHash -Algorithm SHA256` ou `sha256sum`) ; vérifié par E3 avant toute exécution.
3. Les 18 colonnes obligatoires de C3 (le schéma complet est validé).
4. **Validation V sans ambiguïté** : si des lignes de campagne 99 sont présentes, `campaign = 99` ⇔ `split = validation` sur chaque ligne (sinon arrêt). Les lignes `unlabeled` ont `campaign = null` : elles ne peuvent pas être reconnues comme appartenant à V. Il faut donc confirmer qu'**aucune alerte du jeu v1, même `unlabeled`, ne date de la période de V** (heures de fin de la campagne 3 et de début de V), et livrer V dans un fichier séparé avec sa propre empreinte.
5. Effectifs : tableau campagne × `label_gt` (B exige attack **et** benign dans les campagnes 1-2 et dans la campagne 3) ; tableau `a1_class` hors validation (A exige **au moins 13 alertes par classe** avec SMOTE k=5 et 10 plis ; seuil démontré ci-dessous, « Seuil de 13 alertes »).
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

### Réception d'un jeu livré (v0 technique, puis v1) — `ml/reception.py`, sans entraînement

```bash
.venv/Scripts/python.exe -m pip install -r requirements.txt      # pyarrow pour le Parquet
.venv/Scripts/python.exe -m ml.reception --data data/dataset_v0.parquet     --sha256 <SHA-256 complète, 64 caractères, annoncée par E2>     --ground-truth data/ground_truth.csv --card data/dataset_v0_card.md     --out results/reception/reception_dataset_v0.md
```

Options : `--data`, `--sha256` et `--out` sont obligatoires ; `--ground-truth` et `--card` sont facultatives, mais sans elles la provenance et les effectifs annoncés ne sont pas recoupés.

Ordre : (1) empreinte calculée = empreinte annoncée = empreinte de la fiche, **sinon arrêt avant toute lecture** ; (2) `tools/validate.py C3` ; (3) `ml.precheck` ; (4) effectifs observés comparés à la fiche de `tools/build_dataset.py` (lignes, `label_gt`, exécutions C2, machines, `a1_class`, `split`). Sorties : compte rendu Markdown et JSON à côté (commit du code, versions, empreintes du jeu, de C2 et de la fiche).

Les constats sont classés **FORMAT**, **PROVENANCE / COHÉRENCE** et **EFFECTIFS ET CLASSES**. Pour un v0, les blocages « effectifs » sont attendus (par exemple aucune alerte `benign`, ou moins de 13 alertes par classe) : ils disent que A ou B est impossible **tel que défini**, sans changer les exigences. Code de sortie : 1 si arrêt, erreur de format ou incohérence de provenance ; 0 sinon. **Une réception réussie ne valide pas le jeu pour les expériences.**

### Séquence de reprise dès réception du jeu gelé (E3)

Pré-requis : le fichier C3 dans `data/`, sa SHA-256 complète, la fiche `tools/build_dataset.py` et le fichier C2 utilisé (et, si V est livrée à part, son fichier et son empreinte). Les exigences de A et B ne sont jamais abaissées.

**Compatibilité avec DATA-07 `--validation-out` (PR #17, `847b57c`), vérifiée le 16/12/2026.** Le contrôle a utilisé le code de E2 tel quel, dans un worktree isolé.
- `build_dataset.py --out data/dataset_v1.parquet --validation-out data/dataset_v1_V.parquet` écrit deux fichiers, deux fiches (`*_card.md`) et deux SHA-256.
- `ml.reception` accepte chaque fichier avec sa fiche (comparaison conforme).
- Le Parquet relu donne `campaign` en entier.
- B s'entraîne sans A, et ML-09 évalue avec `--validation`.
- Si V manque, ML-09 se diffère (code 2).

Deux points d'attention :
- La séparation ne porte que sur `campaign == 99` : une alerte `unlabeled` survenue pendant V, sur une autre machine, reste dans `dataset_v1`. `ml.precheck` la bloque, avec C2, d'après la période de V (de son premier début à sa dernière fin), quelle que soit la machine. **V doit donc être jouée dans une fenêtre distincte des campagnes 1 à 3.**
- Dans la fiche de V, les compteurs « Alertes lues », « doublons » et « ignorées » sont ceux de l'ensemble, pas de V seule. Ils ne sont pas comparés par `ml.reception`.

**Où lancer.** Tant que les PR ne sont pas fusionnées, depuis la branche `feature/e3-ml-09` : elle contient ce code, ML-11 et ML-09. Git Bash sous Windows, depuis la racine du dépôt.

**Indépendance des étapes.** Le statut global de `ml.precheck` passe à BLOQUÉ dès qu'**un** protocole est impossible. L'éligibilité est donc lue **par protocole** dans son rapport JSON :
- B est éligible s'il n'y a aucun contrôle BLOQUANT ou À VÉRIFIER, hors contrôles `a.*` et `v.unlabeled_provenance` (B exclut les `unlabeled`) ;
- A est éligible s'il n'y a aucun contrôle BLOQUANT ou À VÉRIFIER, hors contrôles `b.*`.

Un échec de A n'empêche pas B, et inversement. ML-09 évalue ce qui est disponible.

```bash
set +e; export PYTHONDONTWRITEBYTECODE=1
P=.venv/Scripts/python.exe
D=data/dataset_v1.parquet ; H=<SHA-256 annoncée par E2> ; C2=data/ground_truth.csv ; CARD=data/dataset_v1_card.md
VF= ; VH= ; VCARD=  # V livrée à part (DATA-07 --validation-out) : data/dataset_v1_V.parquet, son empreinte, data/dataset_v1_V_card.md
$P -m pip install -r requirements.txt && $P -m pip check

# 1. Réception (empreinte avant lecture, C3, contrôle préalable, fiche). Code 1 = arrêt : ne rien lancer.
$P -m ml.reception --data $D --sha256 $H --ground-truth $C2 --card $CARD --out results/reception/reception_dataset_v1.md; REC_OK=$?
[ $REC_OK -ne 0 ] && echo "RECEPTION REFUSEE : ne lancer aucune expérience (voir le compte rendu)"
[ -n "$VF" ] && { $P -m ml.reception --data $VF --sha256 $VH --ground-truth $C2 ${VCARD:+--card $VCARD} --out results/reception/reception_V.md || { echo "FICHIER V REFUSE : ML-09 sans V"; VF=; }; }

# 2. Diagnostic d'éligibilité par protocole (lecture du rapport du contrôle préalable)
$P -m ml.precheck --data $D --expected-sha256 $H --ground-truth $C2 --out results/precheck/precheck_dataset_v1.json
elig() { $P -c "import json,sys; c=json.load(open('results/precheck/precheck_dataset_v1.json',encoding='utf-8'))['checks']; skip=sys.argv[1].split(','); bad=[x['id'] for x in c if x['level'] in ('BLOQUANT','A_VERIFIER') and not any(x['id'].startswith(s) for s in skip)]; print(sys.argv[2], 'ELIGIBLE' if not bad else 'NON ELIGIBLE : '+', '.join(bad)); sys.exit(1 if bad else 0)" "$1" "$2"; }
elig "a.,v.unlabeled_provenance" B ; B_OK=$?
elig "b." A ; A_OK=$?
[ $REC_OK -ne 0 ] && { B_OK=1; A_OK=1; }

# 3-5. Protocole B (prioritaire), vérification du modèle, paquet E4
if [ $B_OK -eq 0 ] && $P -m ml.protocol_b run --data $D; then
  $P -m ml.check_delivery --model models/rf_v1.joblib --write-sums          # LIVRABLE attendu ; écrit rf_v1.SHA256SUMS
  (cd models && sha256sum -c rf_v1.SHA256SUMS)                            # intégrité du paquet
  $P ml/worker.py --fixtures fixtures/c1_alerts --model models/rf_v1.joblib --out results/expB/c4_fixtures.jsonl
  $P tools/validate.py C4 results/expB/c4_fixtures.jsonl
else echo "PROTOCOLE B NON EXECUTE"; fi

# 6-7. Protocole A, puis ML-11 si results/expA existe
if [ $A_OK -eq 0 ] && $P -m ml.protocol_a run --data $D; then
  $P -m ml.ml11 run --data $D --exp-a results/expA                       # results/ml11/ + results/ruleLevel_ablation.md
else echo "PROTOCOLE A (et ML-11) NON EXECUTE"; fi

# 8. ML-09 : évalue sur V ce qui est disponible (code 0 : au moins un protocole évalué ; 1 : refus ; 2 : rien)
$P -m ml.ml09 run --data $D ${VF:+--validation $VF}                         # results/final_ml.md + results/ml09/
```

Puis : commit séparé de `results/` et des fichiers `models/rf_v1.metadata.json` et `models/rf_v1.card.md` (jamais le `.joblib`) ; ligne dans `docs/report/evidence_log.md` ; remise hors Git des quatre fichiers `rf_v1.*` à E4 (voir « Livraison de `rf_v1` à E4 »).

**Seuil de 13 alertes par classe pour A : démontré, pas supposé (15/12/2026).** Ce sont les fonctions réelles `split_protocol_a` et `check_sample_sizes` qui ont été exécutées, avec 50 graines et des classes plus grandes de 13 à 400 lignes (3 750 essais par effectif) :

| Plus petite classe (hors V) | 11 ou moins | 12 | 13 | 14 et 15 |
|---|---|---|---|---|
| Échecs | 100 % | 40 % | **0 %** | 0 % |

La contrainte limitante est la validation croisée à 10 plis, qui demande au moins 10 lignes par classe dans les 80 %. Avec 13 lignes, le test stratifié en prend au plus 3. Chaque pli garde alors au moins 9 lignes d'entraînement, au-dessus des 6 exigées par SMOTE (k=5). 13 est donc le minimum qui réussit toujours ; 12 dépend de la graine et des autres classes.

## ML-04 — Protocole A (`ml/protocol_a.py`)

**Statut (31/12/2026) : exécutées sur `dataset_v1` (livré par E1 le 31/12) et reproduites indépendamment par E3.** Résultats agrégés : `results/expA`, `results/expB` ; lecture : DOC-07. A est conditionnel à la déclaration sur la période de V ; `rf_v1` est remis à E4 dans un paquet privé, sa réception reste à confirmer par E4.

| | ML-04 (protocole A) | ML-05 (protocole B) |
|---|---|---|
| **Tests techniques** (code vérifié sur données ARTIFICIELLES) | ✅ réussis (`tests/test_protocol_a.py`) | ✅ réussis (`tests/test_protocol_b.py`) |
| **Résultats expérimentaux** (`dataset_v1`, 31/12) | ✅ `results/expA/metrics.json` (conditionnel : période de V) | ✅ `results/expB/metrics.json` ; `rf_v1` LIVRABLE (9/9), hors Git |
| **Relecture des fuites** (E4, ML-08) | 🟡 retour de E4 du 16/12 sur `3054f53` : conforme (message) ; corrections à revérifier ; liste ML-08 non signée | 🟡 idem |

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
- **SMOTE `k_neighbors=5` (et `sampling_strategy='auto'`) est un choix d'implémentation à confirmer** : l'article A1, relu le 05/12, ne publie pas ces paramètres (DOC-04, § 3.13) ; ce sont les valeurs par défaut d'imbalanced-learn 0.14.2. À vérifier dans l'article A1 et à valider en équipe avant l'exécution réelle ; une autre valeur change aussi l'effectif minimal par classe.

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

- **Parquet** : lisible depuis l'ajout de `pyarrow==26.0.1` (04/12/2026) ; refaire `pip install -r requirements.txt`. Formats acceptés : voir « Livraison du jeu gelé attendue » ci-dessus.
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

Procédure, à exécuter **seulement** si B est éligible (séquence de reprise) et après `ml.protocol_b run`. Git Bash, depuis la racine du dépôt :

| Fichier remis (hors Git) | Rôle | Versionné ? |
|---|---|---|
| `rf_v1.joblib` | Pipeline complet ML-01 + RF, sans `rule_level` | Non (`*.joblib` ignoré) |
| `rf_v1.metadata.json` | `classes_`, `inference_input_columns`, `include_rule_level=false`, versions, empreintes du jeu et du modèle, `results_dir` | Oui |
| `rf_v1.card.md` | Fiche du modèle (livrable du planning) | Oui |
| `rf_v1.SHA256SUMS` | Empreintes des trois fichiers, format `sha256sum` (fins de ligne LF) | Oui |

1. **E3** produit et contrôle :
   ```bash
   .venv/Scripts/python.exe -m ml.check_delivery --model models/rf_v1.joblib --write-sums   # LIVRABLE ; écrit le SHA256SUMS
   (cd models && sha256sum -c rf_v1.SHA256SUMS)
   ```
   Commit séparé de `models/rf_v1.metadata.json`, `models/rf_v1.card.md`, `models/rf_v1.SHA256SUMS` et `results/expB/`.
2. **E3** transmet les quatre fichiers par un canal autorisé. Annoncer par écrit l'empreinte du `.joblib` et le commit (`git_commit` des métadonnées).
3. **E4**, sur sa machine, avec les versions de `requirements.txt` (scikit-learn identique obligatoire) et la branche qui contient `results/expB/` :
   ```bash
   cp <reçus>/rf_v1.* models/ && (cd models && sha256sum -c rf_v1.SHA256SUMS)    # PowerShell : Get-FileHash -Algorithm SHA256
   python -m ml.check_delivery --model models/rf_v1.joblib                       # LIVRABLE attendu
   python ml/worker.py --fixtures fixtures/c1_alerts --model models/rf_v1.joblib --out c4_rf_v1.jsonl
   python tools/validate.py C4 c4_rf_v1.jsonl
   ```
   Sans `results/expB/` sur sa machine, le statut devient « LIVRABLE AVEC RESERVES » (provenance non recoupée), sans bloquer le chargement.

**Compatibilité avec le service de E4 (`ml/worker.py`, INT-01), vérifiée par `check_delivery` et par le code :**
- **Colonnes** : le pipeline sélectionne ses colonnes par leur nom (`timestamp`, `rule_description`, `rule_groups`, `command_line`). L'ordre des colonnes du DataFrame est donc sans effet, et les colonnes en plus sont ignorées. Le worker les construit avec `c1_to_model_input`.
- **Types et prétraitement** : voir « Entrée attendue » ci-dessous. Tout le prétraitement est dans le pipeline sauvegardé ; rien n'est à refaire côté service.
- **Classes** : `classes_` = `attack`/`benign`, lues dans le modèle. `rf_proba` est la probabilité de la classe prédite.
- **Erreurs** : une alerte sans `timestamp`, ou mal formée, donne un document C4 `status = error` avec `error_msg`, et le service continue (`build_c4`). Une alerte sans `id` valide ou sans `agent.name` est ignorée, sans document C4, faute de clé de jointure.
- **Versions** : scikit-learn identique, sinon BLOQUÉ. Écart sur numpy, scipy, pandas ou joblib : ATTENTION.

**Remise vérifiée sur un modèle ARTIFICIEL le 15/12/2026** (`rf_b_ARTIFICIEL`, dossier temporaire ; jamais nommé `rf_v1`) :
- `check_delivery --write-sums` : 5/5 C4 valides, statut « TEST TECHNIQUE : NON LIVRABLE » ;
- copie dans un autre dossier puis `sha256sum -c` : 3 fichiers OK ;
- `worker.py` : 5 alertes traitées, 0 erreur ;
- `validate.py C4` : 5/5.

Cette vérification a révélé et corrigé deux défauts (commit `7a1f5c2`) :
- le `SHA256SUMS` était écrit en CRLF sous Windows, et `sha256sum -c` échouait ;
- `results_dir` était un chemin absolu du poste de E3, illisible chez E4.

Un modèle entraîné sur données artificielles obtient au mieux « TEST TECHNIQUE (données artificielles) : NON LIVRABLE » ; nommé `rf_v1*`, il est BLOQUÉ.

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

**Mise à jour du 09/12/2026.** Deux conversions existent aujourd'hui, et aucune n'est sur `main` :
- `ml/worker.py` (E4) : `c1_to_model_input` construit les colonnes du modèle à partir d'une alerte C1 ;
- `tools/build_dataset.py` (E2, branche `data-07-build-dataset`, `d80e456`) : `c1_to_c3_row` produit une ligne C3.

Le 04/12, sur les 5 fixtures C1, les deux donnaient les mêmes colonnes d'entrée et les mêmes vecteurs de caractéristiques, avec et sans `rule_level` (`docs/report/evidence_log.md`). Correspondance utilisée, d'après `schemas/README.md` et le schéma C3 :

| Colonne du modèle | Champ C1 | Remarque |
|---|---|---|
| `timestamp` | `timestamp` | Texte tel quel (pas `@timestamp`) |
| `rule_description` | `rule.description` | Tel quel |
| `rule_groups` | `rule.groups` | Déjà une liste en C1 |
| `command_line` | `data.win.eventdata.commandLine` | `None` si absent (Linux, événements non Sysmon). C3 prévoit de normaliser les doubles barres obliques. Sur les 5 fixtures C1, les caractéristiques TF-IDF sont identiques avec ou sans cette normalisation, car les `\` ne font pas partie des mots. |
| `rule_level` | `rule.level` | Seulement pour un modèle avec `include_rule_level=True` |

**Reste à décider avec E2 (Sara) et E4 (Kawtar) :** garder deux conversions vérifiées comme équivalentes sur les fixtures, ou faire réutiliser `c1_to_c3_row` par le service. **L'équivalence n'est démontrée que sur 5 fixtures, et cette intégration n'est pas validée par E4.**
