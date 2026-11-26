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
