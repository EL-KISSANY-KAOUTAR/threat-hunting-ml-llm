# Section 4 — Méthode non supervisée (DOC-05)

**Autrice :** E4 (Kawtar) · **Relectrice proposée :** E3 (Fatima Ezzahra), avec ML-07 (backlog, remarque de DOC-05 ; plan du rapport : « à confirmer ») · **État :** brouillon du 16/12/2026, **non relu**.

**Sources de cette section :** le code `ml/unsupervised.py` et `tests/test_unsupervised.py` (ML-07, PR #28), le pipeline de caractéristiques ML-01 de E3 (`ml/features.py`), le contrat C3, le ticket ML-07 du backlog et le plan du rapport (DOC-01).

**Résultats :** cette section décrit la **méthode**, écrite avant les résultats (backlog, DOC-05). Les résultats sur le jeu v1 ne sont pas disponibles (campagnes non jouées au 16/12/2026). Seule une vérification technique sur le jeu v0 est citée au § 4.5, rattachée à son fichier de résultats.

---

## 4.1 Objectif : un second regard, sans étiquettes

Le Random Forest (section 3) apprend à reconnaître des attaques **à partir d'exemples étiquetés**. Il ne reconnaît que ce qu'il a appris. La partie non supervisée pose une autre question : **peut-on repérer des alertes inhabituelles sans aucune étiquette ?**

Trois méthodes sont appliquées au même jeu de données que le Random Forest. Elles ne lisent jamais les étiquettes. Ce n'est qu'**après coup** que leurs anomalies sont comparées à la vérité terrain malveillante (§ 4.6).

**Rôle dans le projet.** C'est une **branche d'analyse**, pas un détecteur :
- elle ne décide pas si une alerte est une attaque (c'est le rôle de `rf_v1`, protocole B) ;
- elle ne modifie ni le routage vers le copilote (`route_to_copilot`) ni le service ML ;
- les champs `dbscan_cluster` et `dbscan_noise` du contrat C4 existent, mais restent non renseignés : les remplir en direct serait une étape ultérieure, à décider en équipe.

## 4.2 Données

**Source.** Le jeu C3 de E2 (`build_dataset.py`, DATA-07), le même que celui des protocoles A et B. Formats lus : Parquet, CSV (listes écrites en JSON) ou JSONL. Le script peut aussi lire des alertes Wazuh brutes (C1), converties en lignes C3 par la **même conversion que le service ML** (`ml/worker.py`, fonction commune `c1_to_c3_row` de E2). Ce second mode ne sert qu'aux essais.

**Lignes utilisées.** Toutes les alertes du jeu, y compris `unlabeled` : une méthode non supervisée n'a pas besoin d'étiquette, et l'inhabituel peut se trouver hors des fenêtres de vérité terrain.

**Validation V.** La campagne V (99) est réservée à l'évaluation finale. Elle est livrée dans un fichier séparé (`dataset_v1_V.parquet`, option `--validation-out` de DATA-07) et analysée dans ML-10 (S3). Elle n'est **pas** utilisée par ML-07 : si le fichier d'entrée en contient, les lignes `campaign = 99` ou `split = validation` sont retirées avant l'analyse et comptées dans `summary.json` (`excluded_validation_v`), avec la même règle que les protocoles A et B (`test_validation_v_exclue_et_comptee`).

**Étiquettes.** `label_gt` (attack / benign / unlabeled), `run_id` et `campaign` ne servent **jamais** à former les groupes. Ils ne sont lus qu'à la fin, pour le recouvrement (§ 4.6). Un test le vérifie : remplacer toutes les étiquettes ne change aucun groupe (`test_les_etiquettes_ne_changent_rien_aux_regroupements`).

## 4.3 Caractéristiques

**Pipeline ML-01, sans `rule_level`.** Les alertes sont transformées par le même pipeline que le Random Forest (`build_feature_pipeline(include_rule_level=False)`, tableau 4.1). Les deux approches regardent donc les alertes de la même façon. `rule_level` est exclu, comme dans le protocole B : le niveau vient des règles Wazuh, pas du comportement observé.

**Tableau 4.1 — Caractéristiques utilisées (source : `ml/features.py`, ML-01).**

| Colonne C3 | Caractéristiques | Appris sur les données |
|---|---|---|
| `timestamp` | mois, jour, heure, minute (UTC) | rien |
| `rule_description` | one-hot | catégories |
| `rule_groups` | une colonne 0/1 par groupe (multi-hot) | liste des groupes |
| `command_line` | TF-IDF ; `null` → ligne de 0 | vocabulaire, IDF |

**Mise à l'échelle : MaxAbsScaler (adaptation, validée par E3).** DBSCAN et K-means reposent sur des **distances**. Sans mise à l'échelle, l'heure (0 à 23) et le jour (1 à 31) écraseraient les colonnes 0/1 et les poids TF-IDF, et `eps = 0,3` n'aurait pas de sens. Chaque colonne est donc divisée par sa valeur absolue maximale (valeurs entre −1 et 1). `MaxAbsScaler` garde les zéros intacts, ce qui convient aux colonnes 0/1 et au TF-IDF. Le Random Forest de la section 3 n'a pas besoin de cette étape (les arbres ne calculent pas de distances).

**Ajustement.** Il n'y a pas de découpage entraînement / test : les trois méthodes décrivent **un seul jeu**. Le pipeline et la mise à l'échelle sont donc ajustés sur toutes les lignes analysées. Ce n'est pas une fuite : aucune étiquette n'entre dans l'ajustement, et aucun modèle n'est réutilisé ensuite sur d'autres données.

## 4.4 Les trois méthodes

**Tableau 4.2 — Méthodes et paramètres (source : ticket ML-07 ; `ml/unsupervised.py`, constante `PARAMS`).**

| Méthode | Principe | Paramètres | Ce qui est « inhabituel » |
|---|---|---|---|
| DBSCAN | Regroupe les alertes proches ; une alerte sans assez de voisines est du **bruit** | `eps = 0,3`, `min_samples = 3`, distance euclidienne | Les points de bruit (`dbscan_cluster = −1`) |
| K-means | Range les alertes en k groupes ; k choisi par le **score silhouette** | k de 2 à 10, `n_init = 10`, graine 42 | Pas de notion d'anomalie : on lit la composition de chaque groupe |
| Isolation Forest | Isole chaque alerte par des coupes aléatoires ; une alerte rare est isolée vite | `contamination = 0,01`, 100 arbres, graine 42 | Le 1 % d'alertes les plus faciles à isoler |

**DBSCAN.** Une alerte est « cœur » d'un groupe si au moins `min_samples` alertes (elle comprise) sont à une distance ≤ `eps`. `min_samples = 3` : une activité répétée au moins trois fois peut former son propre groupe. `eps = 0,3` : après mise à l'échelle, seules des alertes très ressemblantes sont voisines (la valeur par défaut de scikit-learn est 0,5).

**K-means.** Pour chaque k de 2 à 10 (borné par le nombre d'alertes distinctes), K-means est relancé et le score silhouette est calculé. Ce score mesure si chaque alerte est plus proche de son groupe que du groupe voisin (de −1 à 1). Le k au meilleur score est retenu ; tous les scores sont enregistrés.

**Isolation Forest.** Chaque alerte reçoit un score d'anomalie (`iforest_score`, plus grand = plus anormal). La contamination fixe la **proportion** d'alertes signalées : sur N alertes, environ N / 100 le sont, quoi qu'il arrive.

**Origine des paramètres.** Les valeurs (`eps = 0,3`, `min_samples = 3`, `contamination = 0,01`) sont fixées par le planning (ticket ML-07). Leur origine n'est pas documentée : elles ne viennent pas de l'article A1, qui n'utilise aucune de ces méthodes (DOC-04, § 3.13). D'où la vérification du § 4.5.

## 4.5 Vérification de `eps` (demande de E3)

Le choix de `eps` est vérifié à chaque exécution, sans les étiquettes :

1. **Distance au k-ième voisin** (k = `min_samples` = 3, alerte comprise). DBSCAN place une alerte dans un groupe seulement si cette distance est ≤ `eps`. On enregistre ses centiles (10, 25, 50, 75, 90) et la part des alertes à distance ≤ 0,3. C'est la méthode usuelle du graphe k-distance : un bon `eps` se situe au « coude », entre les distances faibles (alertes en groupe) et les grandes (alertes isolées).
2. **Grille d'`eps`** : DBSCAN est relancé pour `eps` = 0,1 ; 0,2 ; 0,3 ; 0,5 ; 0,75 ; 1,0 ; 1,5 ; 2,0, avec les mêmes `min_samples`. On enregistre le nombre de groupes, de points de bruit et d'attaques en bruit. Si le résultat change peu autour de 0,3, le réglage est stable.

**Vérification technique sur le jeu v0** (fichier `results/unsupervised/summary.json` ; jeu `dataset_v0.parquet`, SHA-256 `a128aaa5…a6ad`, 18 alertes ; scikit-learn 1.9.1, Python 3.12.9). Le résultat est identique pour toutes les valeurs de la grille (3 groupes, 4 points de bruit). La distance au 3e voisin vaut 0 pour au moins la moitié des alertes, et 2,24 au 90e centile : il n'y a rien entre les deux. Sur v0, **`eps = 0,3` est donc stable, mais ce jeu ne permet pas de le distinguer d'autres valeurs.** La vérification sera refaite sur le jeu v1, plus varié. Cette observation valide la procédure ; ce n'est pas un résultat de détection.

## 4.6 Évaluation : recouvrement avec la vérité terrain

Pour DBSCAN (points de bruit) et Isolation Forest (anomalies), on compare l'ensemble des alertes signalées à `label_gt` (tableau 4.3). Pour K-means, on donne la composition de chaque groupe (nombre d'alertes `attack`, `benign` et `unlabeled`).

**Tableau 4.3 — Mesures du recouvrement (source : `ml/unsupervised.py`, fonction `overlap`).**

| Mesure | Définition |
|---|---|
| `anomalies` | Nombre d'alertes signalées |
| `anomalies_unlabeled` | Dont alertes sans vérité terrain |
| `attacks_flagged` / `attacks_total` | Attaques signalées / attaques du jeu |
| `share_of_attacks_flagged` | Part des attaques signalées (équivalent d'un rappel) |
| `share_of_labelled_anomalies_that_are_attacks` | Parmi les anomalies étiquetées, part d'attaques (équivalent d'une précision) |

Les lignes `unlabeled` sont **comptées à part et exclues des pourcentages** : on ne sait pas si ce sont des attaques. La seconde part n'a de sens que si le jeu contient des alertes `benign` (jeu v1, grâce à l'activité normale DATA-03 / DATA-06).

## 4.7 Pourquoi un point de bruit DBSCAN n'est pas une attaque

Un point de bruit est une alerte **rare** dans le jeu analysé, rien de plus. Rare et dangereux sont deux choses différentes :

1. **Une alerte rare peut être normale.** Une mise à jour Windows, l'arrêt du service VSS ou une erreur système ponctuelle n'apparaissent qu'une fois : ce sont des points de bruit, sans rapport avec une attaque.
2. **Une attaque peut ne pas être rare.** Une attaque répétée, comme une force brute SSH, produit de nombreuses alertes presque identiques. Elles forment **leur propre groupe dense** et ne sont donc **pas** du bruit.
3. **La rareté dépend du jeu.** Une même alerte peut être isolée dans un petit jeu et entourée de voisines dans un grand.

Le test `test_un_point_de_bruit_n_est_pas_automatiquement_une_attaque` illustre les deux premiers cas sur un jeu artificiel. Une mise à jour Windows étiquetée `benign` est en bruit, tandis que cinq tentatives SSH étiquetées `attack` forment un groupe. C'est aussi la règle du plan du rapport : « un point isolé par DBSCAN n'est pas une attaque ». Le même raisonnement vaut pour les anomalies d'Isolation Forest.

## 4.8 Reproductibilité

- **Graine 42** pour K-means et Isolation Forest ; DBSCAN est déterministe. Deux exécutions donnent les mêmes résultats (`test_resultats_reproductibles`), vérifié aussi sur deux machines.
- **Versions** fixées dans `requirements.txt` (scikit-learn 1.9.1, pandas, numpy, pyarrow 26.0.1 pour le Parquet).
- **`summary.json`** enregistre :
  - tous les paramètres ;
  - le SHA-256 du fichier de données ;
  - les versions de scikit-learn et de Python ;
  - le nombre d'alertes, de caractéristiques et d'étiquettes ;
  - la vérification de `eps`.
- **Une commande** : `python ml/unsupervised.py --c3 data/dataset_v1.parquet`.
- **Sorties** dans `results/unsupervised/` : `summary.json` et `summary.md` (versionnés), `assignments.csv` (une ligne par alerte, gardé hors Git comme le jeu de données).
- **14 tests** (`tests/test_unsupervised.py`).

## 4.9 Reproduction, adaptation, extension

**Tableau 4.4 — Statut de chaque composant par rapport à A1.**

| Composant | Statut | Explication |
|---|---|---|
| Méthodes non supervisées (DBSCAN, K-means, Isolation Forest) | **Extension** | Absentes de A1, qui n'utilise que des modèles supervisés (DOC-04, § 3.13) |
| Caractéristiques ML-01 | Reprise de la section 3 | Même pipeline que le Random Forest, sans `rule_level` |
| Mise à l'échelle MaxAbsScaler | **Adaptation** | Nécessaire aux méthodes à distance ; A1 utilise un MinMaxScaler, appliqué avant le découpage (DOC-04, § 3.13) |
| Vérification de `eps` | **Extension** | Contrôle ajouté parce que l'origine du paramètre n'est pas documentée |
| Recouvrement avec la vérité terrain | **Extension** | Mesure propre au projet (C2) |

## 4.10 Limites connues (avant résultats)

1. **Composantes temporelles.** Mois, jour, heure et minute font partie des caractéristiques. Des alertes d'une même rafale sont presque identiques (distance 0 sur v0), et deux activités semblables jouées à des heures différentes paraissent éloignées. Le même risque a été relevé pour le protocole B (ML-08, point 2.4). Une variante sans composantes temporelles serait utile.
2. **Paramètres fixés par le planning**, d'origine non documentée (§ 4.4). Seul `eps` est vérifié ; `min_samples` et la contamination ne le sont pas.
3. **Isolation Forest signale une proportion fixe** (1 %), quel que soit le nombre réel d'anomalies.
4. **K-means** ne détecte pas d'anomalies : il faut lire ses groupes. Il suppose des groupes compacts de taille comparable.
5. **Distances en grande dimension.** Avec le one-hot et le TF-IDF, la plupart des alertes différentes sont « loin » les unes des autres, ce qui rend la frontière bruit / groupe très nette (observé sur v0).
6. **MaxAbsScaler** dépend de la valeur maximale de chaque colonne : une valeur extrême comprime toutes les autres.
7. **Étiquettes par fenêtre de temps** (C2) : une alerte normale survenue pendant une attaque sur la même machine est étiquetée `attack` (DOC-04, § 3.11). Le recouvrement en hérite.
8. **Jeu v0** : 18 alertes, une seule exécution d'attaque, aucune `benign`. Il ne permet que de tester la chaîne.

## 4.11 Résultats

**Non obtenus au 16/12/2026** : le jeu v1 n'existe pas (campagnes non jouées). Les résultats sur v1 seront rattachés à `results/unsupervised/` (empreinte, paramètres, versions). Leur place dans le rapport est **à confirmer** : la section 6 (DOC-07) ne prévoit que les protocoles A et B et ML-11. L'analyse des erreurs sur la campagne V relève de ML-10 (S3).

## Liste de contrôle d'entrée (plan du rapport, § 3)

- [ ] Texte rédigé dans le modèle de l'école (modèle non disponible dans le dépôt)
- [x] Tableaux numérotés (4.1 à 4.4), avec source
- [x] Chaque chiffre est rattaché à un fichier de `results/` (§ 4.5 : `summary.json`, empreinte, versions)
- [ ] Références au format convenu (format à confirmer)
- [x] Chaque composant marqué reproduction / adaptation / extension (§ 4.9)
- [x] Écarts avec A1 signalés et expliqués (§ 4.4, § 4.9)
- [x] Aucune conclusion non démontrée (aucun résultat de détection)
- [ ] Limites acceptées par l'équipe
- [ ] Relue par la relectrice (E3 proposée), relecture consignée
- [ ] Ligne ajoutée dans `docs/report/evidence_log.md`
