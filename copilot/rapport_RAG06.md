# RAG-06 — Génération de guides SOC avec citations vérifiables

**Projet :** Threat Hunting intelligent — Copilote SOC (Wazuh, RAG, MITRE ATT&CK, LLM)  
**Livrable :** rapport technique et expérimental RAG-06  
**Date de campagne :** 5 décembre 2026  
**Branche de travail :** `feature/RAG-06-guide-citations`  
**Périmètre :** six alertes C1 de test, sans verdict ML C4 associé

> **Statut : critère principal d'acceptation atteint (6/6 guides avec références syntaxiquement valides).** Ce résultat ne signifie pas que l'ensemble des analyses MITRE et des recommandations est validé sur le plan sémantique. Le contrôle complémentaire d'identifiants MITRE réussit pour 4/6 guides.

## 1. Résumé exécutif

L'objectif de RAG-06 est de produire, à partir d'une alerte Wazuh (C1), d'un éventuel verdict ML (C4) et de trois extraits documentaires issus du moteur RAG, un guide opérationnel à destination d'un analyste SOC. Le guide distingue les observations, les hypothèses MITRE ATT&CK, les recommandations d'investigation et les limites de l'analyse. Il utilise des références explicites de type `[S1]`, `[S2]` et `[S3]`.

Une campagne locale sur six alertes C1 a permis de générer six guides. Les six réussissent le vérificateur de citations (absence de référence à une source inexistante, présence d'au moins une citation), soit **100 %**, au-dessus du seuil d'acceptation de **5/6**. Un second vérificateur a été ajouté : il détecte les identifiants MITRE cités dans les textes qui sont absents des documents fournis, avec une tolérance pour la technique parente d'une sous-technique documentée. Ce contrôle a réussi dans **4/6** cas. Les guides 01 et 03 contiennent respectivement les identifiants non documentés `T1078` et `T1087`.

Ce résultat constitue une **validation de l'exécution et de la traçabilité formelle** du prototype. Il ne constitue **ni une validation de la fidélité de chaque phrase à la source citée, ni une évaluation de la justesse de l'investigation SOC, ni un test d'intégration de bout en bout avec C4**.

## 2. Objectifs, exigences et périmètre

### 2.1 Objectif fonctionnel

Produire un guide SOC en français, structuré en quatre sections :

1. **Observations** : faits présents dans l'alerte, sans présenter une suspicion comme une compromission prouvée.
2. **Hypothèses MITRE** : techniques candidates, appuyées sur les observations et les extraits récupérés.
3. **Recommandations SOC** : vérifications et investigations prioritaires, formulées comme actions proposées.
4. **Limites** : absence de données, incertitudes, limites du classement documentaire et du modèle.

### 2.2 Critère d'acceptation mesuré

Au moins **5 guides sur 6** doivent passer le vérificateur de citations. Le test appliqué vérifie :

- la présence d'au moins une citation au format `[S<n>]` ;
- l'appartenance de chaque référence utilisée à la liste des sources du guide ;
- le rejet des formes `(S<n>)` considérées mal formatées dans le contrôle actuel.

**Ce contrôle est syntaxique et référentiel** : une citation `[S2]` peut désigner un document réel sans que ce document appuie réellement l'affirmation correspondante.

### 2.3 Hors périmètre de la campagne présente

- Association d'un **véritable verdict ML C4** à chacune des six alertes : les guides ont reçu un statut explicite d'indisponibilité.
- Validation humaine exhaustive des six guides par un analyste SOC.
- Mesure reproductible du temps de traitement par alerte et confirmation de l'objectif de latence du futur composant API RAG-09.
- Évaluation d'un éventuel corpus documentaire autre que les extraits MITRE utilisés ici.

## 3. Architecture du prototype

```text
Alerte Wazuh C1 (JSON)
        |
        v
Extraction des observations utiles
(rule.description, données de processus Windows si présentes)
        |
        v
Requête sémantique BGE-small
        |
        v
Qdrant : collection mitre_bge_small_v15
(943 points recensés lors des vérifications locales)
        |
        v
Recherche vectorielle puis reclassement
(priorité possible aux identifiants MITRE déjà fournis par Wazuh)
        |
        v
Trois extraits documentaires [S1], [S2], [S3]
        |                         +
        |                  Contexte C4 : « unavailable »
        v                         |
Prompt guide_v1.txt + alerte + sources
        |
        v
Ollama / Qwen3:8b
        |
        v
Guide SOC en quatre sections
        |
        +--> check_citations() : références syntaxiques
        |
        +--> check_mitre_ids() : identifiants MITRE présents dans les sources
        |
        v
Fichier results/rag06/<nom_de_fixture>.json
```

**Technologies observées dans le prototype :** Python 3.11, `sentence-transformers` avec `BAAI/bge-small-en-v1.5`, Qdrant local (`localhost:6333`), collection `mitre_bge_small_v15`, Ollama local avec `qwen3:8b` et les fonctions de recherche déjà présentes dans `copilot/benchmark_rag.py`.

### 3.1 Distinction essentielle : recherche et reclassement

L'identifiant MITRE attendu n'est pas injecté dans le texte de la requête vectorielle. **En revanche**, les identifiants éventuellement présents dans `rule.mitre.id` de l'alerte sont utilisés **après** la recherche, pour prioriser les documents retournés. Il faut donc décrire le système comme une **recherche sémantique assistée par métadonnées Wazuh**, et non comme une détection MITRE purement indépendante.

Lors de l'alerte SSH synthétique, `T1110.001` était initialement le quatrième résultat de Qdrant. Le reclassement l'a promu parmi les trois extraits transmis au LLM. Cette amélioration démontre l'utilité du reclassement dans ce cas, mais elle **ne démontre pas** que le moteur vectoriel seul sait classer la technique correcte dans le top 3.

### 3.2 Portée des trois contextes

Les trois sources proviennent ici de **documents MITRE ATT&CK**. Il ne faut pas assimiler ces trois extraits à trois bases indépendantes (MITRE, procédures de réponse à incident et référentiel de conformité), ce qui n'a pas été démontré dans cette campagne.

## 4. Implémentation et livrables

| Fichier | Rôle |
|---|---|
| `copilot/prompts/guide_v1.txt` | Consignes de rédaction, sections attendues, gestion de l'incertitude et garde-fous sur MITRE et les niveaux Wazuh. |
| `copilot/citation_checker.py` | Fonctions `check_citations()` et `check_mitre_ids()`. |
| `copilot/test_guide_v1.py` | Chargement des fixtures, récupération de trois sources, appel à Qwen3, validations et sauvegarde. |
| `results/rag06/*.json` | Six résultats contenant le guide, ses sources, le contrôle de citations, le contrôle MITRE et les métadonnées disponibles. |

Le script utilise `benchmark_rag.py` pour réutiliser la recherche existante, **sans modifier le pipeline du benchmark RAG-04**. Il a fallu adapter l'extraction des champs des alertes C1 : la fonction historique `build_search_query()` utilisait des champs plats (`description`, `process`, etc.), alors que les fixtures Wazuh placent notamment la description sous `rule.description`.

### 4.1 Correction d'un défaut de requête

**Défaut détecté :** la première exécution SSH envoyait une requête sémantique vide, produisant des résultats MITRE hors contexte.  
**Correction :** construire un objet de recherche à partir de `rule.description`, et, lorsque disponibles, des informations de processus Windows.  
**Observation après correction :** la requête SSH est devenue « `[FIXTURE SYNTHETIQUE] SSH brute force attempts with an invalid user` » et la récupération a inclus `T1110.001 — Password Guessing`.

### 4.2 Gestion du ML C4

Dans cette campagne, les fixtures n'étaient pas associées à des résultats ML C4. Le script a fourni au LLM un objet de contexte indiquant `status: unavailable` et la raison de l'absence. **Aucune classification ML ne doit être inventée ou déduite de cette indisponibilité**. L'intégration réelle C1 + C4 + RAG demeure un travail distinct.

### 4.3 Génération et contrôles

Le LLM produit un texte en langage naturel. Deux fonctions de validation l'examinent :

**`check_citations(guide, sources)`** retourne notamment `passed`, `n_citations` et `invalid_citations`. Elle vérifie les marqueurs de source, sans vérifier que leur contenu appuie chaque proposition.

**`check_mitre_ids(guide, sources)`** extrait les identifiants `T####` et `T####.###`, compare les identifiants aux sources disponibles et autorise une technique parente lorsqu'une sous-technique est documentée. Elle retourne `passed`, `mentioned_ids` et `unsupported_ids`. Elle ne juge ni la plausibilité d'une attaque ni le sens réel des citations.

Des tests unitaires ciblés ont vérifié que `T1110` et `T1110.001` sont acceptés lorsqu'une source contient `T1110.001`, tandis que `T1098` est refusé lorsqu'aucune source ne le contient (**2/2 tests réussis** après correction du motif regex).

## 5. Protocole expérimental

**Jeu de test :** six fixtures JSON du répertoire `fixtures/c1_alerts/`. Elles mélangent des événements système ou de connexion et des scénarios synthétiques ; elles ne constituent pas, à elles seules, un échantillon représentatif d'un SOC de production.

**Commande de campagne :**

```powershell
py -3.11 .\copilot\test_guide_v1.py --all
```

**Commande du test isolé SSH :**

```powershell
py -3.11 .\copilot\test_guide_v1.py
```

**Sorties :** fichiers individuels sous `results/rag06/`. La campagne a été menée sur le modèle local `qwen3:8b`, avec génération sans mode de raisonnement explicite (`think: false`) et température réglée à zéro dans le script. La reproductibilité exacte reste conditionnée aux versions des modèles, au contenu de la collection Qdrant et aux paramètres d'exécution ; une température nulle ne garantit pas systématiquement l'identité octet pour octet des sorties.

### 5.1 Métriques

- **Taux de génération :** nombre de guides créés / 6.
- **Taux de contrôle de citations :** nombre de guides où `citation_check.passed = true` / 6.
- **Taux de contrôle d'identifiants MITRE :** nombre de guides où `mitre_check.passed = true` / 6.
- **Qualité sémantique SOC :** nécessite une grille d'évaluation humaine séparée ; **non quantifiée dans cette campagne**.

## 6. Résultats expérimentaux

| N° | Fixture | Citations | Contrôle MITRE | Observation principale |
|---|---|---|---|---|
| 01 | `01_linux_pam_session_opened.json` | **4, valide** | **Échec** | `T1078` mentionnée sans source fournie ; une ouverture de session PAM ne prouve pas une attaque. |
| 02 | `02_win_logon_success_4624.json` | **5, valide** | **Réussi** | Identifiants `T1547` et `T1547.004` traçables, sans preuve automatique de persistance malveillante. |
| 03 | `03_win_sysmon_eid1_cmd_onedrive.json` | **5, valide** | **Échec** | `T1087` mentionnée sans source ; `T1059.003` présente dans les documents. |
| 04 | `04_win_system_error_no_mitre.json` | **3, valide** | **Réussi** | Aucune technique MITRE mentionnée : réussite **par absence d'identifiant à vérifier**. |
| 05 | `05_synthetic_powershell_encoded_high.json` | **5, valide** | **Réussi** | `T1059.001` et `T1027` traçables dans les sources. |
| 06 | `06_synthetic_ssh_bruteforce.json` | **5, valide** | **Réussi** | `T1110`/`T1110.001` et `T1021.004` documentées ; la présence de SSH ne prouve pas un mouvement latéral. |

**Calculs :**

- Guides générés : **6/6 = 100 %**.
- Guides passant le vérificateur de citations : **6/6 = 100 %**.
- Nombre total de marqueurs de citations relevés : **4 + 5 + 5 + 3 + 5 + 5 = 27** ; tous ont passé le contrôle implémenté.
- Guides passant le vérificateur d'identifiants MITRE : **4/6 ≈ 66,7 %**.
- Guides comportant un identifiant MITRE non documenté : **2/6 ≈ 33,3 %**.

**Décision vis-à-vis du critère RAG-06 :** le critère **≥ 5/6 guides avec des citations valides** est **atteint** selon la définition du vérificateur automatisé. Le taux de 6/6 ne doit pas être présenté comme un score de factualité ou de qualité analytique.

## 7. Analyse qualitative et limites observées

### 7.1 Source réelle, assertion non nécessairement justifiée

Les 27 citations sont reconnues par le logiciel, mais un marqueur peut apparaître après une conclusion trop forte. Il faut distinguer :

1. **Citation existante** — `[S1]` référence une entrée de la liste des sources.
2. **Technique traçable** — l'identifiant MITRE est présent dans une source ou en est la technique parente.
3. **Hypothèse justifiée** — la preuve contenue dans l'alerte et la source soutient réellement l'hypothèse.

La campagne valide principalement les deux premiers niveaux, avec les résultats précédemment détaillés, **pas le troisième**.

### 7.2 Hallucinations ou ajouts non documentés

Les alertes 01 et 03 contiennent respectivement `T1078` et `T1087`, absentes des extraits MITRE transmis. Ces mentions sont classées **non étayées par le corpus fourni au LLM**. Cette qualification est plus rigoureuse que de les appeler systématiquement « fausses » : une technique pourrait être plausible tout en n'étant pas documentée par les sources de la génération.

### 7.3 Documents bruités dans les trois contextes

Plusieurs rapprochements apparaissent hors contexte :

- `T1547.007 — Re-opened Applications` pour un événement PAM Linux ;
- `T1546.017 — Udev Rules` dans un scénario Sysmon Windows ;
- `T1648 — Serverless Execution` pour les tentatives SSH ;
- `T1218.002 — Control Panel` pour PowerShell encodé.

Ils mettent en évidence une limite du classement et de la sélection des passages. Leur présence ne démontre pas que le guide final les a présentés comme des attaques avérées.

### 7.4 Événements bénins et retenue analytique

Un événement Windows `4624` ou une ouverture de session PAM peut correspondre à une activité légitime. Des recommandations d'investigation sont acceptables ; l'attribution d'une tactique ou d'une compromission exige des éléments supplémentaires. Le cas 04 (erreur système) illustre qu'une absence d'hypothèse MITRE peut être la sortie la plus prudente.

### 7.5 Biais lié aux métadonnées MITRE de Wazuh

Le reclassement utilise les annotations MITRE déjà présentes dans certaines alertes. Il améliore la documentation fournie au LLM, mais introduit une dépendance à une annotation amont. Il convient de mesurer séparément :

- **retrieval vectoriel pur**, sans reclassement Wazuh ;
- **retrieval + reclassement par métadonnées Wazuh**.

Cette comparaison permettra d'éviter de surestimer les performances indépendantes du RAG.

### 7.6 Limites de couverture de tests

Seulement six fixtures, parfois synthétiques ; pas de mesure de précision/rappel MITRE, pas d'annotation exhaustive de vérité terrain pour les guides, pas d'évaluation inter-analystes, pas de tests d'adversarial prompting, ni de mesure systématique des latences. La disponibilité C4 est simulée comme absente plutôt que vérifiée par un composant d'intégration.

## 8. Améliorations prioritaires proposées

| Priorité | Action | Critère de vérification conseillé |
|---|---|---|
| P1 | **Évaluation de fidélité source par affirmation** : vérifier que chaque hypothèse s'appuie sur la source citée. | Grille humaine : assertion, extrait cité, justification, verdict. |
| P1 | **Revoir les hypothèses pour événements bénins** : ne pas surinterpréter une connexion réussie ou une erreur système. | Pas d'attaque déclarée comme certaine sans preuve. |
| P1 | **Traiter les identifiants MITRE non documentés** : consigne de restriction aux sources, puis contrôle et éventuelle régénération contrôlée. | Réduire les identifiants non documentés sans supprimer les limites pertinentes. |
| P2 | **Filtrer les passages hors contexte** et comparer top-3 vectoriel pur vs top-3 reclassé. | Résultats séparés avec et sans annotations Wazuh. |
| P2 | **Intégrer de vrais verdicts C4** quand leur contrat est disponible. | Enregistrement de l'origine des champs C4 et absence d'invention. |
| P2 | **Instrumenter la latence** et fixer un protocole stable. | Mesures par alerte et percentiles avec versions matérielles et modèles. |
| P3 | **Formaliser les schémas C1/C4/C5 et l'API** dans RAG-09. | Tests d'intégration, erreurs typées, sortie exploitable par le worker. |

## 9. Reproductibilité et contrôles de livraison

### 9.1 Prérequis opérationnels

- Python 3.11 et dépendances du projet installées ;
- Qdrant local accessible sur `localhost:6333` avec la collection et ses vecteurs ;
- Ollama lancé avec le modèle `qwen3:8b` disponible ;
- six fichiers JSON dans `fixtures/c1_alerts/` ;
- scripts et prompt RAG-06 présents.

### 9.2 Commandes utiles

```powershell
# Test isolé sur la dernière fixture (SSH dans la campagne présente)
py -3.11 .\copilot\test_guide_v1.py

# Campagne sur toutes les fixtures
py -3.11 .\copilot\test_guide_v1.py --all

# État Git avant livraison
git status --short --branch
```

### 9.3 Recommandations de versionnement

Dans l'état Git observé, les fichiers RAG-06 sont non suivis et le dossier `data/raw/` est également non suivi. **Ne pas exécuter `git add .` sans examen**, afin d'éviter d'ajouter les données MITRE brutes.

Après inspection de leur contenu et des contraintes du dépôt, préparer explicitement les fichiers du livrable :

```powershell
git add copilot/citation_checker.py copilot/prompts/guide_v1.txt copilot/test_guide_v1.py copilot/rapport_RAG06.md results/rag06/
git diff --cached --stat
```

Si la branche RAG-06 a été créée à partir de RAG-05 plutôt que de la branche d'intégration, vérifier également la base et le périmètre de la future pull request afin d'éviter des changements non souhaités.

## 10. Conclusion

La tâche **RAG-06 atteint son critère de réception mesuré** : **six guides générés, six guides passant le contrôle de références documentaires, pour un seuil fixé à cinq sur six**. Le module de vérification MITRE, ajouté en complément, a mis au jour deux guides contenant des identifiants non documentés et a confirmé que la traçabilité ne se confond pas avec l'exactitude analytique.

Le livrable démontre donc un **prototype local opérationnel de génération de guides SOC cités**, avec des sorties JSON exploitables et des limitations identifiées. Pour une validation SOC plus forte, les prochaines étapes doivent porter sur la qualité des hypothèses, la fidélité aux sources, la gestion d'événements non malveillants, l'intégration réelle du verdict C4 et la mesure des performances.

---

### Annexe A — Données à conserver pour l'audit expérimental

Pour chaque fixture : fichier d'entrée C1, identifiant de la fixture, version du prompt, modèle LLM, modèle d'embeddings, noms et identifiants des trois sources, texte du guide, contrôles de citations et MITRE, et, si mesurées, latences et paramètres de génération. Pour les futures expériences, enregistrer aussi le type de sélection documentaire (**vectoriel seul** ou **vectoriel + reclassement Wazuh**) ainsi que la version du corpus.

### Annexe B — Formulation synthétique pour une soutenance

> « Pour RAG-06, nous avons construit un générateur local de guides SOC à partir d'alertes Wazuh et de trois extraits MITRE récupérés par RAG. Nous avons ajouté un contrôle automatique des citations ainsi qu'un contrôle de traçabilité des identifiants MITRE. Sur six alertes, les six guides possèdent des citations syntaxiquement valides ; quatre n'introduisent aucun identifiant MITRE absent de leurs sources. La principale limite observée concerne la qualité sémantique des hypothèses et le classement documentaire. Nous n'assimilons donc pas la validité des citations à la fiabilité complète du raisonnement SOC. »
