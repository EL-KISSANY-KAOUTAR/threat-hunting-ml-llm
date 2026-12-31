# Journal des preuves

Une ligne par preuve utile au rapport : quoi, où la retrouver, et son état de relecture.

| Date | Ticket | Auteur | Preuve | Où la retrouver | Relecture |
|---|---|---|---|---|---|
| 22/11/2026 | ML-01 | E3 | Pipeline scikit-learn de caractéristiques C3 (Month, Day, Hour, Minute en UTC ; one-hot de rule_description ; groupes multi-hot ; TF-IDF de command_line ; bascule rule_level). `.venv/Scripts/python.exe -m pytest -v` : 26 tests passés (18 ML-01 + 8 contrats), Python 3.12.10, scikit-learn 1.9.1. Exécuté uniquement sur les fixtures (pas encore sur `dataset_v1`). | `ml/features.py`, `tests/test_features.py`, `ml/README.md` (branche `feature/e3-ml-01-ml-02`) | Fusionné dans `main` avec ML-02 (PR #3, `5f2d4de`) ; **aucune relecture individuelle de ML-01 déclarée** (voir 16/12/2026) |
| 23/11/2026 | ML-02 | E3 | Banc Random Forest (100 arbres, graine 42), Pipeline complet ML-01 + RF sauvegardé. **SMOKE TEST — DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES.** `.venv/Scripts/python.exe -m ml.train smoke` : cible label_gt, include_rule_level=False, 29 lignes artificielles (train 16, test 8, 3 unlabeled exclues, 1 validation et 1 unassigned ignorées), précision/rappel/F1 = 1,000 pour attack et benign, matrice [[4, 0], [0, 4]] ; scores attendus car les lignes de test reprennent les modèles de l'entraînement. Empreinte des données SHA-256 `67531e0e…2ef92`. `.venv/Scripts/python.exe -m pytest -v` : 43 tests passés (17 ML-02 + 18 ML-01 + 8 contrats) ; `pip check` sans erreur. Chargement par le service de E4 non encore testé. | `ml/train.py`, `ml/smoke_data.py`, `tests/test_train.py`, `ml/README.md` ; artefacts locaux non versionnés `models/rf_smoke.{joblib,metadata.json,metrics.json}` | Reproduit par E4 le 23/11/2026 selon sa déclaration écrite du 16/12/2026 (43 tests, même empreinte) ; aucune trace dans le dépôt (voir 16/12/2026) |
| 23/11/2026 | ML-02 | E3 | Comportement d'inférence observé sur `rf_smoke` : colonnes en plus et absence d'étiquettes acceptées ; `timestamp` nul ou colonne nécessaire absente → erreur explicite ; `rule_groups` en chaîne → erreur. Sur les 5 fixtures C1, les caractéristiques sont identiques avec ou sans normalisation des doubles barres obliques. Aucune conversion C1 → C3 dans le dépôt (vérifié sur `main` et toutes les branches distantes). Avant commit : `pytest -q` → 43 passed ; `pip check` sans erreur. | `ml/README.md` (section Inférence) | En attente (E4) ; intégration INT-01 non testée |
| 23/11/2026 | DOC-01 | E3 | Brouillon du plan du rapport et de la liste de contrôle des sections, d'après le planning final. | `docs/report/plan_rapport.md` | En attente (E2) ; non accepté à ce jour |
| 23/11/2026 | GOV-03 | E3 | Environnement Python commun et poste de E3 relevés ; machines de l'équipe à confirmer. | `docs/environment.md` | — |
| 23/11/2026 | GOV-01 | E3 | Gabarit de décision D1 ; aucune réponse du professeur archivée à ce jour. | `docs/decisions/D1_perimetre_A1_A2.md` | Preuve manquante |
| 01/12/2026 | ML-05 | E3 | Code du protocole B (label_gt, sans rule_level, train = campagnes 1-2, test = campagne 3, campagne 99 et split=validation exclues, incohérences de split signalées, disjonction alert_id/run_id vérifiée). **DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION.** `python -m ml.protocol_b artificial` : train 15, test 8, 3 unlabeled et 3 validation exclues, 3 incohérences signalées. Worker E4 avec ce modèle : 5/5 C4 valides. Ambiguïté sur la validation V (campagne 99 / split=validation) bloquante en exécution réelle. `pytest tests` : 76 passés. Tests copilote (`copilot/test_*.py`) non exécutables ici : `sentence_transformers`, `qdrant_client` absents. Parquet illisible (pas de `pyarrow`). | `ml/protocol_b.py`, `tests/test_protocol_b.py`, `ml/README.md` (branche `feature/e3-ml-04-ml-05`) | En attente (E4, ML-08) ; **exécution réelle non faite** |
| 01/12/2026 | ML-04 | E3 | Code du protocole A (a1_class, avec rule_level, toutes alertes sauf validation V, 80/20 stratifié graine 42, pipeline ML-01 → SMOTE k=5 (choix d'implémentation à confirmer) → RF 100 dans la CV 10 plis, test final séparé, affectation sauvegardée pour ML-11, arrêt explicite si effectifs insuffisants). imbalanced-learn 0.14.2 fixé, `pip check` OK. **DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION** : `python -m ml.protocol_a artificial` → 80 lignes, CV F1 macro 1,000 ± 0,000 (score parfait attendu : a1_class dérivée de rule_level, aussi en entrée). Un test prouve que vocabulaire TF-IDF et quantités SMOTE sont calculés sur l'entraînement de chaque pli. `pytest tests` : 92 passés ; smoke ML-02, ML-05, worker et C4 inchangés. | `ml/protocol_a.py`, `tests/test_protocol_a.py`, `ml/README.md` | En attente (E4, ML-08) ; **exécution réelle non faite** |
| 01/12/2026 | ML-11 | E3 | Code du contrôle ciblé de RuleLevel : protocole A sans `rule_level`, découpage relu dans `results/expA` (mêmes alertes, même ordre, même empreinte, mêmes paramètres, sinon refus). Contrôle : avec `rule_level`, la même fonction redonne exactement les résultats de A. **DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION** : scores A et ML-11 parfaits, toutes les descriptions du test vues en train avec une seule classe. Ne corrige ni la cible dérivée des règles ni le mélange d'exécutions. | `ml/ml11.py`, `tests/test_ml11.py`, `ml/protocol_a.py` (`fit_evaluate`), `ml/README.md` (branche `feature/e3-ml-11`) | En attente (E4) ; **exécution réelle non faite** |
| 15/12/2026 | ML-11 | E3 | Livrable du planning ajouté : `results/ruleLevel_ablation.md` (provenance, CV avec écarts appariés pli par pli, test, diagnostics, limites ; bannière et interdiction d'écrire dans `results/` sur données artificielles). 22 tests ML-11 et 16 tests A réussis. **DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION.** Préparé après le gel du code du 08/12 : intégration à décider. | `ml/ml11.py`, `tests/test_ml11.py`, `ml/README.md` (branche `feature/e3-ml-11`) | En attente (E4) ; **exécution réelle non faite** |
| 15/12/2026 | ML-09 | E3 | Code de l'évaluation finale sur V : V = campagne 99 + `split=validation` (ambiguïté = arrêt), fichier V séparé accepté (alertes et exécutions disjointes vérifiées) ; A et B évalués indépendamment (évalué / non évalué / refusé) ; A réajusté sur les mêmes 80 % avec reproduction prouvée (CV et prédictions de test égales à `results/expA`) ; B : empreinte du modèle, version de scikit-learn, prédictions de `results/expB` recalculées ; tableaux A et B séparés ; tableau 5 de A1 marqué non directement comparable ; `results/final_ml.md`. 15 tests. **DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION.** Préparé après le gel du code du 08/12 : intégration à décider. | `ml/ml09.py`, `tests/test_ml09.py`, `ml/README.md` (branche `feature/e3-ml-09`) | En attente (E4) ; **exécution réelle non faite** (pas de campagne V) |
| 01/12/2026 | ML-04/ML-05 | E3 | Contrôle préalable du jeu gelé **sans entraînement** (`python -m ml.precheck`) : empreinte, BOM, schéma C3 et doublons (validateur réutilisé), `run_id`/campagne, recoupement C2, réservation de V, provenance des `unlabeled` (À VÉRIFIER sans C2), effectifs A après découpage et par pli, effectifs B par campagne. Testé sur fichiers ARTIFICIELS : CSV proposé, JSONL → contrôles OK ; BOM, `to_csv` brut, Parquet → BLOQUANT ; un test interdit tout `fit`. Non exécuté sur le jeu réel (non reçu). | `ml/precheck.py`, `tests/test_precheck.py`, `ml/README.md` | En attente (E4, ML-08) |
| 01/12/2026 | ML-05 | E3 | Vérification de livraison du modèle B au worker (`python -m ml.check_delivery`) : métadonnées, SHA-256 + `SHA256SUMS`, versions, chargement par `ml.worker.SklearnModel`, C1 → C4. Sur `rf_b_ARTIFICIEL` (dossier temporaire) : 8 contrôles OK, 5/5 C4 valides, statut « TEST TECHNIQUE : NON LIVRABLE ». **`rf_v1` non produit.** | `ml/check_delivery.py`, `tests/test_check_delivery.py`, `ml/README.md` (procédure de livraison) | En attente (E4) |
| 01/12/2026 | DOC-04 | E3 | Brouillon de la section méthode ML rédigé d'après le code ; choix confirmés et hypothèses séparés ; résultats explicitement en attente ; article A1 non relu. | `docs/report/DOC-04_methode_ml.md` | En attente (E4, mer 2) |
| 01/12/2026 | ML-08 | E3 | Liste de contrôle des fuites préparée pour E4 (fichiers, fonctions, tests) + auto-vérification de E3, **qui n'est pas la relecture indépendante**. | `docs/report/ML-08_checklist_fuites.md` | Relecture E4 à faire |
| 04/12/2026 | ML-04/ML-05 | E3 | Compatibilité Parquet de bout en bout avec le format de DATA-07 (schéma pyarrow de `tools/build_dataset.py`, branche `data-07-build-dataset` d80e456) : `pyarrow==26.0.1` ajouté à `requirements.txt` (absent jusque-là). Validateur C3 83/83, listes et nulls conservés, `campaign` relu en 1.0 puis converti et compté, même empreinte et même découpage qu'en mémoire, contrôle préalable lisible. **DONNÉES ARTIFICIELLES** ; le `dataset_v0.parquet` de E2 n'est pas dans Git et n'a pas été lu. | `tests/test_parquet_c3.py`, `requirements.txt`, `ml/README.md` | En attente (E2 pour le format, E4) |
| 04/12/2026 | ML-04/ML-05 | E3 | Procédure de réception technique d'un jeu livré (`python -m ml.reception`) : empreinte vérifiée avant toute lecture (fichier, annonce, fiche), validation C3, contrôle préalable, comparaison avec la fiche DATA-07, constats classés format / provenance / effectifs, compte rendu traçable. Testée sur un jeu ARTIFICIEL de forme v0 (une exécution d'attaque + `unlabeled`) : format et provenance conformes, A et B bloqués par les effectifs comme attendu. **v0 réel non reçu.** | `ml/reception.py`, `tests/test_reception.py`, `ml/README.md` | En attente (E4) |
| 04/12/2026 | ML-05 / DOC-04 | E3 | Interface C1 → C3 → modèle vérifiée dans un dossier isolé : `build_dataset.py` (DATA-07, d80e456) sur les 5 fixtures C1 → Parquet C3 5/5 valide ; colonnes d'entrée identiques à celles de `ml/worker.py` et vecteurs de caractéristiques identiques avec et sans `rule_level` : aucune incompatibilité démontrée. v0 de E2 non reproductible (sources C1 absentes du dépôt). DOC-04 complété (schéma du pipeline, justification des choix) ; article A1 candidat identifié (DOI 10.3390/jcp5020034) mais texte intégral non lu. | `docs/report/DOC-04_methode_ml.md` | En attente (E4) |
| 09/12/2026 | ML-04/ML-05 / DOC-04 / DOC-07 / ML-08 | E3 | Disponibilité des données vérifiée.<br>• **Jeu gelé v1 introuvable** : branches et historique Git complet (aucun `*.parquet`, aucune source C1, aucun `.dvc`/LFS/manifeste), profil utilisateur de E3, Google Drive accessible.<br>• **v0** : seule sa fiche existe (`a128aaa5…a6ad`). Elle ne permettrait ni B (0 `benign`, pas de campagne 3) ni A (low 17, medium 1, high 0).<br>• **Aucune exécution réelle, exigences inchangées.**<br>• ML-08 : les 20 tests cités existent et réussissent (22 passed, `aba6f84`).<br>• DOC-04 (§ 3.2, § 3.12) mis à jour ; DOC-07 rédigé sans aucun score de nos modèles ; séquence de reprise et § 5 de `ml/README.md` corrigés. | `docs/report/DOC-04_methode_ml.md`, `docs/report/DOC-07_resultats_ml.md`, `docs/report/ML-08_checklist_fuites.md`, `ml/README.md` | En attente (E4 : ML-08, DOC-04) ; DOC-07 à relire |
| 15/12/2026 | ML-05 / ML-04 / DOC-04 / DOC-07 | E3 | Préparation de la réception et de la remise, sans données réelles.<br>• **Remise E4 répétée sur un modèle ARTIFICIEL** : `check_delivery --write-sums`, copie, `sha256sum -c` (3 OK), worker (5 alertes, 0 erreur), C4 5/5. Deux défauts trouvés et corrigés (`7a1f5c2`) : `SHA256SUMS` en CRLF sous Windows (`sha256sum -c` échouait) ; `results_dir` absolu, illisible chez E4. 47 tests de livraison et de B réussis.<br>• **Seuil de 13 alertes par classe pour A démontré** avec le code réel (0 % d'échec à 13, 40 % à 12, 100 % à 11 ou moins ; 3 750 essais par effectif).<br>• **Séquence de reprise** : éligibilité par protocole lue dans le rapport de `ml.precheck` (testée), A et B indépendants, fichier V séparé, ML-11 et ML-09.<br>• DOC-04 complété (RF, déséquilibre, métriques, V, ML-11) ; DOC-07 restructuré en section 6 avec sources et clés JSON, **sans résultat**. | `ml/README.md`, `ml/check_delivery.py`, `ml/protocol_b.py`, `docs/report/DOC-04_methode_ml.md`, `docs/report/DOC-07_resultats_ml.md` | En attente (E4) ; **exécution réelle non faite** (campagnes non jouées) |
| 16/12/2026 | ML-04 / ML-05 / ML-09 | E3 | **Compatibilité avec DATA-07 `--validation-out`** (PR #17, `847b57c`), vérifiée dans des worktrees isolés, code de E2 non modifié.<br>• `build_dataset.py` écrit `dataset_v1` et `dataset_v1_V`, deux fiches et deux SHA-256 ; `ml.reception` accepte chaque fichier avec sa fiche (comparaison conforme).<br>• Parquet relu (`campaign` entier) ; B entraîné sans A ; ML-09 avec B seul, puis avec A et B et V séparée (code 0) ; sans V, ML-09 se diffère (code 2).<br>• Les fixtures du dépôt (`[FIXTURE`) sont refusées comme artificielles, comme attendu.<br>• Les `unlabeled` pendant V restent dans v1 : bloquées par `ml.precheck` avec C2, d'après la période (V doit avoir sa propre fenêtre).<br>• Constat : 14 tests dans `test_build_dataset.py` (59 sur la branche), et non 24 comme annoncé.<br>• Séquence de reprise : fiche de V transmise à la réception ; V refusée retirée de ML-09. | `ml/README.md` (§ Compatibilité DATA-07) | En attente (E2 : livraison ; E4 : relecture) |
| 16/12/2026 | ML-08 / DOC-04 | E4 (Kawtar), consigné par E3 | **Relecture indépendante communiquée par message**, commit examiné `3054f53` (PR #16).<br>• `pytest` → 141 réussis (exécuté par E4).<br>• Périmètre relu : `features`, `protocol_a`, `protocol_b`, `precheck`, `check_delivery` ; compatibilité de `check_delivery` avec le worker de `main` et INT-04 confirmée.<br>• **Non relus :** `ml/train.py`, article A1.<br>• Verdict ML-08 : CONFORME, aucune fuite identifiée dans le périmètre examiné. DOC-04 : méthodologie fidèle au code.<br>• Remarques : 3 pour ML-08 (nombre de tests, lignes commentées de `requirements.txt`, comptage SMOTE du point 1.4), 6 pour DOC-04, 1 risque de biais temporel en B.<br>• **Niveau de preuve :** déclaration écrite de E4 (message). Ce n'est pas une approbation GitHub ; colonnes et signature de la liste ML-08 non remplies. | `docs/report/ML-08_checklist_fuites.md` (« Retour de relecture de E4 »), `docs/report/DOC-04_methode_ml.md` (« Relecture E4 du 16/12/2026 ») | Relecture faite par E4 (message) ; signature ML-08 et approbation de la PR non faites |
| 16/12/2026 | ML-08 / DOC-04 / ML-04 | E3 | **Corrections demandées par E4**, après `3054f53`.<br>• `ml/protocol_a.py` : effectifs après SMOTE comptés avec un clone de l'étape ; un test prouve que l'étape du modèle n'est ajustée qu'une fois. Commande `artificial` avant / après : `metrics.json`, `predictions_test.csv`, `split_assignment.csv` identiques octet par octet (seuls `git_commit`, `command` et `created_at` changent dans `config.json`).<br>• `requirements.txt` : `# pandas>=2` et `# pyarrow>=14` retirés (`pandas==3.1.1` et `pyarrow==26.0.1` déjà déclarés ; `pip check` OK).<br>• 9 tests de régression des contraintes de données (`tests/test_precheck.py`) : chevauchements de fenêtres C2 sur une machine, exécution V réétiquetée, `unlabeled` pendant V livrée à part, `run_id` partagé avec V, `unlabeled` avec `run_id`. Les contrôles existants les détectaient déjà ; aucun code de contrôle modifié.<br>• DOC-04 : six corrections (§ 3.12 avant § 3.13, tableaux 3.1 à 3.7 et figure 3.1 légendés et sourcés, v0 reçu par E4 avec une empreinte `a128…a6ad` non complétée, biais temporel de B, non-chevauchement normal / attaque, mention de relecture).<br>• `pytest tests` : 151 réussis sur cette branche (141 + 10). | `ml/protocol_a.py`, `tests/test_protocol_a.py`, `tests/test_precheck.py`, `requirements.txt`, `docs/report/DOC-04_methode_ml.md`, `docs/report/ML-08_checklist_fuites.md` | **À revérifier par E4** |
| 16/12/2026 | ML-01 / ML-02 | E4 (Kawtar), consigné par E3 | **Reproduction de ML-02 déclarée par E4** : reproduite le 23/11/2026, 43 tests réussis, même empreinte.<br>• **Niveau de preuve :** déclaration écrite de E4 du 16/12/2026 ; aucun journal ni capture de cette reproduction dans le dépôt.<br>• **ML-01** : appartenait à la même PR #3. Vérifié dans Git : la fusion `5f2d4de` contient `9f4572e` (ML-01) et `98e0e41` (ML-02). **Une relecture individuelle de ML-01 n'est ni déclarée ni déduite** de cette appartenance. | Git (`git log main`), ce journal (lignes du 22/11 et du 23/11) | ML-02 : reproduit par E4 (déclaration) ; ML-01 : relecture individuelle non établie |
| 16/12/2026 | DOC-04 (§ 3.13) / GOV | E4 (Kawtar), consigné par E3 | **Avis de E4** : accord avec les recommandations D2 à D7 de DOC-04 (§ 3.13) et avec le classement A = reproduction, B = adaptation, autres travaux = extensions.<br>• **Niveau de preuve :** avis individuel d'une relectrice (message). D1 à D7 **ne sont pas validées collectivement** : les approbations d'équipe requises ne sont pas consignées, et D1 (identité de A1) n'est pas couverte par cet avis. | `docs/report/DOC-04_methode_ml.md` (tableau 3.7, liste de contrôle) | Décisions d'équipe en attente |
| 31/12/2026 | ML-04 / ML-05 / ML-11 / DOC-04 / DOC-07 | E3 | **Reproduction indépendante sur données réelles** (`dataset_v1.csv`, SHA-256 `31a3e398…ecac0`, livré par E1 ; code `da96bb8`, worktree isolé).<br>• Réception conforme (8206/8206 C3, fiche conforme) ; contrôle préalable : B éligible, A conditionnel (`v.unlabeled_provenance` : V non jouée).<br>• B : train 464 / test 145, matrice [[32, 12], [0, 101]] ; `rf_v1` fonctionnellement identique à celui de E1 (arbres et `predict_proba` identiques) ; `check_delivery` LIVRABLE 9/9, y compris depuis un clone neuf avec chemins relatifs, et avec les workers de `main` et d'INT-04.<br>• A : F1 macro CV 0,992 ; ML-11 : 0,979 (Δ = ML-11 − A = −0,01236, soit A − ML-11 = +0,01236 ; 10 plis sur 10).<br>• Extension temporelle (proposition) : importance du temps 0,585 ; 9 prédictions changent (McNemar indicatif, p = 1,0).<br>• Publiés : agrégats et figures ; hors Git : prédictions, découpage, configurations, modèle (liste et empreintes dans `results/README_resultats_reels.md`). | `docs/report/DOC-07_resultats_ml.md`, `results/`, `docs/report/figures/` | En attente (E4 : relecture des résultats, réception de `rf_v1`) ; ML-09 bloquée (V) |
# Evidence Log — Threat Hunting ML & LLM

## Sprint 1 — E1 : Infrastructure et collecte

**Responsable :** Khadija Lakbita  

**Date de vérification :** 24/11/2026

| ID | Élément vérifié | Preuve | Statut |

|---|---|---|---|

| E1-EV-01 | Service Sysmon | Get-Service Sysmon64 : Running | PASS |

| E1-EV-02 | Service Wazuh Agent | Get-Service WazuhSvc : Running | PASS |

| E1-EV-03 | Configuration Sysmon | Sysmon64.exe -c | PASS |

| E1-EV-04 | Collecte locale Windows | Get-WinEvent : événements Sysmon disponibles | PASS |

| E1-EV-05 | Archivage JSON | logall_json = yes | PASS |

| E1-EV-06 | Transfert des scripts | SCP : transfert réussi | PASS |

| E1-EV-07 | Syntaxe Bash | bash -n export_baseline.sh | PASS |

| E1-EV-08 | Syntaxe Python | python -m py_compile | PASS |

| E1-EV-09 | Baseline historique | 2 496 événements, 12 colonnes, 0 ligne invalide | PASS |

| E1-EV-10 | Extraction automatique | 16 779 événements JSONL, 16 780 lignes CSV physiques | PASS |

| E1-EV-11 | Validation du nouveau baseline | 16 779 événements, 0 ligne invalide | PASS |

### Preuve — Validation du baseline historique

```text

Total events: 2496

Expected columns: 12

Invalid rows: 0

Valid rows: 2496

Validation: PASSED

```

### Preuve — Validation de la nouvelle extraction

```text

Total events: 16779

Expected columns: 12

Invalid rows: 0

Valid rows: 16779

Validation: PASSED

```

### Traçabilité Git

| Commit | Description |

|---|---|

| d195223 | Documentation technique |

| 8e36851 | Configurations Sysmon et Wazuh |

| 95eca38 | Scripts d'extraction et de validation testés |

### Limitations

- Les événements extraits portent le label `baseline_unverified`.

- Les résultats ne constituent pas encore un dataset conforme au contrat C3.

- Les campagnes expérimentales C2 restent à documenter lors de leur exécution.

- La communication de bout en bout entre l'agent et le manager n'a pas été retestée pendant cette session.

- Les tests d'extraction ont été réalisés sur les archives existantes, sans redémarrage des services Wazuh.

- Les données brutes ne sont pas versionnées dans Git.

