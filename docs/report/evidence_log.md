# Journal des preuves

Une ligne par preuve utile au rapport : quoi, où la retrouver, et son état de relecture.

| Date | Ticket | Auteur | Preuve | Où la retrouver | Relecture |
|---|---|---|---|---|---|
| 22/11/2026 | ML-01 | E3 | Pipeline scikit-learn de caractéristiques C3 (Month, Day, Hour, Minute en UTC ; one-hot de rule_description ; groupes multi-hot ; TF-IDF de command_line ; bascule rule_level). `.venv/Scripts/python.exe -m pytest -v` : 26 tests passés (18 ML-01 + 8 contrats), Python 3.12.10, scikit-learn 1.9.1. Exécuté uniquement sur les fixtures (pas encore sur `dataset_v1`). | `ml/features.py`, `tests/test_features.py`, `ml/README.md` (branche `feature/e3-ml-01-ml-02`) | En attente (E4) |
| 23/11/2026 | ML-02 | E3 | Banc Random Forest (100 arbres, graine 42), Pipeline complet ML-01 + RF sauvegardé. **SMOKE TEST — DONNÉES ARTIFICIELLES — AUCUNE CONCLUSION SUR LES PERFORMANCES RÉELLES.** `.venv/Scripts/python.exe -m ml.train smoke` : cible label_gt, include_rule_level=False, 29 lignes artificielles (train 16, test 8, 3 unlabeled exclues, 1 validation et 1 unassigned ignorées), précision/rappel/F1 = 1,000 pour attack et benign, matrice [[4, 0], [0, 4]] ; scores attendus car les lignes de test reprennent les modèles de l'entraînement. Empreinte des données SHA-256 `67531e0e…2ef92`. `.venv/Scripts/python.exe -m pytest -v` : 43 tests passés (17 ML-02 + 18 ML-01 + 8 contrats) ; `pip check` sans erreur. Chargement par le service de E4 non encore testé. | `ml/train.py`, `ml/smoke_data.py`, `tests/test_train.py`, `ml/README.md` ; artefacts locaux non versionnés `models/rf_smoke.{joblib,metadata.json,metrics.json}` | En attente (E4) |
| 23/11/2026 | ML-02 | E3 | Comportement d'inférence observé sur `rf_smoke` : colonnes en plus et absence d'étiquettes acceptées ; `timestamp` nul ou colonne nécessaire absente → erreur explicite ; `rule_groups` en chaîne → erreur. Sur les 5 fixtures C1, les caractéristiques sont identiques avec ou sans normalisation des doubles barres obliques. Aucune conversion C1 → C3 dans le dépôt (vérifié sur `main` et toutes les branches distantes). Avant commit : `pytest -q` → 43 passed ; `pip check` sans erreur. | `ml/README.md` (section Inférence) | En attente (E4) ; intégration INT-01 non testée |
| 23/11/2026 | DOC-01 | E3 | Brouillon du plan du rapport et de la liste de contrôle des sections, d'après le planning final. | `docs/report/plan_rapport.md` | En attente (E2) ; non accepté à ce jour |
| 04/12/2026 | RAG-08 | E3 | Corpus NIST préparé avec provenance (`python -I copilot/prepare_nist_ir.py`) : CSF 2.0 depuis l'export JSON officiel du CPRT (SHA-256 `de36759d…3e5a`) → 22 catégories, 106 sous-catégories, 363 exemples, éléments retirés exclus ; SP 800-61r3 (SHA-256 `e5593d6b…ba2d`) → 10 sections. Sortie déterministe ; 2 tests. **Non indexé** : `index_mitre.py` propre à MITRE, Qdrant non démarré sur ce poste. | `copilot/corpus/nist/`, `copilot/corpus/ir/`, `copilot/corpus/README_RAG08.md`, `copilot/prepare_nist_ir.py` | En attente (E5) ; indexation à faire |
| 05/12/2026 | RAG-08 | E3 | Proposition d'indexation : `copilot/index_mitre.py --corpus {mitre,nist,ir}` (défaut mitre inchangé). Instance Qdrant locale dédiée (embarquée, stockage neuf) : `nist_bge_small_v15` 22 documents / 60 points, `ir_bge_small_v15` 10 / 64, MITRE 706 / 943 (identique à RAG-03). Recherche : 12 requêtes sur 13 avec le document attendu dans le top 3 (échec ID.IM documenté). 4 tests. | `copilot/corpus/README_RAG08.md` (§ Indexation), `tests/test_index_corpus.py` | En attente (E5) : adaptation, nommage et indexation sur son Qdrant |
| 15/12/2026 | RAG-08 | E3 | Revérification de zéro (index du 05/12 effacé par le nettoyage de Windows), même versions sauf transformers 5.27.1 : 60 / 64 / 943 points ; identifiants de l'index = identifiants du corpus ; 384 dimensions, cosinus ; 0 point sans champ C5 ; réindexation idempotente (60 → 60) ; 12 requêtes sur 13, mêmes rangs. 6 tests réussis. Compatibilité RAG-09 (PR #22) analysée : MITRE inchangé ; NIST et IR exploitables par C5 mais non interrogés par RAG-09 (dédoublonnage sur `attack_id`) ; branchement laissé à E5. | `copilot/corpus/README_RAG08.md` (§ Revérification, § Compatibilité RAG-09) | En attente (E5) : relecture, indexation sur son Qdrant, branchement RAG-09 |
| 16/12/2026 | RAG-08 / RAG-09 | E3 | Fiche d'intégration pour E5, à sa demande. Collections, champs et types, et exemples relus dans l'index du 15/12 (943 / 60 / 64 points, 384 dimensions, Cosine, identifiants recalculés identiques). Correspondance point → source → C5, script de contrôle testé, analyse de la requête en échec (ID.IM, sensibilité à la formulation), analyse des spécifications : intégration NIST et IR **recommandée, non obligatoire** (planning : 3 collections et dépendance de E5 envers NIST et IR ; aucun critère de RAG-09 ne l'exige ; C5 l'autorise). Adaptation minimale proposée, **non codée**. | `copilot/corpus/RAG08_fiche_integration_RAG09.md` | En attente (E5) : décision d'intégration, indexation sur son Qdrant |
| 23/11/2026 | GOV-03 | E3 | Environnement Python commun et poste de E3 relevés ; machines de l'équipe à confirmer. | `docs/environment.md` | — |
| 23/11/2026 | GOV-01 | E3 | Gabarit de décision D1 ; aucune réponse du professeur archivée à ce jour. | `docs/decisions/D1_perimetre_A1_A2.md` | Preuve manquante |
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

