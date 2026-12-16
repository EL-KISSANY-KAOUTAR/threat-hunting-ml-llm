# ML-08 — Relecture des fuites de procédure des protocoles A et B

**Relectrice :** E4 (Kawtar) · **Autrice du code :** E3 (Fatima Ezzahra) · **Branche :** `feature/e3-ml-04-ml-05` · **État :** liste préparée le 01/12/2026, **relecture indépendante non faite**.

E4 remplit les colonnes « Verdict » (✅ conforme, ❌ à corriger, ❓ à discuter) et « Remarque », puis signe en bas. **La section « Auto-vérification de E3 » n'est pas la relecture ML-08** : elle dit seulement ce que l'autrice a déjà contrôlé.

Commandes utiles :

```bash
.venv/Scripts/python.exe -m pytest tests -q
.venv/Scripts/python.exe -m ml.protocol_a artificial --out-dir <dossier temporaire>
.venv/Scripts/python.exe -m ml.protocol_b artificial --out-dir <dossier temporaire>
```

## 1. Aucune information du test dans l'ajustement

| # | Point à examiner | Où regarder | Test associé | Verdict | Remarque |
|---|---|---|---|---|---|
| 1.1 | Les transformations ML-01 n'apprennent rien en `transform` (catégories, groupes, vocabulaire, IDF figés au `fit`) | `ml/features.py` : `MultiHotEncoder`, `CommandLineTfidf`, `build_feature_pipeline` | `tests/test_features.py::test_transform_n_apprend_rien` | | |
| 1.2 | B : le pipeline complet n'est ajusté que sur train ; le test ne sert qu'à `predict` | `ml/protocol_b.py` : `run_protocol_b` (lignes `model.fit(train...)`, `predict_label_and_proba(model, test...)`) | `test_protocol_b.py::test_preprocessing_fitted_on_train_only` | | |
| 1.3 | A : prétraitement + SMOTE + RF dans **un** pipeline imbalanced-learn, cloné et réajusté par `cross_validate` dans chaque pli | `ml/protocol_a.py` : `build_protocol_a_pipeline`, `run_protocol_a` (appel `cross_validate`) | `test_protocol_a.py::test_preprocessing_and_smote_fitted_on_each_fold_train_only` | | |
| 1.4 | A : SMOTE n'agit pas en prédiction ni sur le test final | `run_protocol_a` ; `imblearn.pipeline.Pipeline` (échantillonneurs ignorés en `predict`) | `test_protocol_a.py::test_smote_not_applied_to_test` | | |
| 1.5 | A : le test final (20 %) n'est utilisé qu'une fois, après l'ajustement sur 80 % | `run_protocol_a` | — (lecture du code) | | |

## 2. Caractéristiques autorisées

| # | Point à examiner | Où regarder | Test associé | Verdict | Remarque |
|---|---|---|---|---|---|
| 2.1 | `label_gt`, `a1_class`, `split`, `run_id`, `campaign`, `alert_id` ne sont jamais lus (`remainder="drop"`) | `ml/features.py` : `FORBIDDEN_COLUMNS`, `build_feature_pipeline` | `test_features.py::test_colonnes_interdites_absentes_et_sans_effet` | | |
| 2.2 | B : `rule_level` absent des caractéristiques (vérifié à l'exécution) | `run_protocol_b` (`AssertionError` si présent) | `test_protocol_b.py::test_rule_level_not_used` | | |
| 2.3 | A : `rule_level` présent (protocole reproduit) | `run_protocol_a` | `test_protocol_a.py::test_rule_level_included` | | |
| 2.4 | Composantes temporelles (mois, jour, heure, minute) : peuvent-elles identifier une exécution (A) ou une campagne (B) ? | `ml/features.py` : `TimestampFeatures` | — **point à discuter** | | |

## 3. Découpage et validation V

| # | Point à examiner | Où regarder | Test associé | Verdict | Remarque |
|---|---|---|---|---|---|
| 3.1 | V (campagne 99 ou `split=validation`) exclue de A et B ; ambiguïté = arrêt | `ml/protocol_b.py` : `reserve_validation` (partagée) | `test_protocol_b.py::test_validation_ambiguity_blocks_by_default`, `test_protocol_a.py::test_validation_ambiguity_blocks` | | |
| 3.2 | L'option qui tolère l'ambiguïté est refusée hors données artificielles | `run_protocol_b`, `run_protocol_a` (`allow_validation_ambiguity`) | `test_protocol_b.py::test_ambiguity_override_refused_for_real_data` | | |
| 3.3 | B : train = campagnes 1-2, test = 3, d'après `campaign` (priorité sur `split`, désaccords signalés) | `assign_protocol_b` | `test_train_is_campaigns_1_2_and_test_is_campaign_3`, `test_split_inconsistencies_are_reported_not_hidden` | | |
| 3.4 | B : aucun `alert_id` ni `run_id` commun ; un `run_id` dans une seule campagne | `check_disjoint` | `test_alerts_and_runs_are_disjoint`, `test_run_in_two_campaigns_is_refused` | | |
| 3.5 | A : découpage stratifié 80/20, graine 42, colonne `split` ignorée, affectation sauvegardée | `split_protocol_a` ; `split_assignment.csv` | `test_stratified_80_20_and_disjoint_alerts`, `test_split_assignment_file_is_reusable_for_ml11` | | |
| 3.6 | `unlabeled` sans campagne : peuvent venir de la période de V sans être détectées | `ml/precheck.py` : `check_validation_reservation` | `test_precheck.py::test_unlabeled_provenance_cannot_be_proven_without_ground_truth`, `test_unlabeled_inside_v_period_is_blocking` | | |

## 4. Limites à accepter ou à corriger (décision d'équipe)

| # | Limite | Verdict | Remarque |
|---|---|---|---|
| 4.1 | A : `a1_class` dérivée de `rule_level`, qui est aussi une entrée → scores élevés attendus, pas une détection indépendante | | |
| 4.2 | A : alertes d'une même exécution en train **et** en test (comptées dans `leakage_transparency`, non bloquant) | | |
| 4.3 | SMOTE `k_neighbors=5`, `sampling_strategy="auto"` : défauts d'imbalanced-learn ; A1 ne publie pas ces paramètres (DOC-04, § 3.13) | | |
| 4.4 | Stratification du 80/20 et des plis : choix d'implémentation (planning : « aléatoire ») | | |
| 4.5 | B : une seule campagne de test, pas d'intervalle de confiance | | |
| 4.6 | Étiquettes B : rapprochement machine + fenêtre de temps (alerte normale pendant une attaque) | | |

## 5. Outils ajoutés pour la réception et la livraison

| # | Point à examiner | Où regarder | Test associé | Verdict | Remarque |
|---|---|---|---|---|---|
| 5.1 | Le contrôle préalable n'ajuste aucun modèle ni prétraitement | `ml/precheck.py` | `test_precheck.py::test_clean_dataset_is_ready_and_no_model_is_trained` | | |
| 5.2 | Effectifs contrôlés après découpage et dans chaque pli, avec les **mêmes** fonctions que `run` | `check_protocol_a`, `check_protocol_b` | `test_sizes_are_reported_after_split_and_in_folds` | | |
| 5.3 | Livraison : métadonnées, empreintes, versions, chargement par `SklearnModel`, C4 valide ; modèle artificiel jamais « livrable » | `ml/check_delivery.py` | `tests/test_check_delivery.py` | | |

## 6. ML-11 (contrôle ciblé de RuleLevel, branche `feature/e3-ml-11`)

| # | Point à examiner | Où regarder | Test associé | Verdict | Remarque |
|---|---|---|---|---|---|
| 6.1 | A et ML-11 passent par la même fonction ; seule `include_rule_level` change | `ml/protocol_a.py` : `fit_evaluate` ; `ml/ml11.py` : `run_ml11` | `test_ml11.py::test_control_with_rule_level_reproduces_protocol_a_exactly`, `test_only_rule_level_differs` | | |
| 6.2 | Mêmes alertes, même ordre (mêmes plis), même empreinte, mêmes paramètres ; refus sinon | `ml/ml11.py` : `load_split_assignment`, `rebuild_split`, `check_parameters` | `test_incompatible_split_is_refused`, `test_different_data_is_refused`, `test_different_parameters_are_refused` | | |
| 6.3 | L'interprétation n'affirme pas que ML-11 corrige la cible dérivée des règles ni le mélange d'exécutions | `INTERPRETATION_NOTE`, `comparison_with_A.json` | `test_outputs_and_interpretation` | | |

## Auto-vérification de E3 (01/12/2026) — **ce n'est pas la relecture indépendante**

Faite par l'autrice du code sur données **artificielles** uniquement. Elle ne remplace ni la lecture du code par E4 ni l'exécution sur le jeu réel.

- `pytest tests` : tous les tests listés ci-dessus réussissent (voir le nombre exact dans la description de la PR).
- 1.3 : le test pli par pli place un mot unique dans une seule ligne d'entraînement. Il vérifie que ce mot n'entre dans le vocabulaire TF-IDF que pour les 9 plis où la ligne est en entraînement. Il vérifie aussi que les quantités de SMOTE correspondent aux effectifs de la partie entraînement de chaque pli.
- 3.4 : sur le jeu artificiel de B, 0 `alert_id` et 0 `run_id` communs ; un `run_id` placé dans deux campagnes provoque une erreur.
- 4.2 : sur le jeu artificiel de A, 6 exécutions se trouvent des deux côtés (14 lignes de test concernées). C'est attendu pour un découpage par alerte.
- 2.4 : **non tranché**. Le risque est raisonné, pas mesuré : en A, des alertes d'une même exécution partagent jour et heure. À discuter avec E4.
- **Non vérifié** : le comportement sur le jeu réel (non reçu).
- Mise à jour du 05/12 : l'article A1 a été relu ; les écarts sont dans DOC-04, § 3.13, dont la sélection de variables ExtraTrees, non reprise.

### Mise à jour du 09/12/2026 (commit `aba6f84`, données ARTIFICIELLES uniquement)

- **Tests cités.** Les 20 tests nommés dans les sections 1 à 5 existent tous ; aucune référence n'est périmée. Ils réussissent : `pytest <les 20 tests>` donne 22 passed (certains sont paramétrés).
- **Suite complète.** `pytest tests` → 138 passed ; `pip check` → aucune dépendance cassée.
- **Points 4.3 et 4.4.** Ils sont repris dans les décisions D3 (SMOTE `k=5`) et D4 (stratification) de DOC-04, § 3.13, avec options, recommandation et conséquence. Ce sont des recommandations de E3, **non des décisions d'équipe**.
- **Point 2.4.** Toujours non tranché.
- **Sur le jeu réel : rien n'est vérifié.** Le jeu gelé n'est pas livré (DOC-04, § 3.2) ; `results/expA`, `results/expB` et `rf_v1` n'existent pas.
- Les colonnes « Verdict » et « Remarque », ainsi que la signature, restent à remplir par E4.

## Signature de la relecture ML-08

| | |
|---|---|
| Relectrice | E4 (Kawtar) |
| Date | |
| Commit relu | |
| Conclusion (conforme / corrections demandées) | |
