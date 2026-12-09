# Section 4 — Résultats ML et discussion (DOC-07)

**Autrice :** E3 (Fatima Ezzahra) · **État :** rédigé le 09/12/2026, **non relu**. La remise de la section était prévue le lun 7 à 18 h ; ce texte arrive en retard, et son intégration au rapport (REL-01, E2) est à décider par l'équipe.

**Sources :** DOC-04 (méthode), `docs/report/evidence_log.md`, le planning final et l'article A1 (tableau 5). Aucun fichier de `results/` n'existe : **cette section ne rapporte aucun score de nos modèles.**

## 4.1 Ce qui a été obtenu

| Élément prévu | Livrable | État au 09/12/2026 |
|---|---|---|
| Protocole A (ML-04) | `results/expA/` | **Non obtenu** : jeu gelé non livré |
| Protocole B (ML-05) | `results/expB/`, `models/rf_v1` + fiche | **Non obtenu** : jeu gelé non livré |
| Évaluation finale sur la campagne V (ML-09) | `results/final_ml.md` | **Non obtenu** : pas de modèles A et B, campagne V non livrée |
| Contrôle ciblé de RuleLevel (ML-11) | `results/ruleLevel_ablation.md` | **Non obtenu** : suppose `results/expA` |

Ce qui existe, sur données **artificielles** uniquement :
- le code des deux protocoles, de ML-11, de la réception du jeu et de la vérification de livraison ;
- 138 tests automatiques réussis sur la branche `feature/e3-ml-04-ml-05`.

Ces tests montrent que le code fonctionne. **Ils ne mesurent aucune performance** et ne figurent dans aucun tableau de résultats.

## 4.2 Pourquoi aucune expérience n'a été lancée

Les faits et les emplacements vérifiés sont détaillés dans DOC-04, § 3.2 (« État des données »).
- Le jeu gelé v1 (gel prévu le lun 30 nov à 18 h) n'a pas été livré à E3.
- Le v0 technique de E2 n'est connu que par sa fiche : le fichier n'a pas été transmis.
- Même transmis, le v0 ne permet aucun des deux protocoles :
  - B : aucune alerte `benign` et aucune campagne 3 ;
  - A : `a1_class` compte 17 low, 1 medium et 0 high, pour un minimum de 13 par classe.
- Les exigences n'ont pas été abaissées pour obtenir des chiffres : ni classe fusionnée, ni nombre de plis réduit, ni `unlabeled` compté comme `benign`.

## 4.3 Tableau face à A1 (non directement comparable)

| Modèle | Exactitude | Précision | Rappel | F1 | Source |
|---|---|---|---|---|---|
| A1, Random Forest | 0,972 | 0,982 | 0,975 | 0,978 | Chamkar *et al.* 2025, tableau 5 (moyenne non indiquée) |
| Protocole A (reproduction) | non obtenu | non obtenu | non obtenu | non obtenu | — |
| Protocole B (adaptation) | non obtenu | non obtenu | non obtenu | non obtenu | — |
| ML-11 (A sans RuleLevel) | non obtenu | non obtenu | non obtenu | non obtenu | — |

Même avec des résultats, ce tableau ne serait pas une comparaison directe : données, classes, seuils et variables diffèrent de A1 (DOC-04, § 3.13).

## 4.4 Ce que les résultats auraient permis de conclure, et ce qu'ils ne permettent pas

Ces règles d'interprétation, fixées par le planning, restent valables pour une exécution ultérieure :
- **A** reproduit le protocole de A1 sur nos données. Un score élevé est attendu, car `a1_class` est dérivée de `rule_level`, qui est aussi une entrée. Il ne prouve pas une détection indépendante.
- **B** est un protocole plus strict, adapté à notre laboratoire. Avec une seule campagne de test, il n'y a pas d'intervalle de confiance.
- **L'écart A − B** compare deux protocoles qui diffèrent sur trois points à la fois. Il n'isole ni l'effet de `rule_level` ni celui de la fuite de données.
- **ML-11** est la seule comparaison contrôlée. Elle ne mesure que la dépendance de A envers RuleLevel, toutes choses égales par ailleurs, et ne se généralise pas à B.

## 4.5 Reprise

La séquence exacte de reprise est dans `ml/README.md` (« Séquence de reprise dès réception du jeu gelé ») : réception, contrôle préalable, B, livraison à E4, A, puis ML-11. Chaque métrique produite devra être rattachée à un fichier de `results/` (critère de fin du S3).
