# Fiche du modele rf_v1 (protocole B, ML-05)

| Element | Valeur |
|---|---|
| Protocole | B : cible `label_gt`, **sans** `rule_level`, decoupage par campagne |
| Entrainement / test | campagnes [1, 2] / [3] |
| Exclusions | `unlabeled` : 7597 ; validation (campagne 99 ou split=validation) : 0 |
| Effectifs | train 464 {'attack': 197, 'benign': 267} ; test 145 |
| Modele | Random Forest 100 arbres, graine 42, sans SMOTE, sans validation croisee |
| Donnees | fichier data/dataset_v1.csv |
| Empreinte fichier / lignes | `31a3e3988dfc78ff62183fb225d959c733058bb9339a2133ca42473e464ecac0` / `0df7332b393e133f77e655077998c52489a4349bca1d255edaf781ebab835937` |
| Classes (`predict_proba`) | ['attack', 'benign'] |
| Commit | `da96bb872da69029407c9f37dd1ceb53198d9774` |
| Versions | {'python': '3.12.10', 'scikit-learn': '1.9.1', 'pandas': '3.1.1', 'numpy': '2.5.5', 'scipy': '1.18.1', 'joblib': '1.6.0'} |

## Resultats sur le test (campagne [3])

| Classe | Precision | Rappel | F1 | n test |
|---|---|---|---|---|
| attack | 1.000 | 0.727 | 0.842 | 44 |
| benign | 0.894 | 1.000 | 0.944 | 101 |

Matrice de confusion (lignes = reel, colonnes = predit, ordre ['attack', 'benign']) : [[32, 12], [0, 101]]

## Incoherences signalees dans les donnees

- aucune

## Limites

- Resultat d'**un protocole**, non comparable directement au protocole A (etiquettes, RuleLevel et decoupage changent a la fois).
- Une seule campagne de test : pas d'intervalle de confiance ; l'evaluation finale se fait sur la campagne 99 (ML-09, S3).
- Les etiquettes `label_gt` viennent du rapprochement par machine et fenetre de temps (E2) : une alerte normale pendant une attaque peut etre mal etiquetee (voir schemas/README.md).
- La colonne `split` n'est pas utilisee pour l'affectation ; ses desaccords sont listes ci-dessus.
