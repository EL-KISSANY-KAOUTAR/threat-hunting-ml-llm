# Sensibilité temporelle du protocole B — proposition soumise à validation

- **Statut :** PROPOSITION soumise à validation (hors planning, hors ML-11) ; aucun modèle exporté. Ce n'est ni ML-11 (qui porte sur `rule_level` dans A) ni un remplacement de B : `rf_v1` reste le modèle de B original.
- **Données :** fichier data/dataset_v1.csv (hors Git) ; empreinte des lignes `0df7332b393e133f77e655077998c52489a4349bca1d255edaf781ebab835937`.
- **Commit :** `091f1dbca86306633ebf49b6769698d575211739` ; créé le 2026-12-31T19:18:09Z.
- **Référence `results/expB` :** verifiee.

## Comparabilité (vérifiée à l'exécution)

| | B original | B sans composantes temporelles |
|---|---|---|
| Lignes d'entraînement / de test | 464 / 145 | identiques |
| Campagnes (train / test) | [1, 2] / [3] | identiques |
| Graine, hyperparamètres du RF | 42, 100 arbres | identiques |
| Caractéristiques | 147 | 143 (retirées : time__month, time__day, time__hour, time__minute) |
| Validation V | exclue, non lue | exclue, non lue |

## Métriques sur la campagne de test

| Classe | Mesure | B original | B sans temps | Écart (sans temps − original) |
|---|---|---|---|---|
| attack | precision | 1.000 | 0.902 | -0.098 |
| attack | recall | 0.727 | 0.841 | +0.114 |
| attack | f1 | 0.842 | 0.871 | +0.028 |
| benign | precision | 0.894 | 0.933 | +0.039 |
| benign | recall | 1.000 | 0.960 | -0.040 |
| benign | f1 | 0.944 | 0.946 | +0.002 |
| toutes | accuracy | 0.917 | 0.924 | +0.007 |
| toutes | f1_macro | 0.893 | 0.908 | +0.015 |

**Matrices de confusion** (lignes : classe réelle, colonnes : classe prédite, ordre attack, benign) : B original [[32, 12], [0, 101]] ; B sans temps [[37, 7], [4, 97]].

## Éléments d'interprétation (descriptifs)

- Prédictions qui changent : 9 ; discordances original juste / sans temps faux : 4, original faux / sans temps juste : 5 ; McNemar exact (complémentaire) : p = 1.000.
- Importance totale des 4 composantes temporelles dans B original (impureté, entraînement) : 0.585.
- Heures UTC en train : attack [0, 22, 23], benign [11, 12, 23] ; heures communes aux deux classes : [23].
- Heures UTC en test : attack [12, 13], benign [12, 13] ; heures communes aux deux classes : [12, 13].
- Jetons purement numériques dans le vocabulaire TF-IDF : 3 (dates ou heures possibles dans `command_line`, **non retirées** par cette variante).

## Lecture des écarts

- **Écarts faibles et peu de prédictions changées** : rien n'indique que la décision de B repose sur les composantes temporelles pour cette campagne de test.
- **Baisse nette sans le temps** : la décision de B dépend des composantes temporelles. Si, en entraînement, les heures des deux classes sont disjointes, l'horaire des exécutions est un indicateur artificiel probable ; si elles se mêlent, l'heure peut aussi refléter un motif réel.
- **Hausse sans le temps** : les composantes temporelles gênaient B (jours de test jamais vus à l'entraînement, DOC-04 § 3.11, point 5).
- Aucune de ces lectures ne remplace `rf_v1` ni ne modifie B : un changement de protocole relève d'une décision d'équipe, prise avant ML-09 et sans utiliser V.

## Limites

- Une seule campagne de test : pas d'intervalle de confiance ; le test de McNemar ne porte que sur ces lignes.
- Le temps peut subsister indirectement (texte de `command_line`, descriptions liées à des tâches planifiées) : la variante retire les 4 composantes explicites, pas toute information temporelle.
- Le Random Forest n'est pas réajusté avec d'autres paramètres : l'analyse mesure une sensibilité, elle ne cherche pas le meilleur modèle.
- Les importances d'impureté favorisent les variables à nombreuses valeurs (comme l'heure ou la minute) : elles sont indicatives.
