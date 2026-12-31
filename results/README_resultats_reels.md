# Résultats réels du ML supervisé (E3) — ce qui est publié, ce qui reste hors Git

**Reproduction indépendante de E3, le 31/12/2026.**
- Code : commit `da96bb872da69029407c9f37dd1ceb53198d9774` (`feature/e3-ml-11`) ; extension temporelle : `091f1db` (`feature/e3-ml-b-temporal`).
- Jeu : `dataset_v1.csv`, SHA-256 `31a3e3988dfc78ff62183fb225d959c733058bb9339a2133ca42473e464ecac0`, livré par E1. Vérité terrain : `data/ground_truth_E1.csv`.
- Lecture des résultats : `docs/report/DOC-07_resultats_ml.md`.

**Règle de confidentialité.** Seules des valeurs agrégées sont publiées. Restent hors de Git :
- le jeu de données ;
- les prédictions par alerte (elles contiennent des identifiants d'alerte) ;
- l'affectation du découpage ;
- les configurations et métadonnées qui contiennent le vocabulaire TF-IDF des lignes de commande du laboratoire ou des chemins locaux ;
- le modèle `.joblib` ;
- les comptes rendus de réception et de contrôle préalable (chemins locaux).

Les règles correspondantes sont dans `.gitignore`.

## Fichiers publiés (agrégats)

| Fichier | Contenu | Branche |
|---|---|---|
| `results/expA/metrics.json` | protocole A : CV par pli, test, matrice, transparence sur la fuite (comptes) | `feature/e3-ml-04-ml-05` |
| `results/expB/metrics.json` | protocole B : effectifs, mesures par classe, matrice | idem |
| `results/expB/rf_v1.card.md` | fiche du modèle `rf_v1` ; chemin local remplacé par `data/dataset_v1.csv` | idem |
| `docs/report/figures/fig1…fig6*.png` | figures agrégées de DOC-07 | idem |
| `results/ml11/metrics.json`, `results/ml11/comparison_with_A.json`, `results/ruleLevel_ablation.md` | ML-11 ; chemins locaux retirés du rapport | `feature/e3-ml-11` |
| `results/b_temporal/metrics.json`, `results/b_temporal/b_temporal_sensitivity.md` | extension proposée, non validée ; chemin local retiré du rapport | `feature/e3-ml-b-temporal` |

## Fichiers conservés hors Git (existence et empreintes seulement)

Ils sont conservés par E3. Le modèle est transmis à E4 dans un paquet privé.

| Fichier | Pourquoi il n'est pas publié | SHA-256 |
|---|---|---|
| `expA/predictions_test.csv` | prédictions par alerte, avec identifiants d'alerte | `e73e2adbdc119875e330c2631da10b33a2027749fe07a85c60e4bd06d276474b` |
| `expA/split_assignment.csv` | affectation par alerte, avec identifiants | `667e69947eff3bf75ea4765a6d20593d16c7fd96d20d9ef5d39c5efd2275812f` |
| `expA/config.json` | vocabulaire TF-IDF (lignes de commande), chemins locaux | `79e19482c06bf163eb225075ddb5ede1b95ee9ec7b6cfdb5e36e10acc6a9c428` |
| `expB/predictions_test.csv` | prédictions par alerte | `f90592c94ec597c5d1bae8e1204e3ae7a92a2957a219ed7e8809939d7134cacf` |
| `expB/config.json` | chemins locaux | `e9f1d99048c3c0a444d410becd441d98e8543e2466273daa7733e0457a234576` |
| `ml11/predictions_test.csv` | prédictions par alerte | `910a502e5db793227c73507d15321e355fac8f88d6082141c2dab9ed621b753f` |
| `ml11/config.json` | vocabulaire TF-IDF, chemins locaux | `641e3c197ea499a3cbd30676761035dd368f51a1f90d0b6793d31678dd20b1dd` |
| `b_temporal/predictions_test.csv` | prédictions par alerte | `3816b148450ab61ea0c81dcbde0dd2d4e2d7e24198f59439e88f7495759a21db` |
| `b_temporal/config.json` | chemins locaux | `0aee07f6b1c796e97c1fe836ecf157e0e1a451b91b4a496e9a14ce9915b0c3ce` |
| `models/rf_v1.joblib` | modèle (contient le vocabulaire des lignes de commande) | `903ccb0c9a58c048bc4b098ed53e901c427f7bf1bea47db11bccae2af7470063` |
| `models/rf_v1.metadata.json` | vocabulaire dans `feature_names`, chemins locaux | `e49fa5cb27baece71cc6742cf5f45cef9f04cb62d535a5f05ce4e752389338c2` |
| `reception/reception_dataset_v1.md` | chemins locaux | `91a10bcf03c331edfe0bfd8053fb9eaf29be980f5607b8b673e107d92b8f6445` |
| `precheck/precheck_dataset_v1.json` | chemins locaux | `bbb8568b162651fe600f67032da083840fdf99f74bf541faaf60c2ba37217a9f` |

## Reproduire

Les commandes sont dans `docs/report/DOC-07_resultats_ml.md`, § 6.9. La séquence complète, avec contrôle de l'éligibilité, est dans `ml/README.md`, « Séquence de reprise ».
