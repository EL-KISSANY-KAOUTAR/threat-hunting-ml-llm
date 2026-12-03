# Fiche du jeu de donnees : dataset_v0.parquet

- Genere le : 2026-12-03T02:56:24Z par tools/build_dataset.py (DATA-07)
- Fichier : `data/dataset_v0.parquet`
- SHA-256 : `a128aaa5896b802734994d7064199b4b067d670c4976e8fedc5798feb060a6ad`
- Contrat : C3 (schemas/C3_dataset_row_v1.schema.json)
- Verite terrain : `data/ground_truth.csv`
- Sources C1 : `data/int02/j1_int02.json`, `../alertes_windows.json`
- Periode couverte (UTC) : 2026-11-21T19:37:47.401000+00:00 -> 2026-11-29T15:34:28.120000+00:00

## Volumes
- Alertes lues : 18 ; doublons d'alert_id retires : 0 ; alertes ignorees (champs C1 manquants) : 0
- Lignes ecrites : 18

## Etiquettes (label_gt)
- attack : 8
- unlabeled : 10

## Executions C2 representees
- R-101 (campagne 1, attack) : 8 alerte(s)

## Repartition
- Par machine (agent_name) : SOC-ENDPOINT = 10, ubuntu2204 = 8
- Par classe a1_class : low = 17, medium = 1
- Par split : unassigned = 18

## Regles et limites
- label_gt vient uniquement de C2 (fenetre horaire + host = agent.name) ; les alertes hors fenetre sont `unlabeled` et exclues de l'entrainement supervise.
- a1_class est derivee de rule_level : ne JAMAIS l'utiliser comme caracteristique.
- split = validation pour la campagne 99 (V) ; sinon unassigned (decoupage par le ML selon le protocole).
