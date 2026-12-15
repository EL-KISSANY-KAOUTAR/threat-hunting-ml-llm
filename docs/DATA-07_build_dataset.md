# DATA-07 : construction du jeu de donnees (C1 + C2 -> C3)

Script : `tools/build_dataset.py` (E2). Tests : `tests/test_build_dataset.py`.

## Utilisation

```
python tools/build_dataset.py --alerts data/int02/*.json --ground-truth data/ground_truth.csv --out data/dataset_v0.parquet
python tools/validate.py C3 data/dataset_v0.parquet
```

Campagne V (99) dans un fichier separe, reserve a la validation finale :

```
python tools/build_dataset.py --alerts ... --ground-truth data/ground_truth.csv --out data/dataset_v1.parquet --validation-out data/dataset_v1_V.parquet
```

Chaque fichier a sa propre fiche et sa propre SHA-256.

Le script ecrit aussi une fiche du jeu (`data/dataset_v0_card.md`) avec la SHA-256,
les volumes, les etiquettes, les executions C2 representees et la repartition par machine,
classe a1_class et split. Le format Parquet demande `pandas` et `pyarrow`.

## Fonction commune pour le worker (E4) et le ML (E3)

```python
from tools.build_dataset import c1_to_c3_row, load_ground_truth
row = c1_to_c3_row(alerte_c1)               # sans verite terrain : label_gt = unlabeled
row = c1_to_c3_row(alerte_c1, runs)         # avec les executions C2
```

## Regles

- Etiquette : execution C2 dont la fenetre [start_utc, end_utc] contient le timestamp de
  l'alerte et dont `host` = `agent.name`. Plusieurs executions : `attack` avant `benign`,
  puis la plus recente. Aucune : `unlabeled` (exclue de l'entrainement supervise).
- `split` : `validation` pour la campagne 99 (V), sinon `unassigned`.
- `a1_class` (low 0-6, medium 7-11, high 12+) ne doit jamais servir de caracteristique.
- Doublons d'`alert_id` retires ; alertes sans champ C1 obligatoire ignorees et listees dans la fiche.
- `data/ground_truth.csv` : R-100 a R-102 sont des tests INT-02, numeros PROVISOIRES
  (a confirmer par E1 : plages de run_id et numeros de scenario).
