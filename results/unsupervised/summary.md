# ML-07 - Resultats non supervises

- Donnees : `data\dataset_v0.parquet` (SHA-256 `a128aaa5896b8027...`)
- Alertes : 18 ; caracteristiques : 30 ; etiquettes : {'attack': 8, 'unlabeled': 10}
- Versions : {'scikit-learn': '1.9.1', 'python': '3.12.9'}

| Methode | Parametres | Resultat | Recouvrement avec attack |
|---|---|---|---|
| DBSCAN | eps 0,3 ; min_samples 3 | 3 groupes, 4 points de bruit | 1/8 attaques en bruit |
| K-means | k par silhouette (2-10) | k = 6 ; silhouette {2: 0.5417, 3: 0.6361, 4: 0.6716, 5: 0.7809, 6: 0.8146, 7: 0.7737, 8: 0.7762, 9: 0.7778} | voir composition |
| Isolation Forest | contamination 0,01 | 1 anomalies | 0/8 attaques signalees |

> Un point de bruit DBSCAN ou une anomalie Isolation Forest est une alerte rare, pas une preuve d'attaque. Les lignes unlabeled sont exclues des pourcentages.
