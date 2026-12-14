# E1 — intégration DATA-07

Patch de préparation pour le snapshot fourni le 14 décembre. Aucun script de simulation offensive ajouté. Le catalogue suit les six techniques du planning (D5 à confirmer), S03/S06 correspondent aux exemples fictifs C2 du dépôt. Les autres numéros et les plages sont proposés, à confirmer avec Sara. Les trois anciens runs R-100 à R-102 ne sont pas reconstitués sans preuves. Vérifier les collisions avec le registre réel avant chaque réservation. Le plan CSV n'est pas un dataset.

## Générateur E4
Le script original `lab/benign_activity.ps1` reste intact. Il calcule son ID à partir du maximum du CSV, sans respecter la plage R-900. Pour éviter de modifier le code de Kawtar, exécuter chaque session normale sur la VM Windows autorisée avec un fichier de sortie neuf et distinct, puis importer sa ligne après revue. Ne pas lancer plusieurs sessions simultanément. Vérifier le nom d'agent, les horloges UTC, et réserver les identifiants avec Sara. Exemple PowerShell depuis la racine du dépôt dans la VM :

```powershell
$dir = Join-Path $env:TEMP ('E1-' + [guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $dir | Out-Null
.\lab\benign_activity.ps1 -Campaign 1 -HostName SOC-ENDPOINT -TargetHost localhost -DurationMinutes 30 -OutCsv (Join-Path $dir 'benign.csv')
```

Vérifier les journaux et la ligne générée. Transférer le CSV via un canal autorisé. Depuis le dépôt, initialiser une seule fois un registre local vide à partir de `data/ground_truth.template.csv`, ou utiliser le registre réel existant après validation. Exemple avec un registre local hors Git :

```powershell
python tools/merge_e1_ground_truth.py C:/lab/ground_truth.csv C:/lab/benign.csv C:/lab/ground_truth_next.csv --benign-id R-900
python tools/validate.py C2 C:/lab/ground_truth_next.csv
python tools/campaigns.py C:/lab/ground_truth_next.csv
```

L'adaptateur refuse les collisions et les sessions interrompues; le fichier de sortie doit être nouveau. Ne pas remplacer le registre partagé avant revue. Les sessions 2,3,99 utilisent des identifiants distincts convenus avec Sara. Les preuves des simulations doivent être collectées pendant les exercices autorisés de l'équipe, avec heures réelles et sans chevauchement. Aucun horaire fictif. Convertir les heures avec le fuseau Europe/Paris si nécessaire, ou relever UTC directement.

## Vérification
`python tools/verify_alerts.py C:/lab/ground_truth_next.csv C:/lab/alerts.json C:/lab/alerts_evidence.csv` lit un export local autorisé et produit des candidats temporels à revoir, pas des attributions certaines. Vérifier manuellement contenu, technique, hôte et preuves. Ne pas versionner les exports réels. Transmettre C2 validé à Sara; garder la campagne 99 hors entraînement.

## Limites
Pas de DATA-07 ni interface dans le snapshot. Pas de test PowerShell/VM/Wazuh ici. Pas de confirmation des règles Wazuh ni de D5. Le patch ne lance pas les simulations d'attaque et ne produit pas de vérité terrain réelle. Ne pas écraser un evidence_log plus récent : fusionner les ajouts. Les PDF du dépôt ne sont pas redistribués.
