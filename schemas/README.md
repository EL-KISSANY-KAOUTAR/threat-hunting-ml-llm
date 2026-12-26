# Contrats de données C1 à C5 (DATA-01)

**Responsable :** E2 (Sara) · **Relectrices :** E4 (C4), E5 (C5) · **Version :** v1.1 · **Date :** 26/11/2026 (v1 : 21/11/2026)

Un contrat décrit **exactement** les champs qu'un membre produit et qu'un autre peut lire : leurs noms, leurs types, ceux qui sont obligatoires ou facultatifs. Chaque contrat est un fichier **JSON Schema** (norme 2020-12), vérifiable automatiquement avec `tools/validate.py`.

Les contrats C1 à C5 ont été construits à partir de **vraies alertes** du labo (Wazuh 4.14.10, agent `SOC-ENDPOINT` + serveur `ubuntu2204`, 21/11/2026) : les 13 alertes réelles récupérées passent toutes le contrat C1.

## Vue d'ensemble

```
Wazuh ──C1──► build_dataset.py (E2) ──C3──► ML (E3, E4)
  │                    ▲
  │          C2 (E1) ──┘  vérité terrain
  │
  └──C1──► service ML (E4) ──C4──► service copilote (E4/E5) ──C5──► interface (E2)
                                 └────────────C4──────────────────────────┘
```

| Contrat | Fichier | Producteur → consommateur | Où se trouvent les données |
|---|---|---|---|
| **C1** Alerte brute | `C1_alert_raw_v1.schema.json` | Wazuh → tout le monde | Index `wazuh-alerts-4.x-*` (champ `_source`) ou `alerts.json` |
| **C2** Vérité terrain | `C2_ground_truth_v1.schema.json` | E1 (+ générateur E4) → E2 | `data/ground_truth.csv` |
| **C3** Jeu de données | `C3_dataset_row_v1.schema.json` | E2 → E3, E4 | `data/dataset_v1.parquet` (+ SHA-256) |
| **C4** Verdict ML | `C4_ml_alert_v1.schema.json` | Service ML (E4) → copilote, interface | Index `ml-alerts` |
| **C5** Réponse du copilote | `C5_copilot_response_v1.schema.json` | Copilote (E5/E4) → interface | Index `copilot-responses` |

**Clé commune :** l'identifiant d'alerte Wazuh (`C1.id`, par exemple `1795287085.843106`), repris dans `alert_id` en C3, C4 et C5. Il permet de toujours remonter à la preuve originale.

## Règles communes (constatées sur les vraies données)

1. **Toutes les heures sont en UTC.** Wazuh écrit `2026-11-21T18:51:25.824+0000` (et non `...Z`). Exemple réel : un `whoami` tapé à 20:27 heure de Paris est enregistré à 19:27 UTC. La vérité terrain (C2) **refuse** les heures locales comme `+01:00`.
2. **La machine s'identifie par `agent.name`** (`SOC-ENDPOINT`, `ubuntu2204`), **jamais** par le nom Windows `data.win.system.computer` (`WIN11-AGENT`). La colonne `host` de C2 doit contenir `agent.name`.
3. **`rule.mitre` est facultatif.** Sur 10 alertes Windows réelles, 5 n'en ont pas. Et une technique MITRE n'est pas une preuve d'attaque : une connexion normale reçoit `T1078`, et le nettoyage automatique de OneDrive a déclenché « Suspicious Windows cmd shell execution » (`T1087`, `T1059.003`).
4. **Certains nombres sont du texte** : `rule.id` (`"60106"`) et `data.win.system.eventID` (`"4624"`). En revanche, `rule.level` est un entier.
5. **Wazuh double les barres obliques** dans les chemins Windows (`C:\\Windows\\System32\\...`). Il faut les normaliser avant de s'en servir comme caractéristique ML (à faire dans `build_dataset.py`).
6. **Les champs supplémentaires sont tolérés en C1** (Wazuh ajoute `pci_dss`, `gdpr`, `firedtimes`...), mais **interdits en C3**, pour que le jeu de données reste maîtrisé.

## Détail par contrat

### C1 — Alerte brute
Obligatoires : `id`, `timestamp`, `agent.id`, `agent.name`, `manager.name`, `rule.id`, `rule.level` (0–16), `rule.description`, `rule.groups`, `decoder.name`, `location`.
Facultatifs, mais décrits : `rule.mitre.id/tactic/technique`, `full_log` (Linux), `data.win.system.*` et `data.win.eventdata.*` (Windows / Sysmon : `commandLine`, `image`, `parentImage`, `user`...).

### C2 — Vérité terrain (CSV)
Colonnes : `run_id` (R-001), `campaign` (1, 2, 3 ; 99 = validation), `scenario_id` (S03 attaque, B01 activité normale), `mitre_id` (vide si benign, obligatoire si attack), `host`, `start_utc`, `end_utc`, `kind` (attack/benign), `operator`, `notes`.
Contrôles en plus du schéma : `end_utc` postérieur à `start_utc`, `run_id` unique.

### C3 — Jeu de données (une ligne par alerte)
`alert_id`, `timestamp`, `agent_name`, `rule_id`, `rule_level`, `rule_description`, `rule_groups`, `mitre_ids`, `event_id`, `command_line`, `image`, `parent_image`, `user`, `run_id`, `campaign`, `label_gt`, `a1_class`, `split`.
- `label_gt` : `attack` / `benign` si l'alerte tombe dans la fenêtre d'une exécution C2 (même `host`, entre `start_utc` et `end_utc`) ; sinon `unlabeled`, exclue de l'entraînement supervisé.
- `a1_class` : `low` (niveau 0–6), `medium` (7–11), `high` (12 et plus). Ces seuils correspondent aux catégories du tableau de bord Wazuh (Low 0–6, Medium 7–11, High 12–14, Critical 15+), High et Critical étant regroupés. **Ne jamais l'utiliser comme caractéristique** (fuite de données).
- En CSV, les listes s'écrivent séparées par `;`, et une cellule vide vaut `null`.

### C4 — Verdict ML (v1.1)
`alert_id`, `alert_timestamp`, `agent_name`, `model_version`, `rf_label`, `rf_proba`, `dbscan_cluster` (-1 = bruit), `dbscan_noise`, `route_to_copilot`, `status`, `error_msg`, `created_at`.

`status` décrit **uniquement l'état du traitement ML** ; `route_to_copilot` décide si le copilote génère un guide :

| `status` | Signification | `rf_label` / `rf_proba` | `route_to_copilot` | `error_msg` |
|---|---|---|---|---|
| `pending` | Pas encore traitée par le ML | `null` | `false` | `null` |
| `done` | Prédiction terminée | remplis | `true` ou `false` | `null` |
| `error` | Échec du traitement ML | `null` | `false` | obligatoire |

Une alerte non routée vers le copilote est donc `done` avec `route_to_copilot = false`. Le copilote ne traite que `status = done` **et** `route_to_copilot = true`. Un seul document par `alert_id` dans `ml-alerts`. **Aucun score composite** RF + DBSCAN n'est défini.

### C5 — Réponse du copilote
`alert_id`, `status` (done/error), `guide`, `sources[]` (`ref` S1/S2..., `collection` mitre/nist/ir, `chunk_id`, `title`, `url`), `citation_check` (`passed`, `n_citations`, `invalid_citations`), `llm_model`, `prompt_version`, `latency_s`, `error_msg`, `created_at`.
Un seul C5 par alerte : dans `copilot-responses`, l'identifiant du document est `alert_id`, écrit en `op_type=create` (une alerte déjà traitée ne reçoit pas de second guide).
Contrôles en plus du schéma : chaque citation `[S1]` du guide doit correspondre à une source fournie ; pas deux C5 pour le même `alert_id`.
**À valider par E5 :** la forme de `citation_check` et de `ref` est une proposition.

## Vérifier un fichier

```bash
pip install -r requirements.txt
python tools/validate.py C1 fixtures/c1_alerts/*.json
python tools/validate.py C2 data/ground_truth.csv
python tools/validate.py C4 mon_fichier.jsonl
python -m pytest tests/ -v
```
Formats acceptés : `.json` (un document, une liste, ou une réponse brute de l'indexeur), `.jsonl`, `.csv`, `.parquet`. Le code de sortie vaut 0 si tout est valide et 1 sinon : on peut donc l'utiliser dans un test automatique.

## Fixtures

| Fichier | Contenu | Résultat attendu |
|---|---|---|
| `c1_alerts/01_linux_pam_session_opened.json` | Réelle : session `sudo` sur le serveur (avec MITRE T1078) | ✅ valide |
| `c1_alerts/02_win_logon_success_4624.json` | Réelle : connexion Windows réussie (T1078, activité normale) | ✅ valide |
| `c1_alerts/03_win_sysmon_eid1_cmd_onedrive.json` | Réelle : Sysmon Event ID 1 ; nettoyage automatique de OneDrive signalé « suspicious » (**faux positif**) | ✅ valide |
| `c1_alerts/04_win_system_error_no_mitre.json` | Réelle : erreur système Windows, **sans MITRE** | ✅ valide |
| `c1_alerts/05_synthetic_powershell_encoded_high.json` | **Synthétique** (marquée `[FIXTURE SYNTHETIQUE]`) : PowerShell encodé, niveau 12, T1059.001. La commande encodée est inoffensive : `Write-Host 'fixture'` | ✅ valide |
| `c1_alerts/invalid/06_invalid_missing_level_bad_timestamp.json` | Niveau absent, heure au mauvais format, identifiant invalide | ❌ rejetée |
| `c2_ground_truth_example.csv` | 3 exécutions **fictives** : attaque Windows, force brute SSH, activité normale | ✅ valide |
| `invalid/c2_ground_truth_invalid.csv` | Heure locale, technique manquante, fin avant le début | ❌ rejetée |
| `c3_dataset_example.csv` | 3 lignes : 1 attaque (synthétique) + 2 alertes réelles `unlabeled` | ✅ valide |
| `c4_ml_alert_examples.jsonl` | Verdicts **fictifs** `done`, `pending`, `error` | ✅ valides |
| `c5_copilot_response_examples.jsonl` | Réponses **fictives** `done` (guide cité) et `error` (délai dépassé) | ✅ valides |
| `invalid/c4_invalid_v1_1.jsonl` | `pending` avec un verdict, `done` sans verdict, `error` routée vers le copilote | ❌ rejetées (v1.1) |
| `invalid/c5_duplicate_alert_id.jsonl` | Deux guides pour la même alerte | ❌ rejetés (v1.1) |

⚠️ Les verdicts, guides et exécutions des fixtures sont **fictifs**. Ils servent à tester le code, jamais à produire des résultats.

## Historique des versions

| Version | Date | Changement | Validé par |
|---|---|---|---|
| v1 | 21/11/2026 | Contrats C1 à C5, fixtures, validateur, 8 tests | E4 (PR #1) |
| v1.1 | 26/11/2026 | **C4** : `status` = état du ML seulement (`pending` / `done` / `error`), règles verdict/routage associées. **C5** : un seul guide par `alert_id` (identifiant du document dans `copilot-responses`). Validateur : doublons C5 détectés. 10 tests. | E4 (Kawtar), E5 (Chaimae) |

## Changer un contrat

1. Modifier le schéma et **augmenter la version** (`_v2`), en gardant l'ancien tant que quelqu'un l'utilise.
2. Ouvrir une pull request relue par **chaque consommateur** du contrat.
3. Mettre à jour les fixtures, puis vérifier que `pytest` passe.
4. Noter la décision dans `docs/decisions/`.

## Points à confirmer avec l'équipe

- **E1 (Khadija) :** le format de C2, en particulier les heures UTC, `host = agent.name`, les identifiants `S..` / `B..`, et la campagne de validation numérotée 99.
- **E3 (Fatima Ezzahra) :** les seuils de `a1_class` et la valeur `unlabeled` pour les alertes hors fenêtre.
- **E4 (Kawtar) :** les champs et les règles de `status` de C4.
- **E5 (Chaimae) :** la forme de `sources` et de `citation_check` dans C5.
- **Équipe :** l'activité normale et les attaques tournent sur la même machine au même moment pendant les campagnes. Le rapprochement par `host` et par fenêtre de temps peut alors mal étiqueter une alerte. Piste : faire tourner le générateur normal sous un compte dédié et l'utiliser dans le rapprochement.
