\# Threat Hunting — Lab Infrastructure



\## 1. Objectif



Mettre en place un environnement de collecte et de centralisation des événements de sécurité pour le projet Threat Hunting intelligent avec Machine Learning et LLM.



\*\*Responsable :\*\* E1 — Khadija Lakbita  

\*\*Phase :\*\* Sprint 1



\## 2. Architecture du laboratoire



| Composant | Configuration |

|---|---|

| Hyperviseur | VMware Workstation |

| Serveur | Ubuntu 22.04 |

| SIEM | Wazuh 4.14.10 |

| Endpoint | Windows 11 Pro |

| Agent Wazuh | SOC-ENDPOINT |

| Collecteur | Sysmon 15.22 |

| Réseau | NAT |



\## 3. Structure du répertoire



```text

lab/

├── README.md

├── configs/

│   ├── sysmon-config.xml

│   ├── wazuh-agent-sysmon.xml

│   └── wazuh-manager-archives.xml

└── scripts/

&#x20;   ├── export\_baseline.sh

&#x20;   └── validate\_dataset.py

```



\## 4. Configuration



\### 4.1. Sysmon



La configuration `configs/sysmon-config.xml` permet notamment la collecte des événements suivants :



\- Event ID 1 : création de processus.

\- Event ID 3 : connexion réseau.

\- Event ID 11 : création de fichier.

\- Event ID 22 : requête DNS.



Application sur Windows, dans PowerShell administrateur :



```powershell

C:\\Sysmon\\Sysmon64.exe -c C:\\Sysmon\\sysmon-config.xml

```



Le fichier de configuration doit préalablement être copié dans `C:\\Sysmon\\`.



\### 4.2. Wazuh Agent



Intégrer le bloc fourni dans `configs/wazuh-agent-sysmon.xml` au fichier de configuration existant :



```text

C:\\Program Files (x86)\\ossec-agent\\ossec.conf

```



Redémarrer ensuite le service :



```powershell

Restart-Service WazuhSvc

```



\### 4.3. Wazuh Manager



Intégrer les paramètres de `configs/wazuh-manager-archives.xml` dans la section `global` existante du fichier :



```text

/var/ossec/etc/ossec.conf

```



Ne pas remplacer intégralement le fichier de configuration.



```bash

sudo systemctl restart wazuh-manager

```



Les événements archivés sont disponibles dans :



```text

/var/ossec/logs/archives/archives.json

```



Les alertes Wazuh sont disponibles dans :



```text

/var/ossec/logs/alerts/alerts.json

```



\## 5. Extraction du baseline



\### Prérequis



\- Ubuntu avec Wazuh Manager.

\- Bash.

\- jq.

\- Python 3.

\- Autorisations de lecture des archives.

\- Espace disque suffisant.



Depuis le répertoire racine du dépôt :



```bash

bash lab/scripts/export\_baseline.sh \\

&#x20; "$HOME/ThreatHunting-ML/datasets/baseline\_test"

```



Fichiers générés :



\- `baseline\_raw.jsonl`

\- `baseline\_features.csv`



\## 6. Validation du dataset



```bash

python3 lab/scripts/validate\_dataset.py \\

&#x20; "$HOME/ThreatHunting-ML/datasets/baseline\_test/baseline\_features.csv"

```



Le validateur contrôle les 12 colonnes, le nombre de champs par ligne et la présence du label `baseline\_unverified`.



\## 7. Résultats expérimentaux



Tests réalisés le 24 novembre 2026 sur Ubuntu 22.04.



| Indicateur | Baseline historique | Nouvelle extraction |

|---|---:|---:|

| Événements | 2 496 | 16 779 |

| Colonnes | 12 | 12 |

| Lignes invalides | 0 | 0 |

| Validation structurelle | PASSED | PASSED |



\## 8. Intégration avec les contrats de données



Le baseline constitue un résultat préliminaire du laboratoire. Il ne correspond pas au dataset final C3.



Les alertes Wazuh alimentent le contrat C1. Les futures campagnes expérimentales seront documentées conformément au contrat C2.



La construction du dataset C3 relève de E2.



\## 9. Sécurité et limitations



\- Aucun identifiant ou mot de passe ne doit être publié dans le dépôt.

\- Les archives brutes et les datasets réels sont conservés localement.

\- Le label `baseline\_unverified` ne garantit pas que les événements sont bénins.

\- Les dates des campagnes doivent correspondre aux exécutions réelles et être enregistrées en UTC.

\- Le champ `host` du contrat C2 doit correspondre exactement à `agent.name`.

\- La validation structurelle ne constitue pas une validation scientifique des labels.

