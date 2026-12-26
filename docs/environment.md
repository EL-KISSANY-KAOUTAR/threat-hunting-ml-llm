# Environnement de travail

Livrable E3 du Sprint 1 (lié à GOV-03 : inventaire du matériel, du réseau et des disponibilités).
Les valeurs marquées **À confirmer** n'ont pas été vérifiées : elles doivent être complétées par la personne concernée, sans estimation.

## 1. Environnement Python du projet (commun)

| Élément | Valeur | Source |
|---|---|---|
| Python | 3.12.10 (64 bits) | Version utilisée et testée par E3 ; aucune version n'est encore imposée par le dépôt (pas de `pyproject.toml`) |
| Environnement | `.venv` à la racine du dépôt, créé sans les paquets globaux (`include-system-site-packages = false`) | `.venv` est ignoré par Git |
| Dépendances | `requirements.txt` | Versions exactes pour le ML (scikit-learn 1.9.1, pandas 3.1.1, numpy 2.5.5, scipy 1.18.1, joblib 1.6.0) |

Recréer l'environnement (Windows, depuis la racine du dépôt) :

```bash
py -3.12 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m pytest -v
```

Il faut appeler le Python de `.venv` par son chemin, pour éviter de lancer le Python global ou celui de MSYS2.

## 2. Poste de E3 (Fatima Ezzahra) — vérifié le 23/11/2026

| Élément | Valeur relevée |
|---|---|
| Système | Microsoft Windows 11 Pro 10.0.26200 (64 bits) |
| Processeur | Intel Core i7-8650U @ 1,90 GHz, 4 cœurs / 8 fils |
| Mémoire | 31,8 Go |
| Disque C: | 297 Go libres sur 476 Go |
| Virtualisation | Hyperviseur Windows actif (`HypervisorPresent = True`). Compatibilité avec VirtualBox/VMware : **À confirmer** si une VM doit tourner sur ce poste |
| Python | 3.12.10, `C:\Users\elbou\AppData\Local\Programs\Python\Python312\python.exe` |
| pip dans `.venv` | 25.0.1 |
| Terminal | MSYS2 UCRT64 (Bash) |
| Éditeur | VS Code 1.146.0 |
| Git | 2.56.0.windows.2 (`core.autocrlf = true`) |
| GitHub CLI | gh 2.103.3 ; connexion : **À confirmer** (non connecté lors de la vérification du 23/11) |
| Dépôt | dans un dossier synchronisé par OneDrive. Exclure `.venv/` de la synchronisation si elle ralentit le poste |
| Tests | `.venv/Scripts/python.exe -m pytest -v` : 43 tests passés le 23/11/2026 |

## 3. Équipe et machines (GOV-03)

| Membre | Rôle de la machine | Mémoire / virtualisation | Système | Disponibilité hebdomadaire |
|---|---|---|---|---|
| E1 Khadija | Laboratoire (VM SIEM Wazuh, VM victime Windows) | À confirmer | À confirmer | À confirmer (hypothèse du planning : 20 h) |
| E2 Sara | Pipeline Elasticsearch / Logstash, jeu de données | À confirmer | À confirmer | À confirmer (hypothèse : 20 h) |
| E3 Fatima Ezzahra | ML supervisé (section 2) | 31,8 Go ; hyperviseur Windows actif | Windows 11 Pro | À confirmer (hypothèse : 20 h) |
| E4 Kawtar | Service ML, dépôt | À confirmer | À confirmer | À confirmer (hypothèse : 20 h) |
| E5 Chaimae | Copilote RAG / LLM local | À confirmer | À confirmer | À confirmer (hypothèse : 20 h) |

| Point | Valeur |
|---|---|
| Hôte de la VM SIEM choisi | À confirmer |
| Communication réseau entre les PC | À confirmer (repli prévu par le planning : partage de connexion) |
| Versions communes (Wazuh 4.14.10 constaté par E2 dans `schemas/README.md`) | Elasticsearch, Logstash, Qdrant, LLM : À confirmer |
| Synchronisation horaire (NTP) des VM | À confirmer (prévue par LAB-01) |

Aucune adresse IP, aucun mot de passe ni aucun jeton ne doit être écrit dans ce fichier.
