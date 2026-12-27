# Copilote SOC (RAG, E5)

Le copilote reçoit une alerte Wazuh (C1) et le verdict ML (C4), cherche trois
passages MITRE ATT&CK, puis demande à Qwen3 un guide d'investigation cité (C5).
Tout fonctionne en local.

```text
C1 + C4 -> contrôle du routage -> extraction (Qwen3) -> recherche MITRE (BGE + Qdrant)
        -> guide (Qwen3) -> contrôles automatiques -> C5 "done" ou "error"
```

## Installation

Versions utilisées par E5 : Windows, Python 3.11, Qdrant 1.20.2, Ollama avec
`qwen3:8b`, MITRE ATT&CK Enterprise 20.1. L'installation sur une autre machine
n'a pas encore été vérifiée.

```powershell
py -3.11 -m venv copilot\.venv
copilot\.venv\Scripts\python.exe -m pip install -r copilot\requirements.txt
docker compose -f docker-compose.qdrant.yml up -d
ollama pull qwen3:8b
copilot\.venv\Scripts\python.exe copilot\index_mitre.py
```

`index_mitre.py` télécharge BGE au premier lancement (Internet nécessaire), puis
crée la collection `mitre_bge_small_v15`. Résultat attendu : 943 points.
Ensuite, l'API charge BGE depuis le cache local, sans Internet.

Vérifier l'installation, sans rien modifier :

```powershell
copilot\.venv\Scripts\python.exe copilot\check_setup.py
```

## Utilisation

Interface prévue pour le worker INT-06 :

```python
import sys
sys.path.insert(0, "copilot")

from api import generate_guide

c5 = generate_guide(alerte_c1, resultat_c4, embedding_model=None, timeout=120)
```

| Situation | Résultat |
|---|---|
| Guide accepté par les contrôles | C5 `status = "done"` |
| Panne, délai dépassé ou guide refusé | C5 `status = "error"` et `error_msg` |
| C4 invalide, ou identifiants C1/C4 différents | exception `InvalidInputError` |
| C4 non terminé ou non routé vers le copilote | exception `RoutingError` |

Le worker doit intercepter ces deux exceptions. Il reste responsable du stockage
et de la déduplication dans `copilot-responses`. Pour traiter plusieurs alertes,
charger BGE une seule fois et le passer dans `embedding_model`.

Essai sur les alertes d'exemple (sans `--c4`, le verdict ML est **simulé**) :

```powershell
copilot\.venv\Scripts\python.exe copilot\run_c5_cases.py --only 06 --timeout 600 --out results\copilot\essai
```

`--prompt guide_v2` essaie le nouveau prompt. `guide_v1` reste la version par
défaut tant que la comparaison n'est pas faite. Pour résumer une campagne :

```powershell
copilot\.venv\Scripts\python.exe eval\eval_copilot.py results\copilot\essai
```

## Tests

```powershell
copilot\.venv\Scripts\python.exe -m pytest tests\test_rag09_pipeline.py tests\test_rag09_api.py tests\test_contracts.py -q
```

Ollama, Qdrant et BGE y sont simulés : ces tests vérifient le code, pas la qualité
des guides.

## Contrôles automatiques

Un guide est refusé si une section manque, si une référence n'existe pas, si un
identifiant MITRE est absent des sources, ou si le contexte de 4 096 tokens est
dépassé.

## Limites

- Les contrôles vérifient que les sources existent, pas qu'elles soutiennent
  chaque phrase. Une relecture humaine reste indispensable.
- Les techniques données par Wazuh sont prioritaires dans la recherche : le
  copilote explique une alerte, il ne découvre pas la technique seul.
- BGE est un modèle anglais, alors que les guides sont en français.
- Une commande PowerShell encodée est décodée en texte, jamais exécutée.
- Sur le PC de E5 (Ryzen 5 PRO 5650U, sans GPU utilisé), un guide demande plusieurs
  minutes. L'objectif de 120 s doit être mesuré sur la machine finale.

Rapports détaillés : `rapport_RAG03.md`, `rapport_RAG04.md`, `rapport_RAG06.md`.
