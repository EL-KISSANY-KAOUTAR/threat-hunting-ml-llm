

\# Qdrant — Environnement RAG du projet Threat Hunting



\## Objectif



Ce guide explique comment démarrer Qdrant avec Docker

et préparer la base vectorielle MITRE ATT\&CK.



\## Prérequis



\- Docker Desktop installé et démarré

\- Python et les dépendances RAG installés

\- Code des tickets RAG-02 et RAG-03 disponible



\## 1. Démarrer Qdrant



Depuis la racine du dépôt :



docker compose -f docker-compose.qdrant.yml up -d



\## 2. Vérifier le serveur



curl http://127.0.0.1:6333/collections



\## 3. Indexer MITRE ATT\&CK



Lorsque le code RAG-03 est disponible :



python copilot/index\_mitre.py



Le script utilise BAAI/bge-small-en-v1.5

pour créer les embeddings.



\## 4. Vérifier la collection



curl http://127.0.0.1:6333/collections/mitre\_bge\_small\_v15



Résultat attendu pour notre corpus :

943 vecteurs, si la même version des documents,

les mêmes paramètres de découpage et le même

modèle d'embeddings sont utilisés.



\## 5. Arrêter Qdrant



docker compose -f docker-compose.qdrant.yml down



Ne pas utiliser `down -v` si vous souhaitez

conserver les données indexées.



\## Remarques



\- Qdrant est accessible uniquement depuis le PC local.

\- Le volume Docker conserve les données entre les démarrages.

\- Le volume Docker n'est pas publié sur GitHub.

\- Les embeddings doivent être reconstruits sur chaque machine.

\- Qwen3 et Ollama ne sont pas nécessaires pour démarrer Qdrant.



