# RAG-01 : choix du modèle de langage du copilote

**Responsable :** E5 (Chaimaa) · **Relectrice prévue :** E1 (Khadija) · **Mise à jour :** 26/12/2026

Ce document résume les mesures. Le détail du premier benchmark est dans `benchmarks/rag01/rapport_benchmark.md`.

## 1. Comparaison des deux modèles (Google Colab)

Conditions : GPU NVIDIA Tesla T4 (15 Gio), Hugging Face Transformers, quantification NF4 4 bits, 400 nouveaux tokens au maximum, 3 alertes synthétiques, une exécution par alerte.

| Indicateur | Qwen3 8B | Llama 3.1 8B Instruct |
|---|---:|---:|
| Temps moyen par alerte | 19,55 s | 18,31 s |
| Débit moyen | 11,87 tokens/s | 17,13 tokens/s |
| Pic de mémoire **GPU** | 9,18 Gio | 5,50 Gio |
| Technique MITRE attendue ou technique parente citée | 3/3 | 1/3 |

Source : `benchmarks/rag01/comparaison_llm.csv`.

Les deux modèles ont aussi cité des identifiants MITRE incorrects. C'est l'une des raisons de l'ajout du RAG.

## 2. Modèle retenu sur un PC local (Ollama)

| Élément | Poste de E5 | Poste d'intégration (E1) |
|---|---|---|
| Processeur | AMD Ryzen 5 PRO 5650U | À mesurer |
| RAM totale | 15,3 Gio | À mesurer |
| Carte graphique | AMD Radeon intégrée, non utilisée par Ollama | À mesurer |
| Modèle | `qwen3:8b` (ID `500a1f067a9f`, 5,2 GB sur disque) | À mesurer |
| Mémoire du modèle chargé (`ollama ps`) | 5,9 GB, contexte de 4 096 tokens | À mesurer |
| Exécution | 100 % CPU | À mesurer |
| Premier chargement | 24,6 s | À mesurer |

Mesures du poste de E5 : `ollama ps` et `ollama run --verbose`, le 26/12/2026. Une seule mesure.

### Temps par guide sur le poste de E5

| Mesure | Nombre | Moyenne | Minimum | Maximum | Source |
|---|---:|---:|---:|---:|---|
| Analyse sans RAG (RAG-04) | 3 | 110,4 s | 94,2 s | 133,7 s | `benchmarks/rag04/benchmark_rag04.csv` |
| Analyse avec RAG (RAG-04) | 2 | 153,8 s | 138,6 s | 169,1 s | `benchmarks/rag04/benchmark_rag04.csv` |

Une troisième mesure avec RAG vaut 16 204 s. Elle est aberrante et sa cause n'a pas été établie. Elle reste dans le fichier source, mais elle est exclue de la moyenne ci-dessus.

Les temps de RAG-06 et de l'API RAG-09 sont présentés avec ces tickets, car leurs prompts sont différents.

## 3. Décision D4

**Qwen3 8B est retenu**, pour trois raisons :

1. il a mieux identifié les techniques MITRE sur les 3 alertes ;
2. il fonctionne en local, donc les alertes ne sont pas envoyées à un service extérieur ;
3. il tient dans la mémoire du poste de E5.

**Inconvénients acceptés :** il était un peu plus lent que Llama et utilisait plus de mémoire GPU sur Colab.

**État :** choix technique de E5, à confirmer par la relecture.

## 4. Limites

- Trois alertes synthétiques et une seule exécution : ce résultat est un indice, pas une preuve statistique.
- Llama n'a pas été mesuré avec Ollama. La mémoire GPU de Colab et la mémoire d'Ollama ne sont pas comparables : moteur, quantification et matériel sont différents.
- Les temps dépendent fortement de la machine. Ils devront être mesurés de nouveau sur le poste d'intégration.
