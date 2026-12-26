\# RAG-03 — Embeddings et indexation MITRE ATT\&CK dans Qdrant



\## 1. Objectif



L'objectif du ticket RAG-03 est de construire un moteur de recherche sémantique permettant de retrouver les techniques MITRE ATT\&CK pertinentes à partir de descriptions d'événements de cybersécurité.



Ce moteur constitue la couche de récupération documentaire du futur copilote SOC basé sur RAG.



\## 2. Architecture technique



Le pipeline réalisé suit les étapes suivantes :



1\. Lecture du corpus MITRE ATT\&CK Enterprise préparé dans RAG-02.

2\. Découpage des documents en passages textuels (\*chunking\*).

3\. Génération des embeddings avec `BAAI/bge-small-en-v1.5`.

4\. Stockage des vecteurs et de leurs métadonnées dans Qdrant.

5\. Recherche sémantique par similarité cosinus.

6\. Suppression des doublons par identifiant de technique MITRE.



\## 3. Configuration



| Paramètre | Valeur |

|---|---|

| Corpus | MITRE ATT\&CK Enterprise v20.1 |

| Documents | 706 |

| Passages indexés | 943 |

| Modèle | BAAI/bge-small-en-v1.5 |

| Dimensions des embeddings | 384 |

| Taille maximale des passages | 220 unités séparées par des espaces |

| Chevauchement | 35 unités |

| Base vectorielle | Qdrant |

| Collection | `mitre\_bge\_small\_v15` |

| Mesure de similarité | Cosinus |

| Environnement | Windows, Python, Docker, CPU |



Les métadonnées enregistrées comprennent notamment l'identifiant MITRE, le nom de la technique, le passage textuel et l'URL officielle de référence.



\## 4. Tests de recherche sémantique



Cinq requêtes synthétiques représentatives de scénarios SOC ont été utilisées.



| Scénario | Technique attendue | Rang obtenu |

|---|---|---|

| Exécution PowerShell suspecte | T1059.001 | 3 |

| Tentatives répétées d'authentification SSH | T1110.001 | 1 |

| Scan de ports TCP | T1046 | 2 |

| Extraction d'identifiants depuis LSASS | T1003.001 | 1 |

| Création d'un compte local pour la persistance | T1136.001 | 1 |



\### Résultats



\- Hit@5 : 5/5, soit 100 %.

\- Hit@1 : 3/5, soit 60 %.



Ces mesures correspondent uniquement aux cinq requêtes de validation. Elles ne représentent pas une performance généralisable à l'ensemble des événements SOC.



\## 5. Analyse critique



Le système retrouve les cinq techniques attendues dans les cinq premiers résultats.



Cependant, certaines techniques pertinentes ne sont pas classées premières. Par exemple, T1059.001 apparaît en troisième position pour PowerShell, tandis que T1046 arrive en deuxième position pour la reconnaissance réseau.



Le classement repose sur la similarité sémantique et ne constitue pas une preuve que la technique a réellement été employée lors d'un incident.



Le corpus contient également plusieurs passages par technique. Une déduplication par identifiant MITRE a été ajoutée à la recherche pour présenter des résultats distincts.



\## 6. Limites et améliorations



Les limites identifiées sont :



\- Un jeu de validation limité à cinq scénarios synthétiques.

\- Une dépendance à la formulation des requêtes.

\- L'absence de mécanisme de réordonnancement (\*reranking\*).

\- L'absence d'évaluation sur des alertes SOC réelles annotées.

\- Un découpage basé sur les espaces, qui ne correspond pas exactement à la tokenisation du modèle d'embeddings.



Les améliorations possibles comprennent l'ajout de requêtes réelles anonymisées, l'évaluation MRR@5 et l'utilisation d'un mécanisme de reranking.



\## 7. Conclusion



Le ticket RAG-03 a permis de mettre en place un moteur de récupération documentaire fondé sur MITRE ATT\&CK.



Les 706 documents ont été transformés en 943 passages vectorisés et indexés dans Qdrant. Les cinq tests exploratoires montrent que les techniques attendues peuvent être retrouvées dans les cinq premiers résultats.



Cette couche de recherche servira de base au ticket RAG-04, qui intégrera un LLM afin de générer des analyses SOC contextualisées et accompagnées de références MITRE ATT\&CK.

