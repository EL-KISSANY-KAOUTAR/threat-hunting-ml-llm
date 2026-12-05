\# RAG-04 — Développement et évaluation du copilote SOC



\## 1. Objectif



L'objectif de RAG-04 est de développer un premier copilote SOC basé sur une architecture Retrieval-Augmented Generation (RAG), inspirée de l'approche SERC.



Le système analyse des alertes de cybersécurité, récupère des documents MITRE ATT\&CK pertinents et génère un rapport d'investigation contextualisé.



\## 2. Architecture réalisée



Le pipeline suit les étapes suivantes :



1\. Réception d'une alerte SOC synthétique.

2\. Transformation des observations de sécurité en embeddings avec BGE-small-en-v1.5.

3\. Recherche vectorielle dans Qdrant.

4\. Récupération des passages MITRE ATT\&CK.

5\. Construction du contexte documentaire.

6\. Génération d'une analyse en français avec Qwen3-8B, exécuté localement via Ollama.



La collection Qdrant `mitre\_bge\_small\_v15` contient 943 passages issus de 706 documents MITRE ATT\&CK.



\## 3. Technologies



| Composant | Technologie |

|---|---|

| Langage | Python |

| LLM | Qwen3-8B |

| Moteur d'inférence | Ollama |

| Modèle d'embeddings | BAAI/bge-small-en-v1.5 |

| Base vectorielle | Qdrant |

| Base documentaire | MITRE ATT\&CK Enterprise v20.1 |

| Communication | API REST HTTP |



\## 4. Validation fonctionnelle



Un premier scénario PowerShell a permis de confirmer le fonctionnement du pipeline complet.



Le copilote a généré un rapport comprenant un résumé de l'alerte, des indicateurs suspects, des techniques MITRE, des vérifications recommandées et une conclusion.



Certaines limites ont été observées : attribution de techniques insuffisamment justifiées et reformulation parfois excessive de la gravité.



\## 5. Benchmark avec et sans RAG



Trois scénarios synthétiques ont été utilisés : PowerShell suspect, tentatives SSH échouées et scan de ports TCP.



Le même modèle Qwen3-8B a été exécuté avec les mêmes paramètres de génération dans deux configurations :



\- Sans RAG : analyse directe de l'alerte.

\- Avec RAG : analyse enrichie par les documents MITRE récupérés depuis Qdrant.



\### Résultats observés



| Scénario | Technique attendue | Sans RAG | Avec RAG |

|---|---|---|---|

| SOC-01 — PowerShell | T1059.001 | Identifiant exact absent | Identifiant exact présent |

| SOC-02 — SSH | T1110.001 | Identifiant exact absent | Identifiant exact présent |

| SOC-03 — Scan réseau | T1046 | Identifiant absent | Identifiant absent |



Le taux de présence de l'identifiant exact attendu est de 0/3 sans RAG et de 2/3 avec RAG.



Cet indicateur mesure la mention d'un identifiant, sans garantir la pertinence de toutes les techniques citées.



\### Limites de mesure



Le benchmark repose sur trois scénarios synthétiques et une seule exécution par configuration.



Une durée anormale de 16 204,22 secondes a été enregistrée pour SOC-01 avec RAG. Cette mesure doit être investiguée et ne doit pas être considérée comme représentative de la latence habituelle.



\## 6. Analyse de l'échec SOC-03



Le scénario SOC-03 décrit 35 ports TCP différents contactés en 20 secondes.



La technique attendue est T1046 — Network Service Discovery.



La recherche initiale n'a pas retrouvé T1046 parmi les quatre premières techniques transmises au LLM.



Une nouvelle formulation de requête a également échoué à retrouver T1046 dans le Top 4.



Lors d'une recherche élargie aux 100 premiers passages, T1046 a été retrouvée au rang 22, avec un score de similarité de 0,5652.



Ce résultat montre que le document est présent dans le corpus, mais qu'il est insuffisamment bien classé pour être inclus dans le contexte documentaire transmis au LLM.



\## 7. Adaptations par rapport à l'article SERC



Notre prototype reprend le principe d'un copilote SOC combinant récupération documentaire et génération de réponses.



Les principales adaptations sont l'utilisation de Qwen3-8B en local via Ollama et le remplacement d'un modèle d'embeddings plus volumineux par BGE-small.



À ce stade, le prototype utilise principalement MITRE ATT\&CK. L'intégration d'autres référentiels et de guides de réponse à incident constitue une amélioration envisagée.



La recherche hybride et le reranking restent des pistes expérimentales non intégrées à cette première version.



\## 8. Limites et prochaines étapes



Les principales limites sont :



\- L'utilisation d'alertes synthétiques plutôt que d'un flux Wazuh réel.

\- L'évaluation sur seulement trois scénarios.

\- L'absence d'évaluation par rapport à des guides de réponse de référence.

\- La dépendance de la qualité des réponses au classement des documents récupérés.

\- L'intégration aux contrats JSON communs du projet encore à réaliser.



Les prochaines étapes consisteront à adapter les entrées et sorties aux contrats JSON définis par l'équipe, à tester le copilote avec des alertes enrichies par le modèle ML et à élargir l'évaluation.



\## 9. Conclusion



RAG-04 a permis de réaliser un premier prototype fonctionnel du copilote SOC.



Les résultats exploratoires montrent que la récupération documentaire peut améliorer l'identification précise de certaines techniques MITRE, sans garantir l'exactitude de toutes les réponses.



L'échec du scénario SOC-03 met en évidence l'importance de la qualité de la recherche documentaire et constitue une piste d'amélioration pour les prochains sprints.


## 10. Validation complémentaire sur une alerte Wazuh réelle

Un test manuel du moteur RAG a été réalisé sur une alerte SSH réelle provenant du laboratoire Wazuh de l'équipe.

L'alerte correspond à la règle Wazuh 5712 (niveau 10), décrivant des tentatives d'accès SSH par force brute avec un utilisateur inexistant.

Le moteur RAG a extrait les observations, interrogé Qdrant et généré un guide d'investigation avec Qwen3-8B.

Résultats :
- Documents MITRE récupérés : 4.
- Citations présentes dans le guide : 5.
- Références de citation invalides : 0.
- Vérification automatique des citations : réussie.

Limites constatées :
- La technique T1110 (Brute Force) n'a pas été retrouvée parmi les quatre premières sources.
- Certaines recommandations, notamment concernant la base SAM Windows, ne sont pas adaptées à l'alerte SSH Linux.
- La vérification des citations ne garantit pas la pertinence des techniques proposées.

Le modèle ML expérimental a classé l'alerte comme benign, avec route_to_copilot=false. Le guide a donc été produit dans un test manuel du RAG, sans modifier le verdict ML ni contourner le contrat de routage automatique C4 vers C5.

Ce test confirme la faisabilité de l'analyse RAG sur des données Wazuh réelles, mais ne constitue pas une validation complète de la pertinence du guide ou de l'intégration automatique.

