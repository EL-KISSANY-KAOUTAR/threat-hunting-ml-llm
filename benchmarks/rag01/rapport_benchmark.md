\# RAG-01 — Benchmark comparatif des modèles LLM



\## 1. Objectif



L'objectif de ce ticket est de sélectionner un modèle de langage adapté au copilote intelligent de Threat Hunting, en évaluant sa capacité à interpréter des alertes de cybersécurité et à proposer des analyses pertinentes.



Cette démarche s'inscrit dans l'adaptation de l'approche de copilote SOC basée sur le Retrieval-Augmented Generation (RAG) étudiée dans le cadre du projet.



\## 2. Environnement expérimental



\- Plateforme : Google Colab

\- GPU : NVIDIA Tesla T4 (15 Gio)

\- Bibliothèque d'inférence : Hugging Face Transformers

\- Quantification : BitsAndBytes NF4, 4 bits

\- Précision de calcul : FP16

\- Modèles évalués : Qwen3 8B et Llama 3.1 8B Instruct

\- Nombre de scénarios : 3

\- Température : génération déterministe (`do\_sample=False`)

\- Longueur maximale : 400 nouveaux tokens



Les deux modèles ont été testés séparément avec des consignes identiques et des alertes synthétiques identiques.



\## 3. Scénarios de test



| Scénario | Description | Technique MITRE attendue |

|---|---|---|

| SOC-01 | Exécution PowerShell encodée depuis Word | T1059.001 |

| SOC-02 | Tentatives répétées d'authentification SSH échouées | T1110 |

| SOC-03 | Reconnaissance de plusieurs ports TCP | T1046 |



Les scénarios utilisent des données synthétiques.



\## 4. Résultats de performance



| Indicateur | Qwen3 8B | Llama 3.1 8B |

|---|---:|---:|

| Temps moyen par alerte | 19,55 s | 18,31 s |

| Débit moyen de génération | 11,87 tokens/s | 17,13 tokens/s |

| Pic VRAM observé | 9,18 Gio | 5,50 Gio |

| Tests exécutés avec succès | 3/3 | 3/3 |



Les mesures correspondent à une seule exécution par scénario. Les différences de mémoire GPU nécessitent une validation supplémentaire dans des sessions propres.



\## 5. Évaluation qualitative



\### Qwen3 8B



Le modèle comprend globalement les trois scénarios et propose des vérifications utiles. Cependant, plusieurs erreurs ont été observées dans les références MITRE ATT\&CK :



\- SOC-01 : utilisation d'identifiants obsolètes ou non justifiés.

\- SOC-02 : identification correcte de T1110, accompagnée d'autres associations incorrectes.

\- SOC-03 : identification de T1046, mais description erronée de cette technique.



\### Llama 3.1 8B Instruct



Le modèle produit des analyses structurées et des recommandations généralement cohérentes.



Toutefois, il présente des erreurs importantes dans l'identification des techniques MITRE :



\- SOC-01 : absence de T1059.001, avec des correspondances non pertinentes.

\- SOC-02 : absence de T1110, malgré une bonne compréhension des échecs SSH.

\- SOC-03 : identification correcte de T1046, mais ajout de références incorrectes.



\## 6. Comparaison et décision



Qwen3 8B a retrouvé la technique MITRE attendue ou sa technique parente dans les trois scénarios, contre un scénario sur trois pour Llama 3.1 8B.



En revanche, Llama a présenté un débit de génération supérieur dans les tests réalisés.



\*\*Qwen3 8B est donc retenu provisoirement comme candidat principal\*\*, car la pertinence des analyses de cybersécurité constitue une priorité du copilote SOC.



Cette décision reste limitée par le faible nombre de scénarios, le caractère synthétique des alertes et l'absence d'évaluation statistique répétée.



\## 7. Perspectives



Les erreurs observées dans les deux modèles justifient l'expérimentation d'un mécanisme RAG utilisant les connaissances officielles MITRE ATT\&CK.



Les prochains tickets permettront :



\- RAG-03 : de transformer les documents MITRE en embeddings et de les indexer dans Qdrant ;

\- RAG-04 : d'intégrer la recherche documentaire à la génération d'analyses SOC ;

\- puis de comparer les résultats du modèle sans RAG et du modèle enrichi par RAG.



\## 8. Conclusion



Le benchmark a permis de tester deux modèles LLM de taille comparable dans un environnement GPU distant.



Qwen3 8B constitue le candidat privilégié pour la suite du projet, tandis que Llama 3.1 8B Instruct reste une référence comparative.



Les résultats mettent en évidence la nécessité d'une vérification documentaire des techniques MITRE ATT\&CK pour réduire les associations incorrectes et améliorer la fiabilité du copilote.

