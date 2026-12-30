# TEST-01 : liste de contrôle de bout en bout

Autrice : Khadija (E1). Relecture : Chaimae (E5), en attente.
Prérequis : les deux VM allumées, services Wazuh actifs, agent SOC-ENDPOINT actif.
Pour T4 et T5 : interface disponible, Qdrant et Ollama démarrés.

| Cas | Action | Résultat attendu | Si échec | Résultat obtenu | Preuve |
|---|---|---|---|---|---|
| T1 | Exécuter la commande PowerShell encodée de test (S03) | Alerte 92057 avec la ligne de commande, en 2 min au plus | Bloquant | À exécuter | |
| T2 | Faire 10 tentatives SSH avec un utilisateur inexistant | Alerte 5712 en 2 min au plus | Bloquant | À exécuter | |
| T3 | Lancer le service ML sur les alertes | Verdict ajouté, alerte d'origine inchangée | Bloquant | À exécuter | |
| T4 | Demander le guide pour une alerte dans l'interface | Guide avec technique MITRE et sources vérifiables | Bloquant | À exécuter | |
| T5 | Arrêter Ollama puis demander un guide | Message d'erreur clair, liste des alertes toujours utilisable | Non bloquant (proposé) | À exécuter | |
| T6 | Donner au service une alerte sans champ obligatoire | Rejet signalé, les autres alertes sont traitées | Non bloquant (proposé) | À exécuter | |

## Observations déjà disponibles (campagnes, pas un essai de bout en bout)
- Alerte 92057 observée le 25/12/2026 pendant S03.
- Alerte 5712 observée le 25/12/2026 pendant S06.
