# Registre des décisions

**Tenu par :** E3 (Scrum Master). Une décision n'est **validée** que si elle est consignée ici : date, personnes qui l'acceptent et preuve.

**Trois séries de numéros, distinctes pour éviter les confusions :**

| Série | Portée | Où |
|---|---|---|
| `DEC-<domaine>-<NNN>` | décisions de projet et de contrats (ex. `DEC-C4-001`) | fichiers de ce dossier |
| `D1`…`D7` | décisions scientifiques du ML supervisé (identité de A1, sélection de variables, SMOTE, stratification, seuils, `unlabeled`, B sans SMOTE ni CV) | DOC-04, tableau 3.7 |
| `GOV-01` | confirmation du périmètre par le professeur | `D1_perimetre_A1_A2.md`, nom historique, gabarit en attente de preuve |

## Décisions consignées

| Numéro | Objet | Date | Proposée par | Acceptée par | Fichier | État |
|---|---|---|---|---|---|---|
| DEC-C4-001 | Contrat C4 v1.1 : `status = done` après la prédiction ; un seul guide C5 par alerte | 26/11/2026 | E2 | E4, E5 | `D_C4_v1_1_statut_ml.md` | acceptée (fusionnée : PR #13, #14) |
| GOV-01 | Périmètre A1 + A2, format, durée de soutenance, date de remise | — | E3 | professeur | `D1_perimetre_A1_A2.md` | **en attente de la réponse écrite** |

## Décisions collectives encore à prendre

Elles sont préparées par E3, mais **aucune n'est validée** :

| Décision | Objet | Avis déjà exprimé |
|---|---|---|
| D1 | identité de l'article A1 | aucun |
| D2 à D7 | choix non publiés dans A1 (DOC-04, tableau 3.7) | accord de E4 (16/12), avis individuel |
| G1 | intégration du code postérieur au gel du 08/12 | aucun |
| G2 | analyse de sensibilité temporelle de B (extension) | risque signalé par E4 ; biais observé dans les données du 31/12 |
| G3 | usage de NIST et IR par le copilote (RAG-09) | décision technique de E5 |
| G4 | classement reproduction (A) / adaptation (B) / extensions | accord de E4 (16/12), avis individuel |
| G5 | clôture sans campagne V : palier appliqué et accord du professeur | aucun |
| — | règle `route_to_copilot = (rf_label != benign)`, marquée « à confirmer en équipe » dans `ml/worker.py` | aucun |
