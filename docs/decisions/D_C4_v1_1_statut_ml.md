# DEC-C4-001 — Décision : contrat C4 v1.1 (statut du ML) et un seul guide C5 par alerte

**Date :** 26/11/2026 · **Proposée par :** E2 (Sara) · **Acceptée par :** E4 (Kawtar), E5 (Chaimae) · **Numéro :** DEC-C4-001 (attribué par E3 le 31/12/2026, registre `docs/decisions/README.md`)

## Contexte

Le service ML (E4) écrivait `status = pending` après la prédiction, alors que le copilote (E5) ne génère un guide que si `status = done`. Le contrat C4 v1 ne définissait pas le sens de `pending`, et les deux lectures étaient acceptées par le validateur. Résultat : aucune alerte réelle ne pouvait atteindre le copilote, ce qui bloquait le point d'intégration 1 (INT-02).

## Décision

1. **C4 v1.1** : `status` décrit uniquement l'état du traitement ML.
   - `pending` : pas encore traitée par le ML ; `rf_label` et `rf_proba` à `null` ; `route_to_copilot = false`.
   - `done` : prédiction terminée ; `rf_label` et `rf_proba` remplis.
   - `error` : échec du ML ; `error_msg` obligatoire ; `route_to_copilot = false`.
2. **`route_to_copilot`** porte seul la décision d'envoyer l'alerte au copilote. Une alerte non routée est `done` avec `route_to_copilot = false`.
3. **C5 v1.1** (proposition E4) : un seul guide par alerte. Dans `copilot-responses`, l'identifiant du document est `alert_id`, écrit en `op_type=create` ; une alerte déjà traitée ne reçoit pas de second guide. C4 n'est pas modifié par le copilote.

## Conséquences

- **E4** : `ml/worker.py` écrit `done` après la prédiction et `error` en cas d'échec (modification prête, à pousser après la fusion de C4 v1.1).
- **E5** : le copilote lit `status = done` et `route_to_copilot = true` ; écriture C5 en `create` sur `alert_id`.
- **Backlog** : le texte d'INT-01 (« status=pending ») et d'INT-06 (« C5 écrit → status=done ») est à mettre à jour.
- **Validateur** : `tools/validate.py` refuse désormais un C4 incohérent et deux C5 pour la même alerte ; 10 tests.

## Alternatives écartées

- Garder `pending` = « en attente du copilote » : mélange deux informations dans un seul champ et laisse sans réponse le statut des alertes non routées.
- Faire passer C4 à `done` après l'écriture du C5 : obligerait le copilote à modifier les documents du service ML.
