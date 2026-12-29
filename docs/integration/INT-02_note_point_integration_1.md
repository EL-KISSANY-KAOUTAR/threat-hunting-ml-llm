# INT-02 — Note du point d'intégration 1

**Autrice :** E4 (Kawtar) · **Date de la note :** 16/12/2026 · **Séances :** 27/11/2026 (E4 + E2, labo de E2) et 29/11/2026 (E2, mini-J1 R-101) ; tests de E5 publiés le 29/11 (guide v2.0)
**Critère du backlog :** une alerte réelle parcourt ES → `ml-alerts` → guide RAG ; les pannes sont consignées en tickets.
**Livrable :** enregistrement + note.

## 1. Bilan en une phrase

**Chaque maillon a fonctionné sur des alertes réelles, mais pas encore la chaîne complète d'un seul tenant** : le passage `ml-alerts` → guide RAG a été fait à la main, sur une alerte que le modèle de test avait classée `benign`. **Critère partiellement atteint** ; la chaîne automatique relève d'INT-04 et d'INT-06.

## 2. Chaîne testée

| Maillon | Résultat | Preuve | Séance |
|---|---|---|---|
| Alerte réelle dans Wazuh (ES) | ✅ Test J1 (R-100) : 12 échecs SSH vers ubuntu2204 → règles 5712 (brute force, niveau 10), 2502, 5710, 5503 | Dashboard Wazuh, 27/11 vers 10:26 UTC | 27/11 |
| ES → worker ML → `ml-alerts` | ✅ Worker INT-01 en mode indexeur (tunnel SSH), modèle `rf_smoke` : 220 C4 écrits, `status = done`, validés C4 v1.1 (20/20 sur l'échantillon relu) | `tools/validate.py C4` | 27/11 |
| Alertes J1 → modèle | ✅ 20 alertes J1 exportées (lecture seule) → 20/20 `attack`, `route_to_copilot = true` (proba 0,58 à 0,78), C4 valides 20/20 | `validate.py C4` sur `j1_c4.jsonl` | 27/11 |
| C1 + C4 → guide C5 (RAG) | ✅ Sur une alerte de fixture : C5 `status = done`, 4 sources, 5 citations valides, validé C5 1/1 | Guide E5 v2, § 5 | E5 |
| 8 alertes réelles (export du labo, origine probable : R-101) → worker → C4 | ✅ 8 C4 conformes, mais 8 × `benign` → aucun routage vers le copilote | Guide E5 v2, § 5.8 | ≤ 29/11 |
| Alerte SSH réelle → guide RAG | 🟡 **Test manuel**, hors routage : guide produit, 4 documents MITRE, 5 citations valides ; T1110 (Brute Force) non retrouvé | Guide E5 v2, § 7.7 | E5 |
| **Chaîne complète automatique** | ❌ **Non démontrée** | — | — |

## 3. Pannes et écarts constatés → tickets

| # | Panne / écart | Effet | Suite (ticket) | État au 16/12 |
|---|---|---|---|---|
| P1 | Le worker lisait les **N alertes les plus récentes** : avec le bruit Windows (~200 alertes en quelques minutes), les alertes J1 étaient déjà trop anciennes | Alertes d'attaque jamais traitées | **INT-04** : lecture de toutes les nouvelles alertes dans l'ordre (`search_after`), reprise depuis `ml-alerts` | ✅ Corrigé (branche INT-04, 60 tests) ; test sur le labo à faire |
| P2 | Le worker **s'arrêtait** si l'indexeur ne répondait pas (tunnel fermé) | Service interrompu | **INT-04** : message, puis nouvel essai au passage suivant | ✅ Corrigé (branche INT-04) |
| P3 | **Ambiguïté de `status`** dans C4 (`pending` après la prédiction) | Le copilote ne savait pas quand lire une fiche | **DATA-01 v1.1** (PR #14) + worker (PR #13) : `status = done` après la prédiction | ✅ Fusionné |
| P4 | **Verdicts opposés** du modèle de test sur des alertes SSH semblables : R-100 (10:24 UTC) → `attack` (0,58 à 0,78) ; alerte 5712 du test de E5 → `benign` 0,63 (guide E5, § 4.5). Origine probable de cette alerte : R-101 (29/11, 15:33 UTC), à confirmer par E5 | Aucun guide automatique pour R-101 | Hypothèse : composantes temporelles de `rf_smoke` (modèle entraîné sur 29 lignes artificielles), cf. ML-08 point 2.4. À vérifier avec `rf_v1` (**ML-05**) et l'ablation sans variables temporelles (E3) | ⏳ Ouvert |
| P5 | **`ml-alerts` → copilote non automatisé** | Guide produit à la main | **INT-06** : worker du copilote réutilisant INT-04 | ⏳ À faire (E4) |
| P6 | **T1110 (Brute Force) non retrouvé** par la recherche MITRE sur l'alerte SSH | Guide moins pertinent | RAG (E5), limites de recherche documentées | ⏳ Ouvert (E5) |
| P7 | **Latence du LLM** : 135 s et 246 s, au-dessus de l'objectif de 120 s | Délai dépassé possible en direct | **RAG-09** / **INT-06** : délai dépassé → `status = error`, le service continue | ⏳ Ouvert |
| P8 | **Accès au labo** : indexeur sur 127.0.0.1 (tunnel SSH obligatoire), mot de passe saisi par E2 seulement | Séances dépendantes d'une personne | Passage au labo de E1 via Tailscale (06/12) | 🟡 En cours (E1/E2) |
| P9 | J1 lancé depuis le laptop (IP 192.168.174.1), pas depuis la VM Windows ; `run_id` R-100 à R-102 provisoires | Vérité terrain à confirmer | E1 : confirmer les `run_id` (C2) | ⏳ Ouvert |

## 4. Ce qui reste pour satisfaire pleinement le critère

1. **INT-04 sur le labo** : vérifier qu'une nouvelle alerte arrive dans `ml-alerts` en moins de 60 s.
2. **INT-06** : `ml-alerts` (routées) → `generate_guide()` (RAG-09) → `copilot-responses`, sans lancement manuel.
3. Rejouer une attaque connue et suivre **la même alerte** (même `alert_id`) jusqu'au guide C5. C'est l'objet du point d'intégration 2 (INT-07, E2).

## 5. Enregistrement

**À compléter** : aucun enregistrement vidéo de la séance du 27/11 n'a été réalisé. Les preuves disponibles sont les sorties de commandes (worker, `validate.py`), les captures du Dashboard et le guide E5 v2. À décider en équipe : accepter ces preuves pour le point 1, ou couvrir l'enregistrement au point d'intégration 2 (INT-07), dont l'enregistrement devient la vidéo de secours.
