# RAG-08 → RAG-09 : fiche technique d'intégration des collections NIST et IR

**Pour :** Chaimae (E5) · **De :** Fatima Ezzahra (E3) · **Mise à jour :** 16/12/2026

**Sources vérifiées :**
- le code `copilot/index_mitre.py` (branche `feature/e3-rag-08-index`, commit `f481bff`) ;
- les corpus `copilot/corpus/{mitre,nist,ir}` ;
- l'index de vérification du 15/12, relu en lecture seule le 16/12 ;
- ta PR #22 (`copilot/api.py`, état au 14/12) ;
- le contrat C5 et le planning.

**Statut :** proposition de E3, **non validée par toi**. Je n'ai rien modifié ni dans ton Qdrant, ni dans RAG-06 ou RAG-09.

---

## 1. Les trois collections

| | MITRE | NIST | IR |
|---|---|---|---|
| **Nom exact de la collection** | `mitre_bge_small_v15` | `nist_bge_small_v15` | `ir_bge_small_v15` |
| Valeur C5 `collection` | `mitre` | `nist` | `ir` |
| Corpus | `copilot/corpus/mitre/T*.txt` (706 fichiers) | `copilot/corpus/nist/*.txt` (22 catégories CSF 2.0) | `copilot/corpus/ir/*.txt` (10 sections du SP 800-61r3, **sections 1 à 3 seulement**) |
| Commande d'indexation | `python copilot/index_mitre.py` (inchangée) | `python copilot/index_mitre.py --corpus nist` | `python copilot/index_mitre.py --corpus ir` |
| Passages préparés = points | **943** | **60** | **64** |
| Identifiant de document | `attack_id` (ex. `T1059.001`) | `doc_id` = `csf_id` (ex. `DE.CM`) | `doc_id` (ex. `SP800-61r3_2.2`) |
| Champ titre pour C5 | `technique` (pas de champ `title`) | `title` | `title` |
| URL pour C5 | `source_url` | `source_url` | `source_url` |

**Commun aux trois collections :**
- modèle d'embeddings `BAAI/bge-small-en-v1.5`, sur CPU ;
- vecteurs de **384** dimensions, normalisés (`normalize_embeddings=True`) ;
- distance **Cosine** ;
- découpage en passages de **220** mots, avec un chevauchement de **35** ;
- serveur `http://localhost:6333` (option `--qdrant-url`).

## 2. Champs des charges utiles (types relevés dans l'index)

| Champ | MITRE | NIST | IR | Type | Rôle |
|---|---|---|---|---|---|
| `text` | obligatoire | obligatoire | obligatoire | str | Texte du passage (contexte du LLM) |
| `chunk_index` | obligatoire | obligatoire | obligatoire | int | Rang du passage dans son document (0, 1, …) |
| `source_url` | obligatoire | obligatoire | obligatoire | str (`https://…`) | **URL C5** |
| `source_file` | obligatoire | obligatoire | obligatoire | str | Fichier du corpus (ex. `DE.CM.txt`) |
| `attack_id` | obligatoire | — | — | str | Identifiant ATT&CK, base du dédoublonnage de RAG-09 |
| `technique` | obligatoire | — | — | str | Nom de la technique (titre C5 actuel) |
| `tactics` | facultatif (peut être vide) | — | — | str | Tactiques séparées par des virgules |
| `collection` | **absent** | obligatoire (`"nist"`) | obligatoire (`"ir"`) | str | **Valeur C5 `collection`** |
| `doc_id` | — | obligatoire | obligatoire | str | Identifiant du document source |
| `title` | — | obligatoire | obligatoire | str | **Titre C5** |
| `csf_id`, `category`, `function` | — | facultatifs (informatifs) | — | str | Identifiant, catégorie et fonction CSF |
| `section`, `document` | — | — | facultatifs (informatifs) | str | Numéro de section et titre complet du SP 800-61r3 |

Contrôle sur l'index : aucun point NIST ou IR ne manque de `collection`, `doc_id`, `title`, `source_url` ou `text` (0 sur 60, 0 sur 64).

## 3. Exemples réels (lus dans l'index ; `text` tronqué ici)

```json
{"id": "f670234a-cf6c-5edc-b84d-4c6c43bd36b8", "collection_qdrant": "mitre_bge_small_v15",
 "payload": {"attack_id": "T1059.001", "technique": "PowerShell", "tactics": "execution",
  "source_url": "https://attack.mitre.org/techniques/T1059/001", "source_file": "T1059.001.txt",
  "chunk_index": 0, "text": "MITRE ATT&CK ID: T1059.001 Technique: PowerShell Tactics: execution Source: …"}}
```
```json
{"id": "525b1eaa-fcbf-5d15-adaa-e067df603029", "collection_qdrant": "nist_bge_small_v15",
 "payload": {"collection": "nist", "doc_id": "DE.CM", "csf_id": "DE.CM", "title": "DE.CM Continuous Monitoring",
  "category": "Continuous Monitoring", "function": "DETECT (DE)",
  "source_url": "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf", "source_file": "DE.CM.txt",
  "chunk_index": 0, "text": "NIST CSF 2.0 ID: DE.CM Category: Continuous Monitoring Function: DETECT (DE) …"}}
```
```json
{"id": "f75979c6-c6f6-53f7-b454-abb56131c8db", "collection_qdrant": "ir_bge_small_v15",
 "payload": {"collection": "ir", "doc_id": "SP800-61r3_2.2", "section": "2.2",
  "title": "NIST SP 800-61r3 2.2 Incident Response Roles and Responsibilities",
  "document": "NIST SP 800-61 Rev. 3 (April 2025) - Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile",
  "source_url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf",
  "source_file": "SP800-61r3_2.2.txt", "chunk_index": 0, "text": "Document: NIST SP 800-61 Rev. 3 (April 2025) - …"}}
```

## 4. Identifiants des points

- `id = uuid5(NAMESPACE_URL, "<identifiant du document>:<chunk_index>")`.
- L'identifiant du document est `attack_id` pour MITRE (formule **inchangée**) et `doc_id` pour NIST et IR (fonction `point_id`).
- Les trois identifiants d'exemple ci-dessus ont été recalculés par cette formule et sont identiques à ceux de l'index.
- **Déterministe** : même corpus et même découpage donnent les mêmes identifiants. Une réindexation remplace les points sans les dupliquer (vérifié : 60 points, puis 60).
- **Collisions** :
  - aucune dans une collection (60, 64 et 943 identifiants uniques) ;
  - entre collections, impossible en pratique : les chaînes d'origine sont de formes disjointes (`T####`, `XX.YY`, `SP800-61r3_…`) ;
  - les collections sont de toute façon séparées, et une source C5 se lit avec la paire (`collection`, `chunk_id`).

## 5. Du point Qdrant au document source et à C5

| C5 `sources[]` | MITRE (RAG-09 aujourd'hui) | NIST et IR (proposé) |
|---|---|---|
| `ref` | `S1`, `S2`… (ordre des contextes) | idem |
| `collection` | `"mitre"` (fixé dans le code) | `payload.collection` |
| `chunk_id` | `str(point.id)` | `str(point.id)` |
| `title` | `payload.technique` | `payload.title` |
| `url` | `payload.source_url` | `payload.source_url` |

**Remonter à la source :**
1. `payload.source_file` donne le fichier du corpus, et `chunk_index` la position du passage dans ce fichier.
2. `copilot/corpus/<collection>/sources.csv` donne l'URL officielle, le fichier brut, le SHA-256 du brut, la date de récupération et l'outil.
3. Pour NIST, le brut est l'export JSON du CPRT (SHA-256 `de36759d…3e5a`), alors que `source_url` pointe vers le PDF du CSF 2.0 (NIST CSWP 29) : c'est l'URL lisible par un analyste. Pour IR, le brut est le PDF lui-même (SHA-256 `e5593d6b…ba2d`).

## 6. Reproduire chez toi

```bash
git fetch origin && git switch feature/e3-rag-08-index
curl -s http://localhost:6333/collections                     # 0. état avant : rien n'est supprimé
# MITRE : ne pas réindexer (la commande sans argument referait exactement la même collection)
python copilot/index_mitre.py --corpus nist                     # attendu : "Vecteurs enregistrés : 60"
python copilot/index_mitre.py --corpus ir                       # attendu : "Vecteurs enregistrés : 64"
python -m pytest tests/test_index_corpus.py tests/test_prepare_nist_ir.py -q    # attendu : 6 passed
```

**Contrôles, en lecture seule** (depuis la racine du dépôt) :
```bash
python - <<'EOF'
import sys; sys.path.insert(0, "copilot")
import index_mitre as ix
from qdrant_client import QdrantClient
cl = QdrantClient(url="http://localhost:6333")
for corpus in ("mitre", "nist", "ir"):
    p = ix.CORPORA[corpus]; docs = ix.prepare_documents(corpus)
    expected = {ix.point_id(d, p["id_key"]) for d in docs}
    pts, off = [], None
    while True:
        b, off = cl.scroll(p["collection"], limit=500, offset=off, with_payload=False); pts += b
        if off is None: break
    got = {str(x.id) for x in pts}; v = cl.get_collection(p["collection"]).config.params.vectors
    print(corpus, "points", len(got), "attendus", len(expected), "en trop", len(got - expected),
          "manquants", len(expected - got), "dim", v.size, v.distance)
cl.close()
EOF
```
Résultat attendu : `en trop 0`, `manquants 0`, 943, 60 et 64 points, `dim 384 Cosine`.

**Conditions de reproductibilité :**
- les **comptes** ne dépendent que des fichiers du corpus et du découpage (220 / 35), pas du modèle ;
- les **vecteurs et scores** dépendent du modèle et des versions. Les miennes : torch 2.15.0+cpu, sentence-transformers 6.3.0, qdrant-client 1.20.0, nltk 3.10.4, transformers 5.27.1.

**Provenance des comptes :**
- **05/12** : première indexation, instance embarquée (journal des preuves) ;
- **15/12** : revérification de zéro dans une instance neuve (`rag08_report_1512.json`, identifiants et idempotence) ;
- **16/12** : relecture de cet index, sans réindexer. On y retrouve 943, 60 et 64 points, 384 dimensions et la distance Cosine.

Ces mesures viennent de mon poste, et non de ton Qdrant Docker.

## 7. Détecter doublons et erreurs

| Symptôme | Cause probable | Contrôle |
|---|---|---|
| Plus de points que de passages (`en trop > 0`) | Corpus modifié puis réindexé dans la même collection : `upsert` ne supprime pas les anciens passages | Script ci-dessus ; réindexer dans une collection neuve |
| `manquants > 0` | Indexation interrompue | Relancer la commande (idempotente) |
| Dimension ≠ 384 ou distance ≠ Cosine | Collection créée avec un autre modèle | `get_collection` |
| Point NIST ou IR sans `title` ou `source_url` | Corpus mal formé | Test `test_nist_ir_documents` |
| Résultats NIST ou IR absents des guides | RAG-09 déduplique sur `attack_id` (§ 9) | Compter les points ignorés |

## 8. Test de recherche : 12 requêtes sur 13, **non validé**

- Treize requêtes, avec la réponse attendue fixée **avant** l'exécution. Critère : le document attendu figure dans le top 3 des documents distincts.
- Le 05/12 et le 15/12 : **12 sur 13**, avec les mêmes rangs.
- Ce sont mes requêtes et mes attentes : **aucune relecture indépendante de leur pertinence**.

**Le cas en échec.** Requête NIST : « Lessons learned from incidents are used to improve processes », attendu `ID.IM`.

| Rang | Catégorie | Score |
|---|---|---|
| 1 | RS.MA Incident Management | 0,697 |
| 2 | GV.SC Supply Chain Risk Management | 0,683 |
| 3 | RS.AN Incident Analysis | 0,671 |
| 7 | ID.IM Improvement | — |

- **Attente légitime** : le CSF 2.0 regroupe l'amélioration, donc les retours d'expérience, sous ID.IM.
- **Cause** :
  - « lessons learned » figure dans trois catégories NIST (ID.IM 2 fois, GV.SC et RC.RP 1 fois chacune) ;
  - le mot « incidents » oriente la requête vers les catégories RESPOND ;
  - les cinq premiers scores sont très proches (0,697 à 0,659) ;
  - reformulée avec le vocabulaire du CSF (« Improvements are identified from incidents, tests and assessments »), la requête place ID.IM en tête.
- **Impact** :
  - avec 3 contextes, une requête formulée « incident » peut manquer la catégorie d'amélioration ;
  - sur la même idée, la collection IR renvoie bien la section 3.1 « Preparation and Lessons Learned » en tête ;
  - la recherche NIST est **sensible à la formulation**.
- Je n'ai pas modifié le découpage pour faire passer cette requête.

## 9. Intégration dans RAG-09 : analyse et recommandation

**Constat dans ta PR #22** (`copilot/api.py`, `retrieve_mitre_c5` et `build_c5_sources`) :
- la recherche ne porte que sur `rag.COLLECTION` = `mitre_bge_small_v15` ;
- elle **ignore tout point sans `attack_id`** (`if not attack_id …: continue`) : appliquée à NIST ou IR, elle ne garderait **aucun** passage ;
- C5 reçoit `collection: "mitre"` en dur et `title = technique` ;
- `build_c5_sources` exige exactement 3 contextes.

**Ce que disent les spécifications :**

| Référence | Contenu | Portée |
|---|---|---|
| Planning, tableau des hypothèses (« Méthodes des articles ») | A2 (SERC) : « 3 collections, bge-large, Qdrant, température 0,1, cosinus » | La méthode reproduite utilise trois collections |
| Planning, fiche S2-E3 | RAG-08 ; livrables « copilot/corpus/nist, ir + 3 collections » ; « collections NIST et IR indexées le lun 30, nombres consignés (relu par E5) » | Les collections doivent exister ; leur usage n'est pas défini ici |
| Planning, fiche S2-E5 | RAG-06 « prompt de guide avec 3 contextes » ; dépendances « RAG-04 (S1) · collections NIST/IR (E3, lun 30) · INT-04 (E4) » | Intention d'utiliser NIST et IR dans le copilote |
| Planning, critères de fin S2-E5 | « 5 guides sur 6 passent le vérificateur » ; « generate_guide() renvoie un résultat au format C5 ou une erreur typée » | **Aucun critère n'exige une source NIST ou IR** |
| Contrat C5 (`schemas/README.md`) | `sources[].collection` ∈ {mitre, nist, ir} | Prévu par le contrat, sans obligation de présence |
| Ton rapport RAG-06, § 3.2 | Les trois contextes sont trois extraits MITRE, à ne pas assimiler aux trois bases de SERC | Écart à SERC déjà identifié par toi |
| Planning, DOC-06 | « Méthode du copilote : corpus, embeddings, prompts, citations, **écarts avec SERC** » | Sans intégration, l'écart doit être consigné |

**Conclusion : intégration RECOMMANDÉE, non obligatoire.**
- Le planning la prévoit (3 collections, dépendance de E5 envers les collections NIST et IR, méthode SERC).
- Mais aucun critère d'acceptation de RAG-09 ne l'exige, et C5 l'autorise sans l'imposer.
- Sans intégration, il faut consigner l'écart à SERC dans DOC-06, et le corpus et les collections de RAG-08 restent inutilisés par le démonstrateur.
- **La décision t'appartient**, avec moi comme Scrum Master pour l'arbitrage du calendrier.

**Adaptation minimale proposée** (je ne l'ai pas codée, c'est ton API) :
1. **Dédoublonner sur une clé qui existe partout** : `key = (collection, payload.get("attack_id") or payload.get("doc_id"))`. MITRE garde exactement son comportement actuel, puisque `attack_id` est présent et que la collection est fixe.
2. **Paramétrer la recherche par collection**, par exemple `retrieve_c5(alert, model, collection="mitre_bge_small_v15", c5_name="mitre")`, en gardant `retrieve_mitre_c5` comme alias inchangé.
3. **Construire C5 depuis le document** :
   - `collection` = `c5_name` ;
   - `title` = `technique` pour MITRE, `title` pour NIST et IR ;
   - `url` = `source_url` ;
   - `chunk_id` = `str(point.id)`.
4. **Choisir les 3 contextes**, deux options à trancher :
   - **(a)** 1 MITRE + 1 NIST + 1 IR, le plus proche de SERC. Mais un seul passage MITRE réduit les identifiants autorisés par `check_mitre_ids`, ce qui peut faire baisser le taux de guides qui passent le vérificateur (critère 5 sur 6).
   - **(b)** 2 MITRE + 1 NIST ou IR : compromis plus sûr pour le vérificateur.
5. **Vérificateur de citations** : `check_citations` porte sur les références `[Sx]` et marche pour toutes les collections. `check_mitre_ids` ne lit que les `attack_id`, absents des sources NIST et IR : aucun impact.
6. **Requête pour NIST et IR** : une alerte brute (« PowerShell lancé par Word ») renvoie des catégories NIST générales. Une requête tirée de l'extraction de RAG-05 (problème, tactiques) serait plus pertinente. **À évaluer, non vérifié.**
7. **Tests de non-régression** : les 6 fixtures de RAG-06 doivent garder exactement leurs 3 sources MITRE si l'option NIST et IR est désactivée.

## 10. Limites connues

- IR ne couvre que les sections 1 à 3 du SP 800-61r3, avec des tableaux extraits à plat dans les sections 3.1 et 3.2.
- Les textes sont en anglais, comme MITRE ; les guides sont en français.
- Les mesures ont été faites sur une instance Qdrant embarquée, pas sur ton Docker.
- La pertinence n'a été évaluée que sur mes 13 requêtes, sans jugement indépendant.
- Si le corpus change, il faut indexer dans une collection neuve (§ 7).

**À valider par toi :**
- [ ] adaptation de `index_mitre.py` et noms des collections ;
- [ ] 60 et 64 points confirmés sur ton Qdrant ;
- [ ] décision d'intégration dans RAG-09 (option a, option b, ou écart consigné dans DOC-06) ;
- [ ] relecture des deux PR RAG-08.
