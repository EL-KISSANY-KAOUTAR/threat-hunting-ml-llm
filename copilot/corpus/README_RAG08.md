# RAG-08 — Corpus NIST CSF 2.0 et réponse aux incidents (E3)

**État au 04/12/2026 : corpus préparé, avec sa provenance ; PAS ENCORE INDEXÉ.** Relecture prévue par E5 (Chaimae).

## Sources (officielles, NIST, domaine public aux États-Unis)

| Collection | Document | URL de téléchargement | Fichier brut (hors Git, `data/raw/nist/`) | SHA-256 | Récupéré le (UTC) |
|---|---|---|---|---|---|
| `nist` | NIST Cybersecurity Framework 2.0 (CSWP 29), **export structuré officiel** du CPRT (JSON) | https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/csf_2_0_0/export/json?element=all | `csf_2_0_0_export.json` | `de36759d2f3f70a0f28ab9a95505259e568467923295a13d510a068939773e5a` | 2026-12-04 |
| `ir` | NIST SP 800-61 Rev. 3 (avril 2025), *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf | `NIST.SP.800-61r3.pdf` | `e5593d6bb85daecec7e8d9549400c7b3473bcc3f06e469c82218073afa7fba2d` | 2026-12-04 |

Un fichier téléchargé de nouveau doit avoir la même empreinte ; sinon le corpus change et il faut le noter ici. L'adresse `.../json/csf/download?olirids=all` renvoyait une erreur 503 le 04/12, puis un fichier Excel : elle n'est pas utilisée.

## Reproduire

```bash
mkdir -p data/raw/nist
curl -L -o data/raw/nist/csf_2_0_0_export.json "https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/csf_2_0_0/export/json?element=all"
curl -L -o data/raw/nist/NIST.SP.800-61r3.pdf "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf"
python -I copilot/prepare_nist_ir.py --csf-json data/raw/nist/csf_2_0_0_export.json \
    --ir-pdf data/raw/nist/NIST.SP.800-61r3.pdf --retrieved-utc 2026-12-04T19:00:00Z
```

Le script n'utilise que la bibliothèque standard. Pour le PDF, il appelle `pdftotext` (xpdf 4.06 ici ; poppler-utils convient aussi). Sa sortie est identique d'une exécution à l'autre.

## Contenu produit

| Dossier | Documents | Découpage | En-tête |
|---|---|---|---|
| `copilot/corpus/nist/` | **22** catégories CSF 2.0 actives : 106 sous-catégories, 363 exemples de mise en œuvre | une catégorie par fichier, avec sa fonction, ses sous-catégories et leurs exemples ; les éléments retirés (*withdrawn*, hérités de CSF 1.1) sont exclus | `NIST CSF 2.0 ID`, `Category`, `Function`, `Source` |
| `copilot/corpus/ir/` | **10** sections du SP 800-61r3 (1, 1.1, 1.2, 2, 2.1, 2.2, 2.3, 3, 3.1, 3.2) : texte intégral des sections 1 à 3, **pas le guide complet** (voir « Contrôle de qualité ») | une section numérotée par fichier ; table des matières, références et annexes exclues ; pieds et en-têtes de page retirés | `Document`, `Section`, `Source` |

Chaque dossier contient un `sources.csv` avec les colonnes : identifiant, titre, URL, fichier brut, SHA-256, date de récupération et outil d'extraction. Les noms de collection `nist` et `ir` sont ceux qu'attend déjà le contrat C5 (`sources[].collection`).

## Contrôle de qualité (05/12/2026)

**Collection `ir` : texte extrait, ni résumé ni réécriture, mais une sélection du guide, pas le guide complet.**
- Contient : le **texte intégral des sections 1 à 3** du SP 800-61r3 (corps du document, 10 844 mots).
  - Les 437 lignes de contenu de ces sections sont toutes présentes, dans l'ordre.
  - Seuls sont retirés 510 mots d'en-têtes et de pieds de page (« NIST SP 800-61r3 April 2025 », titre courant, numéros de page) et 55 mots de titres de section, repris dans l'en-tête `Section:` de chaque fichier.
- **Exclus** :
  - la page de titre et les mentions légales, `Abstract`, `Keywords` et `Audience` ;
  - l'**Executive Summary** (380 mots) et la table des matières ;
  - les **References** ;
  - les annexes **A** (acronymes), **B** (glossaire) et **C** (journal des modifications).

**Contrôles exécutés :**
- 22 fichiers `nist` et 10 fichiers `ir`, chacun avec une ligne `sources.csv` du même identifiant.
- Aucun fichier vide ni en double.
- Chaque fichier `nist` porte l'identifiant de sa catégorie, et toutes ses sous-catégories commencent par ce préfixe et ont un texte.
- Chaque fichier `ir` porte le numéro et le titre de sa section, identiques à `sources.csv`.
- Les 128 identifiants CSF cités dans les sections 1 à 3 du PDF figurent tous dans la collection `ir`.

**Répétitions voulues ou héritées de la source :**
- Dans `nist`, la description de la fonction est répétée dans chacune de ses catégories, pour que chaque document reste autonome.
- Dans `ir`, des cellules de tableau se répètent dans le PDF lui-même (par exemple « N1: See the notes for PR. »).

**Défaut d'extraction connu.** Un mot coupé par un trait d'union en fin de ligne peut être recollé sans trait d'union (par exemple « welldefined »).

## Limites

- **Sections 3.1 et 3.2 du SP 800-61r3** : ce sont des tableaux (élément CSF, priorité, recommandations R/C/N). L'extraction en texte brut conserve leur contenu, mais pas toujours l'association ligne par ligne entre un identifiant CSF et sa recommandation. Les textes CSF eux-mêmes viennent proprement de la collection `nist`.
- Les figures du PDF ne sont pas extraites ; seules leurs légendes le sont.
- Le texte est en anglais, comme la collection MITRE.

## Indexation (05/12/2026) : proposition de E3, à valider par E5

Le planning prévoit « indexation avec index.py de E5 ». Aucun `copilot/index.py` n'existe ; les branches de E5 du 05/12 (RAG-05, RAG-06) ne touchent pas l'indexation. E3 propose donc une **adaptation minimale de `copilot/index_mitre.py`**, sur la branche `feature/e3-rag-08-index`, **soumise à la relecture de E5**.

### Ce qui change dans `copilot/index_mitre.py`
- Option `--corpus {mitre,nist,ir}`, **par défaut `mitre`** : sans argument, le script fait exactement ce qu'il faisait (même motif `T*.txt`, même collection, mêmes clés de charge utile, mêmes identifiants de points).
- Option `--qdrant-url` (défaut `http://localhost:6333`).
- Même modèle (`BAAI/bge-small-en-v1.5`, 384 dimensions, cosinus) et même découpage (220 / 35) pour les trois corpus.
- Charge utile des points `nist` et `ir` : `collection`, `doc_id`, `title`, `source_url`, `source_file`, `chunk_index`, `text`, plus `csf_id`, `category`, `function` (nist) ou `section`, `document` (ir). Ces champs donnent directement `collection`, `title` et `url` de C5.sources ; `chunk_id` = identifiant du point, `uuid5("<doc_id>:<chunk_index>")`.

```
python copilot/index_mitre.py --corpus nist
python copilot/index_mitre.py --corpus ir
```

### Résultat de l'indexation (instance Qdrant locale dédiée, stockage neuf)
Exécuté par E3 avec qdrant-client 1.20.0 en mode embarqué (Docker arrêté sur le poste ; aucune collection existante touchée), sentence-transformers 6.3.0, torch 2.15.0 (CPU).

| Collection | Documents | Passages préparés | Points | Durée (CPU) |
|---|---|---|---|---|
| `nist_bge_small_v15` | 22 | 60 | 60 | 9 s |
| `ir_bge_small_v15` | 10 | 64 | 64 | 8 s |
| `mitre_bge_small_v15` (non-régression) | 706 | 943 | 943 | 191 s |

MITRE : 706 documents et 943 passages, comme dans `copilot/rapport_RAG03.md`.

### Test de recherche
Réponse attendue fixée avant l'exécution ; critère : document attendu parmi les 3 premiers documents distincts (20 passages récupérés). Résultat : **12 requêtes sur 13**.

| Collection | Requête | Attendu | Rang |
|---|---|---|---|
| nist | Contain the incident and eradicate the attacker to prevent further damage | RS.MI | 1 |
| nist | Continuously monitor networks, endpoints and user activity for anomalies | DE.CM | 1 |
| nist | Investigate the incident to determine its root cause and what happened | RS.AN | 1 |
| nist | Lessons learned from incidents are used to improve processes | ID.IM | **7 (échec)** |
| nist | Restore affected systems and assets from backups after an incident | RC.RP | 1 |
| nist | Suspicious PowerShell process launched by Microsoft Word using an encoded command | DE.AE ou DE.CM | 2 (DE.AE ; 1er : PR.PS) |
| ir | Roles and responsibilities of internal and external parties in incident response | 2.2 | 1 |
| ir | Incident response life cycle model and its phases | 2.1 | 1 |
| ir | Incident response policies, processes and procedures | 2.3 | 1 |
| ir | Preparation activities and lessons learned to improve incident response | 3.1 | 1 |
| ir | Purpose and scope of this publication and its intended audience | 1.1 | 1 |
| mitre | Suspicious PowerShell execution with encoded commands | T1059.001 ou T1027 | 2 |
| mitre | Repeated failed SSH login attempts against an administrator account | T1110.* | 1 |

Lecture des passages renvoyés :
- Les passages renvoyés traitent bien du sujet de leur titre ; `title` et `source_url` sont cohérents avec le fichier source.
- **Échec ID.IM** : ID.IM est indexé (3 passages) ; la formulation « lessons learned » le place 7e sur 22. Formulée comme le CSF (« Improvements are identified from incidents, tests and assessments »), la requête le place 1er. Le découpage n'a pas été modifié pour faire passer cette requête.
- **Alerte brute** : pour une alerte décrite techniquement (PowerShell lancé par Word), la collection `nist` renvoie des catégories générales (PR.PS, DE.AE), dont des listes d'exemples de mise en œuvre. Elle sert à la conduite de la réponse, pas à identifier une technique : c'est le rôle de `mitre`.
- Les écarts de score entre les premiers documents `ir` sont faibles (0,81 / 0,80 / 0,79 pour la requête sur 2.2) : les sections 3.1 et 3.2, longues et générales, remontent souvent en 2e position.

### Revérification du 15/12/2026
L'environnement et l'index de test du 05/12 avaient été effacés par le nettoyage du dossier temporaire de Windows. La vérification a été refaite de zéro :
- **Environnement** : neuf, avec les mêmes versions (torch 2.15.0+cpu, sentence-transformers 6.3.0, qdrant-client 1.20.0, nltk 3.10.4). Seule la dépendance indirecte transformers diffère (5.27.1 au lieu de 5.26.0).
- **Instance Qdrant** : locale, dédiée et neuve.

| Contrôle | nist | ir | mitre |
|---|---|---|---|
| Fichiers / passages préparés / points indexés | 22 / 60 / 60 | 10 / 64 / 64 | 706 / 943 / 943 |
| Identifiants de l'index = identifiants calculés depuis le corpus | oui | oui | oui |
| Dimension et distance | 384, cosinus | 384, cosinus | 384, cosinus |
| Points sans `collection`, `doc_id`, `title`, `source_url` ou `text` | 0 | 0 | — |
| Seconde indexation (idempotence) | 60 → 60, aucun doublon | — | — |

- **Recherche** : 12 requêtes sur 13, avec les mêmes rangs que le 05/12 et le même échec sur ID.IM.
- **Tests** : `pytest tests/test_index_corpus.py tests/test_prepare_nist_ir.py` → 6 réussis.

**Risque de duplication.** Les identifiants sont déterministes (`uuid5("<doc_id>:<chunk_index>")`) : réindexer le même corpus remplace les points sans en ajouter. En revanche, si un document du corpus **raccourcit**, ses anciens passages en trop restent dans la collection, car `upsert` ne supprime rien. Après toute modification du corpus, il faut indexer dans une collection neuve et vérifier le nombre de points.

### Compatibilité avec RAG-09 (PR #22, `copilot/api.py`, état au 14/12)
**Fiche complète pour E5 (16/12)** : `copilot/corpus/RAG08_fiche_integration_RAG09.md`. Elle contient les collections, les champs et leurs types, des exemples réels, les identifiants, la correspondance avec C5, la reproduction et les contrôles, l'analyse de la requête en échec, ainsi que l'analyse des spécifications et une adaptation minimale proposée. Conclusion : intégration **recommandée, non obligatoire**.

- **RAG-09 n'interroge que la collection MITRE.** Il déduplique sur `attack_id` et écrit les sources C5 avec `collection = "mitre"`, `title = technique` et `url = source_url`.
- **MITRE est inchangé** : `index_mitre.py` sans argument produit les mêmes 943 points, avec les mêmes identifiants et les mêmes champs. RAG-09 fonctionne donc sans modification.
- **NIST et IR ne sont pas exploitables tels quels par RAG-09** : leurs points n'ont pas d'`attack_id` et seraient ignorés en silence. Leurs champs donnent pourtant directement C5 : `collection` = `payload.collection`, `chunk_id` = identifiant du point, `title` = `payload.title`, `url` = `payload.source_url`. Le dédoublonnage par document se ferait sur `payload.doc_id`.
- **Vérificateur de citations** : `citation_checker.py` n'admet comme identifiants autorisés que des techniques MITRE (`T####`). Un guide qui cite un passage NIST ou IR se contrôlerait par sa référence `[Sx]`. **Ce branchement relève de E5 ; aucun fichier de RAG-09 n'est modifié ici.**

### Reste à faire par E5 (non validé)
- [ ] Relire et accepter (ou modifier) l'adaptation de `index_mitre.py` et le nommage des collections.
- [ ] Indexer sur son Qdrant (Docker, `localhost:6333`) et confirmer les nombres 60 et 64 (instructions dans la transmission de E3).
- [ ] Décider si et comment RAG-09 interroge `nist` et `ir` (voir ci-dessus).
- [ ] Juger la pertinence des passages renvoyés pour ses alertes de test.
