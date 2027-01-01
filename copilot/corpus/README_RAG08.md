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

## Indexation : à faire avec E5

- Le planning prévoit « indexation avec index.py de E5 ». **Aucun `copilot/index.py` n'existe**, ni sur `main` ni sur les branches distantes au 04/12.
- L'indexeur existant, `copilot/index_mitre.py`, est propre à MITRE :
  - dossier `corpus/mitre` et motif `T*.txt` ;
  - métadonnées tirées de l'en-tête MITRE ;
  - collection `mitre_bge_small_v15`.
- Son découpage (220 mots, chevauchement 35) et son modèle (`BAAI/bge-small-en-v1.5`) peuvent servir tels quels. Il faut seulement paramétrer le dossier, le motif, les métadonnées et le nom de collection.
- **Ce paramétrage relève de E5.** Il n'est pas fait ici, pour ne pas modifier son fichier sans accord.
- Sur le poste de E3, l'indexation n'a pas été lancée :
  - le démon Docker (Qdrant) n'est pas démarré ;
  - `sentence-transformers` et `qdrant-client` ne sont pas installés dans `.venv`.
- **Critère du planning non encore atteint :** « collections NIST et IR indexées, nombres consignés (relu par E5) ». Les nombres de points par collection seront notés ici après indexation.
