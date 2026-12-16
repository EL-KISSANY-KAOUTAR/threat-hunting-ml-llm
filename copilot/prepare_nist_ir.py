"""RAG-08 (E3) : corpus NIST CSF 2.0 et guide de reponse aux incidents, avec provenance.

Sources officielles (telechargees hors Git dans data/raw/nist/, voir copilot/corpus/README_RAG08.md) :
- NIST CSF 2.0, export structure officiel du CPRT (JSON) :
  https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/csf_2_0_0/export/json?element=all
- NIST SP 800-61 Rev. 3 (avril 2025), guide de reponse aux incidents (PDF) :
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf

Commande (depuis la racine du depot ; pdftotext de poppler/xpdf necessaire pour le PDF) :

    python -I copilot/prepare_nist_ir.py --csf-json data/raw/nist/csf_2_0_0_export.json \
        --ir-pdf data/raw/nist/NIST.SP.800-61r3.pdf

Sorties (format proche de copilot/corpus/mitre : en-tete « Cle: valeur », ligne vide, texte) :
- copilot/corpus/nist/<categorie>.txt : une categorie CSF 2.0 active, ses sous-categories
  actives et leurs exemples de mise en oeuvre ; elements retires (withdrawn) exclus ;
- copilot/corpus/ir/SP800-61r3_<section>.txt : une section numerotee du SP 800-61r3
  (sections 1 a 3 ; table des matieres, references et annexes exclues) ;
- sources.csv dans chaque dossier : identifiant, titre, URL, fichier brut et SHA-256,
  date de recuperation, outil d'extraction.
Bibliotheque standard uniquement : aucune dependance du copilote n'est necessaire ici.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_NIST = ROOT / "copilot" / "corpus" / "nist"
OUT_IR = ROOT / "copilot" / "corpus" / "ir"
CSF_URL = ("https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/"
           "csf_2_0_0/export/json?element=all")
CSF_DOC_URL = "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf"
IR_URL = "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf"
IR_TITLE = ("NIST SP 800-61 Rev. 3 (April 2025) - Incident Response Recommendations and "
            "Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile")
SOURCE_FIELDS = ["doc_id", "title", "source_url", "raw_file", "raw_sha256", "retrieved_utc", "extractor"]

# Lignes de pied/en-tete de page du SP 800-61r3 (retirees du texte).
IR_PAGE_NOISE = re.compile(
    r"^(NIST SP 800-61r3( April 2025)?|April 2025|\d{1,3}|"
    r"Incident Response Recommendations and( Considerations for Cyber Risk Management)?|"
    r"Considerations for Cyber Risk Management)$")
IR_HEADING = re.compile(r"^([1-3](?:\.\d)?)\. (\S.*)$")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_sources(out_dir: Path, rows: list[dict]) -> None:
    with (out_dir / "sources.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=SOURCE_FIELDS)
        w.writeheader()
        w.writerows(rows)


def _clear(out_dir: Path, pattern: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for p in out_dir.glob(pattern):
        p.unlink()


# --------------------------------------------------------------------------- CSF 2.0
def build_csf_documents(export: dict) -> list[tuple[str, str, str]]:
    """Export CPRT -> [(identifiant de categorie, titre, texte)], elements retires exclus."""
    el = export["response"]["elements"]
    items = [e for e in el["elements"] if e.get("doc_identifier") == "CSF_2_0_0"]
    withdrawn = {e["element_identifier"][3:] for e in items if e["element_type"] == "withdraw_reason"}
    by_id = {e["element_identifier"]: e for e in items if e["element_type"] != "withdraw_reason"}
    children: dict[str, list[str]] = {}
    for r in el["relationships"]:
        if r["relationship_identifier"] == "projection" and r["source_doc_identifier"] == "CSF_2_0_0":
            children.setdefault(r["source_element_identifier"], []).append(r["dest_element_identifier"])

    def kids(parent: str, kind: str) -> list[dict]:
        return [by_id[c] for c in children.get(parent, [])
                if c in by_id and by_id[c]["element_type"] == kind and c not in withdrawn]

    docs = []
    for fn in (e for e in items if e["element_type"] == "function"):
        for cat in kids(fn["element_identifier"], "category"):
            cid = cat["element_identifier"]
            subs = kids(cid, "subcategory")
            if not subs:
                continue
            lines = [f"NIST CSF 2.0 ID: {cid}", f"Category: {cat['title']}",
                     f"Function: {fn['title']} ({fn['element_identifier']})",
                     f"Source: {CSF_DOC_URL}", "",
                     "Function description:", fn["text"], ""]
            if cat["text"]:
                lines += ["Category description:", cat["text"], ""]
            lines.append("Subcategories:")
            for sub in sorted(subs, key=lambda s: s["element_identifier"]):
                lines.append(f"{sub['element_identifier']}: {sub['text']}")
                for ex in sorted(kids(sub["element_identifier"], "implementation_example"),
                                 key=lambda x: x["element_identifier"]):
                    lines.append(f"  - Implementation example {ex['element_identifier']}: {ex['text']}")
            docs.append((cid, f"{cat['title']} ({fn['title']})", "\n".join(lines) + "\n"))
    return docs


# --------------------------------------------------------------------------- SP 800-61r3
def pdf_text(pdf: Path) -> tuple[str, str]:
    """Texte du PDF par pdftotext (mode non « layout »). Retourne (texte, version de l'outil)."""
    try:
        v = subprocess.run(["pdftotext", "-v"], capture_output=True, text=True)
        ver = ((v.stdout or "") + (v.stderr or "")).strip().splitlines()[0]
        out = subprocess.run(["pdftotext", "-enc", "UTF-8", str(pdf), "-"], capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"pdftotext indisponible ou en echec ({exc}) : installer poppler-utils / xpdf") from exc
    return out.stdout.decode("utf-8"), ver


def split_ir_sections(text: str) -> list[tuple[str, str, str]]:
    """Texte du SP 800-61r3 -> [(numero, titre, corps)] pour les sections 1 a 3.

    La table des matieres (lignes avec points de conduite) et tout ce qui suit « References »
    sont ignores. Les pieds et en-tetes de page sont retires.
    """
    lines = [ln.strip() for ln in text.replace("\f", "\n").splitlines()]
    sections: list[list] = []
    for ln in lines:
        if ln.startswith("References") and sections:
            break
        m = IR_HEADING.match(ln)
        if m and "...." not in ln and not ln.endswith(tuple("0123456789")):
            sections.append([m.group(1), m.group(2).strip(), []])
            continue
        if sections and ln and not IR_PAGE_NOISE.match(ln):
            sections[-1][2].append(ln)
    return [(num, title, "\n".join(body)) for num, title, body in sections if body]


def build_ir_documents(text: str) -> list[tuple[str, str, str]]:
    docs = []
    for num, title, body in split_ir_sections(text):
        doc = (f"Document: {IR_TITLE}\nSection: {num} {title}\nSource: {IR_URL}\n\n"
               f"Text:\n{body}\n")
        docs.append((f"SP800-61r3_{num}", f"{num} {title}", doc))
    return docs


# --------------------------------------------------------------------------- principal
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="RAG-08 : corpus NIST CSF 2.0 et SP 800-61r3 avec provenance.")
    p.add_argument("--csf-json", type=Path, required=True)
    p.add_argument("--ir-pdf", type=Path, required=True)
    p.add_argument("--retrieved-utc", default=None,
                   help="date de telechargement des fichiers bruts (defaut : date de leur modification)")
    args = p.parse_args(argv)

    def when(path: Path) -> str:
        return args.retrieved_utc or datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

    csf = json.loads(args.csf_json.read_text(encoding="utf-8"))
    nist_docs = build_csf_documents(csf)
    _clear(OUT_NIST, "*.txt")
    src = []
    for cid, title, doc in nist_docs:
        (OUT_NIST / f"{cid}.txt").write_text(doc, encoding="utf-8")
        src.append({"doc_id": cid, "title": title, "source_url": CSF_URL, "raw_file": args.csf_json.name,
                    "raw_sha256": sha256(args.csf_json), "retrieved_utc": when(args.csf_json),
                    "extractor": "copilot/prepare_nist_ir.py (JSON CPRT)"})
    _write_sources(OUT_NIST, src)

    text, tool = pdf_text(args.ir_pdf)
    ir_docs = build_ir_documents(text)
    _clear(OUT_IR, "*.txt")
    src = []
    for did, title, doc in ir_docs:
        (OUT_IR / f"{did}.txt").write_text(doc, encoding="utf-8")
        src.append({"doc_id": did, "title": title, "source_url": IR_URL, "raw_file": args.ir_pdf.name,
                    "raw_sha256": sha256(args.ir_pdf), "retrieved_utc": when(args.ir_pdf),
                    "extractor": f"copilot/prepare_nist_ir.py ({tool})"})
    _write_sources(OUT_IR, src)

    n_sub = sum(len(re.findall(r"^[A-Z]{2}\.[A-Z]{2}-\d{2}: ", d, flags=re.M)) for _, _, d in nist_docs)
    n_ex = sum(d.count("  - Implementation example ") for _, _, d in nist_docs)
    print(f"NIST CSF 2.0 : {len(nist_docs)} categorie(s), {n_sub} sous-categorie(s), {n_ex} exemple(s) "
          f"-> {OUT_NIST}")
    print(f"SP 800-61r3 : {len(ir_docs)} section(s) -> {OUT_IR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
