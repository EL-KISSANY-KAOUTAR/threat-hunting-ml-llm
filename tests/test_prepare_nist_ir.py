"""Tests de copilot/prepare_nist_ir.py (RAG-08) sur des entrees minimales construites ici.

Lancer :  .venv/Scripts/python.exe -m pytest tests/test_prepare_nist_ir.py -v
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "copilot"))

from prepare_nist_ir import build_csf_documents, split_ir_sections  # noqa: E402


def _el(kind, ident, title="", text=""):
    return {"element_type": kind, "element_identifier": ident, "title": title, "text": text,
            "doc_identifier": "CSF_2_0_0"}


def _proj(src, dst):
    return {"source_element_identifier": src, "source_doc_identifier": "CSF_2_0_0",
            "dest_element_identifier": dst, "dest_doc_identifier": "CSF_2_0_0",
            "relationship_identifier": "projection"}


def test_csf_withdrawn_elements_are_excluded():
    export = {"response": {"elements": {
        "elements": [
            _el("function", "DE", "DETECT", "attacks are found"),
            _el("category", "DE.CM", "Continuous Monitoring", "assets are monitored"),
            _el("category", "DE.DP", "Detection Processes", ""),          # categorie retiree (CSF 1.1)
            _el("subcategory", "DE.CM-01", text="networks are monitored"),
            _el("subcategory", "DE.CM-02", text="ancien libelle"),       # retiree
            _el("subcategory", "DE.DP-01", text="ancien"),               # retiree
            _el("implementation_example", "DE.CM-01.001", "Ex1", "monitor DNS"),
            _el("withdraw_reason", "WR-DE.CM-02", text="Incorporated into DE.CM-01"),
            _el("withdraw_reason", "WR-DE.DP-01", text="Incorporated into DE.AE-02"),
        ],
        "relationships": [_proj("DE", "DE.CM"), _proj("DE", "DE.DP"), _proj("DE.CM", "DE.CM-01"),
                          _proj("DE.CM", "DE.CM-02"), _proj("DE.DP", "DE.DP-01"),
                          _proj("DE.CM-01", "DE.CM-01.001")],
    }}}
    docs = build_csf_documents(export)
    assert [d[0] for d in docs] == ["DE.CM"]                     # DE.DP n'a plus de sous-categorie active
    text = docs[0][2]
    assert text.startswith("NIST CSF 2.0 ID: DE.CM\nCategory: Continuous Monitoring\nFunction: DETECT (DE)")
    assert "DE.CM-01: networks are monitored" in text and "monitor DNS" in text
    assert "DE.CM-02" not in text and "ancien" not in text


def test_ir_sections_skip_toc_page_noise_and_references():
    text = "\n".join([
        "Table of Contents",
        "1. Introduction ..........................1",
        "2. Incident Response as Part of Cybersecurity Risk Management .....4",
        "1. Introduction",
        "Intro text.",
        "NIST SP 800-61r3 April 2025",
        "3",
        "1.1. Purpose and Scope",
        "Scope text.",
        "2. Incident Response as Part of Cybersecurity Risk Management",
        "Body two.",
        "References [CISA-PB]",
        "Reference text that must not appear.",
    ])
    sections = split_ir_sections(text)
    assert [(n, t) for n, t, _ in sections] == [
        ("1", "Introduction"), ("1.1", "Purpose and Scope"),
        ("2", "Incident Response as Part of Cybersecurity Risk Management")]
    assert sections[0][2] == "Intro text."                       # pied de page et numero retires
    assert all("Reference text" not in body for _, _, body in sections)
