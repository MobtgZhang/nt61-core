#!/usr/bin/env python3
"""Regenerate the independent deflated DOCX fixture using python-docx."""
from pathlib import Path
from docx import Document
from docx.shared import Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
out = Path(__file__).resolve().parents[1] / 'crates/desktop/tests/fixtures/wordpad/deflated.docx'
d = Document()
p = d.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
r = p.add_run('WordPad & <XML> ')
r.bold = True
r.font.size = Pt(18)
r.font.color.rgb = RGBColor(0x20, 0x58, 0xb0)
r = p.add_run('café 中😀')
r.italic = r.underline = True
d.add_paragraph('Second\tparagraph')
d.save(out)
