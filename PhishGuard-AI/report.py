"""
PhishGuard AI - Downloadable PDF Report Generator
-------------------------------------------------
Generates clean, self-contained PDF security scan reports using fpdf2.
Reports display defanged URLs alongside the submitted URL and clearly
include detection methods and prototype limitations.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fpdf import FPDF, XPos, YPos

from detector import LIMITATIONS_SUMMARY


def _safe_latin1(text: str) -> str:
    """
    Sanitize text for built-in PDF core fonts (Helvetica) so Unicode characters
    in internationalized URLs never crash PDF generation.
    """
    if not text:
        return ""
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
    }
    cleaned = text
    for src, dst in replacements.items():
        cleaned = cleaned.replace(src, dst)
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


def _level_rgb(risk_level: str) -> tuple[int, int, int]:
    if risk_level == "High":
        return (220, 53, 69)
    if risk_level == "Medium":
        return (245, 158, 11)
    return (16, 185, 129)


class _PhishGuardPDF(FPDF):
    def header(self) -> None:
        self.set_fill_color(11, 18, 33)
        self.rect(0, 0, 210, 26, style="F")
        self.set_xy(14, 7)
        self.set_font("Helvetica", "B", 16)
        self.set_text_color(0, 229, 255)
        self.cell(
            0,
            7,
            "PhishGuard AI - URL Security Scan Report",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.set_x(14)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(180, 198, 224)
        self.cell(
            0,
            5,
            "Static Lexical Phishing Analysis & ML Prototype Report",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        self.ln(8)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(110, 125, 145)
        self.cell(
            0,
            8,
            f"PhishGuard AI Prototype | Generated {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Page {self.page_no()}",
            align="C",
        )


def generate_pdf_report(
    *,
    url: str,
    defanged_url: str,
    scan_date: str,
    risk_score: int,
    risk_level: str,
    detection_method: str,
    reasons: list[dict[str, Any]],
    ml_score: int | None = None,
    ml_level: str | None = None,
    ml_method: str | None = None,
    limitations: str = LIMITATIONS_SUMMARY,
) -> bytes:
    """
    Build a formatted PDF report and return raw PDF bytes for safe download.
    """
    pdf = _PhishGuardPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    label_w = 42
    value_w = pdf.epw - label_w

    def _kv_row(label: str, value: str) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(label_w, 6.5, _safe_latin1(label), border=0, new_x=XPos.RIGHT, new_y=YPos.TOP)
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(15, 23, 42)
        pdf.multi_cell(
            value_w,
            6.5,
            _safe_latin1(value),
            wrapmode="CHAR",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    # Target Summary Box
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, "1. Scan Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    _kv_row("Scan Date:", scan_date)
    _kv_row("Defanged URL:", defanged_url)
    _kv_row("Submitted URL:", url)
    _kv_row("Primary Engine:", detection_method)
    pdf.ln(3)

    # Risk Score Banner
    r, g, b = _level_rgb(risk_level)
    pdf.set_x(pdf.l_margin)
    pdf.set_fill_color(r, g, b)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(
        0,
        10,
        _safe_latin1(f"  Primary Risk Classification: {risk_level.upper()}  |  Score: {risk_score} / 100"),
        fill=True,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(4)

    # Secondary ML Module Section (if available)
    if ml_score is not None and ml_level and ml_method:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(
            0,
            8,
            "2. Separate Machine Learning Assessment",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        _kv_row("ML Method:", ml_method)
        _kv_row("ML Risk Score:", f"{ml_score} / 100 ({ml_level})")
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(71, 85, 105)
        pdf.multi_cell(
            pdf.epw,
            5,
            _safe_latin1(
                "Note: The ML classifier operates independently from the rule-based score above "
                "and is trained on a compact starter demonstration dataset."
            ),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.ln(3)

    # Detection Reasons
    section_num = "3" if ml_score is not None else "2"
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        8,
        f"{section_num}. Detection Reasons & Evidence",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    if not reasons:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 10)
        pdf.set_text_color(51, 65, 85)
        pdf.multi_cell(
            pdf.epw,
            6,
            _safe_latin1(
                "No suspicious lexical rules were triggered by the static heuristic engine. "
                "Remember: absence of static URL flags does NOT prove a site is safe."
            ),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for idx, reason in enumerate(reasons, start=1):
            title = reason.get("title", "Finding")
            severity = reason.get("severity", "Medium")
            points = reason.get("points", 0)
            explanation = reason.get("explanation", "")
            evidence = reason.get("evidence", "")

            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(
                pdf.epw,
                6,
                _safe_latin1(f"{idx}. {title} [{severity} | +{points} pts]"),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            if evidence:
                pdf.set_x(pdf.l_margin)
                pdf.set_font("Helvetica", "I", 9)
                pdf.set_text_color(71, 85, 105)
                pdf.multi_cell(
                    pdf.epw,
                    5,
                    _safe_latin1(f"   Evidence: {evidence}"),
                    wrapmode="CHAR",
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                )
            if explanation:
                pdf.set_x(pdf.l_margin)
                pdf.set_font("Helvetica", "", 9)
                pdf.set_text_color(51, 65, 85)
                pdf.multi_cell(
                    pdf.epw,
                    5,
                    _safe_latin1(f"   Why it matters: {explanation}"),
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                )
            pdf.ln(1.5)

    pdf.ln(3)

    # Limitations Disclaimer Box
    lim_num = "4" if ml_score is not None else "3"
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(180, 83, 9)
    pdf.cell(
        0,
        8,
        f"{lim_num}. Prototype Limitations & Safety Disclaimer",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.set_x(pdf.l_margin)
    pdf.set_fill_color(255, 251, 235)
    pdf.set_draw_color(245, 158, 11)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(120, 53, 15)
    pdf.multi_cell(
        pdf.epw,
        5.5,
        _safe_latin1(limitations),
        border=1,
        fill=True,
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    return bytes(pdf.output())
