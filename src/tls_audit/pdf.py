"""Generowanie PDF z raportow HTML przy uzyciu wkhtmltopdf lub reportlab."""

import subprocess
import logging
from pathlib import Path
from typing import Optional


logger = logging.getLogger("tls-homework-checker")


def generate_pdf(html_path: str, pdf_path: str) -> bool:
    """
    Generuje PDF z pliku HTML.

    Kolejnosc podejsc:
    1. wkhtmltopdf (najlepsza jakosc)
    2. reportlab (fallback w Pythonie)

    Argumenty:
        html_path: sciezka do pliku HTML
        pdf_path: docelowa sciezka pliku PDF

    Zwraca:
        True przy sukcesie, False w przeciwnym razie
    """
    html_file = Path(html_path)
    pdf_file = Path(pdf_path)

    if not html_file.exists():
        logger.error(f"Nie znaleziono pliku HTML: {html_path}")
        return False

    pdf_file.parent.mkdir(parents=True, exist_ok=True)

    if _try_wkhtmltopdf(html_path, pdf_path):
        return True

    if _try_reportlab(html_path, pdf_path):
        return True

    logger.warning(
        "Generowanie PDF niedostepne. Zainstaluj 'wkhtmltopdf' albo pakiet 'reportlab'."
    )
    return False


def _try_wkhtmltopdf(html_path: str, pdf_path: str) -> bool:
    """
    Probuje wygenerowac PDF za pomoca wkhtmltopdf.

    Argumenty:
        html_path: sciezka do pliku HTML
        pdf_path: sciezka do pliku PDF

    Zwraca:
        True przy sukcesie, w przeciwnym razie False
    """
    try:
        result = subprocess.run(
            [
                "wkhtmltopdf",
                "--quiet",
                "--enable-local-file-access",
                "--page-size", "A4",
                "--orientation", "Landscape",
                "--margin-top", "10mm",
                "--margin-bottom", "10mm",
                "--margin-left", "10mm",
                "--margin-right", "10mm",
                html_path,
                pdf_path
            ],
            capture_output=True,
            timeout=30
        )

        if result.returncode == 0:
            logger.info(f"PDF wygenerowany przez wkhtmltopdf: {pdf_path}")
            return True
        else:
            logger.debug(f"wkhtmltopdf zwrocil blad: {result.stderr.decode()}")
            return False

    except FileNotFoundError:
        logger.debug("Brak wkhtmltopdf")
        return False
    except Exception as e:
        logger.debug(f"Blad wkhtmltopdf: {e}")
        return False


def _try_reportlab(html_path: str, pdf_path: str) -> bool:
    """
    Probuje wygenerowac PDF przy uzyciu reportlab (fallback).

    To prosta tabela tekstowa, a nie pelna konwersja HTML.

    Argumenty:
        html_path: sciezka do pliku HTML
        pdf_path: sciezka do pliku PDF

    Zwraca:
        True przy sukcesie, False w przeciwnym razie
    """
    try:
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        import re

        html_content = Path(html_path).read_text(encoding="utf-8")

        data = _extract_table_data_from_html(html_content)

        if not data:
            logger.debug("Nie udalo sie wyciagnac danych z HTML dla reportlab")
            return False

        doc = SimpleDocTemplate(
            pdf_path,
            pagesize=landscape(A4),
            topMargin=10*mm,
            bottomMargin=10*mm,
            leftMargin=10*mm,
            rightMargin=10*mm
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=18,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            alignment=TA_CENTER
        )

        elements = []

        title = Paragraph("Raport TLS Homework Checker", title_style)
        elements.append(title)
        elements.append(Spacer(1, 10*mm))

        table = Table(data, repeatRows=1)

        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#34495e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('FONTSIZE', (0, 1), (-1, -1), 7),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('TOPPADDING', (0, 0), (-1, 0), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
        ]))

        elements.append(table)

        doc.build(elements)

        logger.info(f"PDF wygenerowany przez reportlab: {pdf_path}")
        return True

    except ImportError:
        logger.debug("reportlab nie jest zainstalowany")
        return False
    except Exception as e:
        logger.debug(f"Blad reportlab: {e}")
        return False


def _extract_table_data_from_html(html: str) -> list:
    """
    Wyciaga dane tabeli z HTML dla reportlab.

    To prosty parser wyjmujacy tekst z komorek.

    Argumenty:
        html: zawartosc HTML jako string

    Zwraca:
        Liste list reprezentujacych wiersze tabeli
    """
    import re

    rows = []

    thead_match = re.search(r'<thead>(.*?)</thead>', html, re.DOTALL)
    if thead_match:
        header_cells = re.findall(r'<th>(.*?)</th>', thead_match.group(1))
        header_cells = [_clean_html_text(cell) for cell in header_cells]
        rows.append(header_cells)

    tbody_match = re.search(r'<tbody>(.*?)</tbody>', html, re.DOTALL)
    if tbody_match:
        tr_matches = re.findall(r'<tr>(.*?)</tr>', tbody_match.group(1), re.DOTALL)
        for tr in tr_matches:
            cells = re.findall(r'<td[^>]*>(.*?)</td>', tr, re.DOTALL)
            cells = [_clean_html_text(cell) for cell in cells]
            if cells:
                rows.append(cells)

    return rows


def _clean_html_text(text: str) -> str:
    """Remove HTML tags and clean text."""
    import re

    text = re.sub(r'<[^>]+>', '', text)

    text = text.replace('&amp;', '&')
    text = text.replace('&lt;', '<')
    text = text.replace('&gt;', '>')
    text = text.replace('&quot;', '"')
    text = text.replace('&#39;', "'")

    text = text.strip()

    return text
