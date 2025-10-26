"""Generowanie raportu HTML na bazie wbudowanego szablonu."""

from datetime import datetime
from typing import List, Dict, Any


def generate_html_report(results: List[Dict[str, Any]]) -> str:
    """
    Tworzy raport HTML z wynikow audytu.

    Argumenty:
        results: lista slownikow z wynikami audytu

    Zwraca:
        Kompletny dokument HTML jako string
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    rows_html = ""
    for result in results:
        grade = result.get("grade", "F")
        grade_color = _get_grade_color(grade)

        san_list = result.get("san", [])
        san_display = ", ".join(san_list[:3])
        if len(san_list) > 3:
            san_display += f" (+{len(san_list) - 3} wiecej)"

        rows_html += f"""
        <tr>
            <td>{_escape_html(str(result.get('host', '')))}</td>
            <td>{result.get('port', '')}</td>
            <td>{_bool_badge(result.get('tls13', False))}</td>
            <td>{_bool_badge(result.get('tls12', False))}</td>
            <td class="cipher">{_escape_html(str(result.get('cipher13', '')))}</td>
            <td>{_format_days_left(result.get('days_left'))}</td>
            <td>{_escape_html(str(result.get('subject_cn', '')))}</td>
            <td class="issuer">{_escape_html(str(result.get('issuer', '')))}</td>
            <td>{_escape_html(san_display)}</td>
            <td>{result.get('key_bits', '') or 'brak danych'}</td>
            <td class="sig-alg">{_escape_html(str(result.get('sig_alg', '') or 'brak danych'))}</td>
            <td><span class="grade grade-{grade}" style="background-color: {grade_color};">{grade}</span></td>
            <td>{result.get('score', '')}</td>
            <td class="notes">{_escape_html(str(result.get('notes', '')))}</td>
        </tr>
        """

    html = f"""<!DOCTYPE html>
<html lang="pl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TLS Homework Checker Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
            padding: 20px;
        }}

        .container {{
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            padding: 30px;
        }}

        h1 {{
            color: #2c3e50;
            margin-bottom: 10px;
            font-size: 28px;
        }}

        .meta {{
            color: #7f8c8d;
            margin-bottom: 30px;
            font-size: 14px;
        }}

        .summary {{
            background: #ecf0f1;
            padding: 15px;
            border-radius: 6px;
            margin-bottom: 25px;
        }}

        .summary p {{
            margin: 5px 0;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 30px;
            font-size: 13px;
        }}

        th {{
            background: #34495e;
            color: white;
            padding: 12px 8px;
            text-align: left;
            font-weight: 600;
            white-space: nowrap;
        }}

        td {{
            padding: 10px 8px;
            border-bottom: 1px solid #ecf0f1;
        }}

        tr:hover {{
            background: #f8f9fa;
        }}

        .cipher, .issuer, .sig-alg {{
            font-family: "Courier New", monospace;
            font-size: 11px;
        }}

        .notes {{
            font-size: 11px;
            color: #e74c3c;
        }}

        .bool-yes {{
            color: #27ae60;
            font-weight: bold;
        }}

        .bool-no {{
            color: #e74c3c;
            font-weight: bold;
        }}

        .grade {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 4px;
            font-weight: bold;
            color: white;
            min-width: 40px;
            text-align: center;
        }}

        .days-ok {{
            color: #27ae60;
        }}

        .days-warning {{
            color: #f39c12;
            font-weight: bold;
        }}

        .days-critical {{
            color: #e74c3c;
            font-weight: bold;
        }}

        .legend {{
            background: #f8f9fa;
            padding: 20px;
            border-radius: 6px;
            margin-top: 30px;
        }}

        .legend h3 {{
            margin-bottom: 15px;
            color: #2c3e50;
        }}

        .legend ul {{
            list-style: none;
            padding-left: 0;
        }}

        .legend li {{
            margin: 8px 0;
            padding-left: 20px;
            position: relative;
        }}

        .legend li:before {{
            content: "•";
            position: absolute;
            left: 0;
            color: #3498db;
            font-weight: bold;
        }}

        @media (max-width: 768px) {{
            .container {{
                padding: 15px;
            }}

            table {{
                font-size: 11px;
            }}

            th, td {{
                padding: 6px 4px;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Raport TLS Homework Checker</h1>
        <p class="meta">Wygenerowano: {timestamp}</p>

        <div class="summary">
            <p><strong>Liczba przeskanowanych hostow:</strong> {len(results)}</p>
            <p><strong>Oceny:</strong>
                A: {_count_grade(results, 'A')},
                B: {_count_grade(results, 'B')},
                C: {_count_grade(results, 'C')},
                D: {_count_grade(results, 'D')},
                F: {_count_grade(results, 'F')}
            </p>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Host</th>
                    <th>Port</th>
                    <th>TLS 1.3</th>
                    <th>TLS 1.2</th>
                    <th>Szyfr (1.3)</th>
                    <th>Dni do wygasniecia</th>
                    <th>Subject CN</th>
                    <th>Wystawca</th>
                    <th>SAN</th>
                    <th>Bity klucza</th>
                    <th>Algorytm podpisu</th>
                    <th>Ocena</th>
                    <th>Wynik</th>
                    <th>Uwagi</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>

        <div class="legend">
            <h3>Zasady oceniania</h3>
            <ul>
                <li>Poczatkowy wynik: 100 punktow</li>
                <li><strong>-40 punktow:</strong> brak TLS 1.3</li>
                <li><strong>-20 punktow:</strong> brak TLS 1.2</li>
                <li><strong>-50 punktow:</strong> certyfikat wygasa w ciagu 14 dni</li>
                <li><strong>-20 punktow:</strong> certyfikat wygasa w ciagu 30 dni (ale wiecej niz 14)</li>
                <li><strong>-20 punktow:</strong> slaby algorytm podpisu (SHA1/MD5)</li>
                <li><strong>-20 punktow:</strong> zbyt krotki klucz (&lt; 2048 bitow RSA lub &lt; 256 bitow EC)</li>
            </ul>
            <br>
            <p><strong>Skala ocen:</strong> A ≥ 90 | B: 80-89 | C: 70-79 | D: 60-69 | F &lt; 60</p>
        </div>
    </div>
</body>
</html>
"""

    return html


def _escape_html(text: str) -> str:
    """Escapuje znaki specjalne HTML."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _bool_badge(value: bool) -> str:
    """Zwraca znacznik HTML dla wartosci logicznej."""
    if value:
        return '<span class="bool-yes">✓</span>'
    else:
        return '<span class="bool-no">✗</span>'


def _format_days_left(days: Any) -> str:
    """Formatuje liczbe dni do wygasniecia z odpowiednim stylem."""
    if days is None or days == "":
        return "brak danych"

    try:
        days_int = int(days)
        if days_int <= 14:
            return f'<span class="days-critical">{days_int}d</span>'
        elif days_int <= 30:
            return f'<span class="days-warning">{days_int}d</span>'
        else:
            return f'<span class="days-ok">{days_int}d</span>'
    except (ValueError, TypeError):
        return str(days)


def _get_grade_color(grade: str) -> str:
    """Dobiera kolor tla dla oceny."""
    colors = {
        "A": "#27ae60",
        "B": "#2ecc71",
        "C": "#f39c12",
        "D": "#e67e22",
        "F": "#e74c3c"
    }
    return colors.get(grade, "#95a5a6")


def _count_grade(results: List[Dict[str, Any]], grade: str) -> int:
    """Liczy ile wynikow ma dana ocene."""
    return sum(1 for r in results if r.get("grade") == grade)
