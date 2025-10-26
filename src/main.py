#!/usr/bin/env python3
"""
TLS Homework Checker - studencki projekt do podgladu handshake TLS i oceniania certyfikatow.

Uzycie:
    python3 src/main.py --targets config/targets.json --html reports/out.html

    python src/main.py --host example.com --port 443 --csv reports/out.csv
"""

import sys
import argparse
import ssl
import logging
from pathlib import Path
from typing import List, Dict, Any

sys.path.insert(0, str(Path(__file__).parent))

from tls_audit.utils import setup_logging, parse_host_port
from tls_audit.core import try_handshake, fetch_cert
from tls_audit.cert import parse_certificate, calculate_days_left
from tls_audit.eval import evaluate_host
from tls_audit.io import load_targets, write_csv, write_html
from tls_audit.pdf import generate_pdf


logger = None


def main() -> int:
    """
    Glowny punkt startowy dla TLS Homework Checker.

    Zwraca:
        Kod wyjscia (0=sukces, 2=brak celow, 3=blad krytyczny)
    """
    args = parse_arguments()

    global logger
    log_level = "DEBUG" if args.verbose else "WARNING" if args.quiet else "INFO"
    logger = setup_logging(log_level)

    # TODO: zrobic ladniejszy baner startowy, jesli starczy czasu.
    logger.info("TLS Homework Checker startuje w trybie labowym...")

    try:
        targets, timeout = get_targets(args)

        if not targets:
            logger.error("Brak poprawnych celow do przeskanowania")
            return 2

        results = audit_targets(targets, timeout)

        if not results:
            logger.warning("Nie wygenerowalem wynikow")
            return 0

        write_outputs(results, args)

        logger.info(f"Audyt zakonczony. Przeskanowalem {len(results)} hostow.")
        return 0

    except FileNotFoundError as e:
        logger.error(f"Blad pliku: {e}")
        return 3
    except ValueError as e:
        logger.error(f"Blad konfiguracji: {e}")
        return 3
    except Exception as e:
        logger.error(f"Nieoczekiwany blad: {e}", exc_info=True)
        return 3


def parse_arguments() -> argparse.Namespace:
    """Parsowanie argumentow wiersza polecen."""
    parser = argparse.ArgumentParser(
        description="TLS Homework Checker - szybki skrypt na moje zajecia z bezpieczenstwa",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
podreczna sciagawka:
  %(prog)s --targets config/targets.json --html reports/audit.html
  %(prog)s --host example.com --port 443 --csv reports/example.csv

skanuj tylko hosty, na ktore masz zgode (to nadal praca zaliczeniowa).
        """
    )

    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--targets",
        type=str,
        help="Sciezka do pliku targets.json"
    )
    target_group.add_argument(
        "--host",
        type=str,
        help="Pojedynczy host do skanowania (wymaga --port)"
    )

    parser.add_argument(
        "--port",
        type=int,
        help="Numer portu dla pojedynczego hosta (uzyj wraz z --host)"
    )

    parser.add_argument(
        "--csv",
        type=str,
        help="Sciezka wyjsciowego pliku CSV"
    )

    parser.add_argument(
        "--html",
        type=str,
        help="Sciezka wyjsciowego pliku HTML"
    )

    parser.add_argument(
        "--pdf",
        type=str,
        help="Sciezka wyjsciowego pliku PDF (wymaga wkhtmltopdf lub reportlab)"
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Pokazuj szczegolowe logi"
    )

    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Pokazuj tylko bledy"
    )

    args = parser.parse_args()

    if args.host and not args.port:
        parser.error("--port jest wymagany, gdy uzywasz --host")

    if not any([args.csv, args.html, args.pdf]):
        parser.error("Podaj przynajmniej jeden format wyjscia (--csv, --html albo --pdf)")

    return args


def get_targets(args: argparse.Namespace) -> tuple[List[str], int]:
    """
    Pobiera liste celow na podstawie argumentow.

    Argumenty:
        args: sparsowane argumenty CLI

    Zwraca:
        Krotke (lista celow, timeout w sekundach)
    """
    if args.targets:
        return load_targets(args.targets)
    elif args.host and args.port:
        target = f"{args.host}:{args.port}"
        return [target], 6
    else:
        return [], 6


def audit_targets(targets: List[str], timeout: int) -> List[Dict[str, Any]]:
    """
    Wykonuje audyt dla wszystkich wskazanych hostow.

    Argumenty:
        targets: lista stringow w formacie "host:port"
        timeout: timeout polaczenia w sekundach

    Zwraca:
        Liste slownikow z rezultatami
    """
    results = []

    logger.info(f"Zaczynam audyt {len(targets)} hostow...")

    for target in targets:
        try:
            host, port = parse_host_port(target)
            logger.info(f"Skanuje {host}:{port}...")

            result = audit_single_host(host, port, timeout)
            results.append(result)

        except ValueError as e:
            logger.error(f"Bledny wpis '{target}': {e}")
            continue
        except Exception as e:
            logger.error(f"Blad podczas audytu {target}: {e}")
            continue

    return results


def audit_single_host(host: str, port: int, timeout: int) -> Dict[str, Any]:
    """
    Audytuje pojedynczy host.

    Argumenty:
        host: nazwa hosta
        port: numer portu
        timeout: timeout polaczenia w sekundach

    Zwraca:
        Slownik z wynikami audytu
    """
    result = {
        "host": host,
        "port": port,
        "tls13": False,
        "tls12": False,
        "cipher13": "",
        "cipher12": "",
        "days_left": None,
        "subject_cn": "",
        "issuer": "",
        "san": [],
        "key_bits": None,
        "sig_alg": None,
        "grade": "F",
        "score": 0,
        "notes": ""
    }

    tls13_result = try_handshake(host, port, ssl.TLSVersion.TLSv1_3, timeout)
    tls12_result = try_handshake(host, port, ssl.TLSVersion.TLSv1_2, timeout)

    result["tls13"] = tls13_result.ok
    result["tls12"] = tls12_result.ok
    result["cipher13"] = tls13_result.cipher or ""
    result["cipher12"] = tls12_result.cipher or ""

    cert_data = fetch_cert(host, port, timeout)
    cert_info = None
    days_left = None

    if cert_data:
        cert_info = parse_certificate(cert_data)
        result["subject_cn"] = cert_info.get("subject_cn", "")
        result["issuer"] = cert_info.get("issuer", "")
        result["san"] = cert_info.get("san", [])
        result["key_bits"] = cert_info.get("key_bits")
        result["sig_alg"] = cert_info.get("sig_alg")

        days_left = calculate_days_left(cert_info.get("not_after"))
        result["days_left"] = days_left

    evaluation = evaluate_host(tls13_result, tls12_result, cert_info, days_left)
    result["grade"] = evaluation.grade
    result["score"] = evaluation.score
    result["notes"] = evaluation.notes

    logger.info(f"{host}:{port} - Ocena: {evaluation.grade} (Wynik: {evaluation.score})")

    return result


def write_outputs(results: List[Dict[str, Any]], args: argparse.Namespace) -> None:
    """
    Zapisuje wyniki do wybranych formatow.

    Argumenty:
        results: lista wynikow audytu
        args: argumenty CLI
    """
    if args.csv:
        write_csv(results, args.csv)

    if args.html:
        write_html(results, args.html)

    if args.pdf:
        if args.html:
            if generate_pdf(args.html, args.pdf):
                logger.info(f"Raport PDF zapisany: {args.pdf}")
            else:
                logger.warning(
                    "Generowanie PDF nie powiodlo sie. Zainstaluj 'wkhtmltopdf' albo wykonaj 'pip install reportlab'"
                )
        else:
            temp_html = Path(args.pdf).with_suffix(".html")
            write_html(results, str(temp_html))

            if generate_pdf(str(temp_html), args.pdf):
                logger.info(f"Raport PDF zapisany: {args.pdf}")
                temp_html.unlink()
            else:
                logger.warning(
                    "Generowanie PDF nie powiodlo sie. Zainstaluj 'wkhtmltopdf' albo wykonaj 'pip install reportlab'"
                )
                logger.info(f"Tymczasowy HTML zapisany: {temp_html}")


if __name__ == "__main__":
    sys.exit(main())
