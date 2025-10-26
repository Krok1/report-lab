"""Operacje we/wy: wczytywanie konfiguracji, generowanie CSV i HTML."""

import json
import csv
import logging
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime


logger = logging.getLogger("tls-homework-checker")


def load_targets(config_path: str) -> tuple[List[str], int]:
    """
    Wczytuje hosty docelowe z pliku JSON.

    Argumenty:
        config_path: sciezka do pliku targets.json

    Zwraca:
        Krotke (lista stringow "host:port", timeout w sekundach)

    Wyjatki:
        FileNotFoundError: gdy plik nie istnieje
        ValueError: gdy format konfiguracji jest niepoprawny
    """
    config_file = Path(config_path)

    if not config_file.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    try:
        with open(config_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        targets = data.get("targets", [])
        timeout = data.get("timeout_sec", 6)

        if not isinstance(targets, list):
            raise ValueError("'targets' musi byc lista")

        if not targets:
            raise ValueError("lista 'targets' jest pusta")

        if not isinstance(timeout, (int, float)):
            raise ValueError("'timeout_sec' musi byc liczba")

        logger.info(f"Wczytano {len(targets)} celow z {config_path}")
        return targets, int(timeout)

    except json.JSONDecodeError as e:
        raise ValueError(f"Niepoprawny JSON w pliku konfiguracyjnym: {e}")


def write_csv(results: List[Dict[str, Any]], output_path: str) -> None:
    """
    Zapisuje wyniki audytu do pliku CSV.

    Argumenty:
        results: lista slownikow z wynikami
        output_path: docelowa sciezka pliku CSV
    """
    if not results:
        logger.warning("Brak wynikow do zapisania w CSV")
        return

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = [
        "host",
        "port",
        "tls13",
        "tls12",
        "cipher13",
        "cipher12",
        "days_left",
        "subject_cn",
        "issuer",
        "san",
        "key_bits",
        "sig_alg",
        "grade",
        "score",
        "notes"
    ]

    try:
        with open(output_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()

            for result in results:
                row = {
                    "host": result.get("host", ""),
                    "port": result.get("port", ""),
                    "tls13": str(result.get("tls13", False)).lower(),
                    "tls12": str(result.get("tls12", False)).lower(),
                    "cipher13": result.get("cipher13", ""),
                    "cipher12": result.get("cipher12", ""),
                    "days_left": result.get("days_left", ""),
                    "subject_cn": result.get("subject_cn", ""),
                    "issuer": result.get("issuer", ""),
                    "san": ", ".join(result.get("san", [])),
                    "key_bits": result.get("key_bits", ""),
                    "sig_alg": result.get("sig_alg", ""),
                    "grade": result.get("grade", ""),
                    "score": result.get("score", ""),
                    "notes": result.get("notes", "")
                }
                writer.writerow(row)

        logger.info(f"Raport CSV zapisany do {output_path}")

    except Exception as e:
        logger.error(f"Nie udalo sie zapisac CSV: {e}")
        raise


def write_html(results: List[Dict[str, Any]], output_path: str) -> None:
    """
    Zapisuje wyniki audytu do pliku HTML.

    Argumenty:
        results: lista slownikow z wynikami
        output_path: docelowa sciezka pliku HTML
    """
    from .html import generate_html_report

    if not results:
        logger.warning("Brak wynikow do zapisania w HTML")
        return

    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    try:
        html_content = generate_html_report(results)

        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info(f"Raport HTML zapisany do {output_path}")

    except Exception as e:
        logger.error(f"Nie udalo sie zapisac HTML: {e}")
        raise
