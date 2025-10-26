"""Pomocnicze funkcje do logowania i drobnych operacji."""

import logging
import sys
from typing import Optional


def setup_logging(level: str = "INFO") -> logging.Logger:
    """
    Konfiguruje logowanie.

    Argumenty:
        level: poziom logowania (DEBUG, INFO, WARNING, ERROR, CRITICAL)

    Zwraca:
        Skonfigurowany logger
    """
    log_level = getattr(logging, level.upper(), logging.INFO)

    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[logging.StreamHandler(sys.stdout)]
    )

    return logging.getLogger("tls-homework-checker")


def parse_host_port(target: str) -> tuple[str, int]:
    """
    Rozdziela napis w formacie host:port.

    Argumenty:
        target: napis w formie "host:port"

    Zwraca:
        Krotke (host, port)

    Wyjatki:
        ValueError: jesli format jest nieprawidlowy
    """
    if ":" not in target:
        raise ValueError(f"Niewlasciwy format celu: {target}. Oczekiwano 'host:port'")

    parts = target.rsplit(":", 1)
    host = parts[0].strip()

    try:
        port = int(parts[1].strip())
    except ValueError:
        raise ValueError(f"Niewlasciwy numer portu w celu: {target}")

    if not (1 <= port <= 65535):
        raise ValueError(f"Port powinien byc z zakresu 1-65535: {port}")

    if not host:
        raise ValueError(f"Pusty host w celu: {target}")

    return host, port


def safe_get(dictionary: dict, *keys, default: Optional[str] = None) -> Optional[str]:
    """
    Bezpiecznie pobiera zagniezdzone wartosci ze slownika.

    Argumenty:
        dictionary: zrodlo danych
        keys: kolejne klucze do przejscia
        default: wartosc domyslna, gdy nic nie znaleziono

    Zwraca:
        Wartosc albo domysl
    """
    result = dictionary
    for key in keys:
        if isinstance(result, dict):
            result = result.get(key)
        else:
            return default
        if result is None:
            return default
    return result if result is not None else default
