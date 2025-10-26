"""Ocena i punktacja wynikow audytu TLS."""

import logging
from typing import Dict, Any, Optional
from dataclasses import dataclass

from .core import HandshakeResult
from .cert import is_weak_signature, is_weak_key_length


logger = logging.getLogger("tls-homework-checker")


@dataclass
class EvaluationResult:
    """Wynik oceny hosta ze zdobytym wynikiem i ocena."""
    score: int
    grade: str
    notes: str


def evaluate_host(
    tls13_result: HandshakeResult,
    tls12_result: HandshakeResult,
    cert_info: Optional[Dict[str, Any]],
    days_left: Optional[int]
) -> EvaluationResult:
    """
    Ocena konfiguracji TLS i przypisanie oceny literowej.

    Zasady punktacji:
    - start od 100 punktow
    - -40 gdy brak wsparcia TLS 1.3
    - -20 gdy brak TLS 1.2
    - -50 gdy certyfikat wygasa w ciagu 14 dni
    - -20 gdy certyfikat wygasa w ciagu 30 dni (ale wiecej niz 14)
    - -20 gdy algorytm podpisu jest slaby (SHA1/MD5)
    - -20 gdy klucz jest zbyt krotki (<2048 RSA lub <256 EC)

    Argumenty:
        tls13_result: wynik handshake TLS 1.3
        tls12_result: wynik handshake TLS 1.2
        cert_info: sparsowane informacje o certyfikacie
        days_left: liczba dni do wygasniecia certyfikatu

    Zwraca:
        EvaluationResult ze zdobytym wynikiem, ocena i notatkami
    """
    score = 100
    notes = []

    if not tls13_result.ok:
        score -= 40
        notes.append("Brak TLS 1.3 (-40)")
        logger.debug("Kara: brak wsparcia TLS 1.3")

    if not tls12_result.ok:
        score -= 20
        notes.append("Brak TLS 1.2 (-20)")
        logger.debug("Kara: brak wsparcia TLS 1.2")

    if days_left is not None:
        if days_left <= 14:
            score -= 50
            notes.append(f"Wygasa <=14 dni (za {days_left} dni) (-50)")
            logger.debug(f"Kara: certyfikat wygasa za {days_left} dni")
        elif days_left <= 30:
            score -= 20
            notes.append(f"Wygasa <=30 dni (za {days_left} dni) (-20)")
            logger.debug(f"Kara: certyfikat wygasa wkrotce ({days_left} dni)")

    if cert_info:
        sig_alg = cert_info.get("sig_alg")
        key_bits = cert_info.get("key_bits")

        if is_weak_signature(sig_alg):
            score -= 20
            notes.append(f"Slaby podpis ({sig_alg}) (-20)")
            logger.debug(f"Kara: slaby algorytm podpisu {sig_alg}")

        if is_weak_key_length(key_bits, sig_alg):
            score -= 20
            notes.append(f"Slaby klucz ({key_bits} bitow) (-20)")
            logger.debug(f"Kara: zbyt krotki klucz {key_bits} bitow")

    grade = _calculate_grade(score)

    notes_str = "; ".join(notes) if notes else ""

    logger.info(f"Ocena gotowa: wynik={score}, ocena={grade}")

    return EvaluationResult(score=score, grade=grade, notes=notes_str)


def _calculate_grade(score: int) -> str:
    """
    Zamienia punkty na ocene literowa.

    Argumenty:
        score: wynik liczbowy (0-100)

    Zwraca:
        Ocene literowa (A, B, C, D lub F)
    """
    if score >= 90:
        return "A"
    elif score >= 80:
        return "B"
    elif score >= 70:
        return "C"
    elif score >= 60:
        return "D"
    else:
        return "F"
