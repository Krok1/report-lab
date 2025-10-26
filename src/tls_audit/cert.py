"""Parsowanie i analiza certyfikatow."""

import ssl
import subprocess
import tempfile
import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from pathlib import Path


logger = logging.getLogger("tls-homework-checker")


def parse_certificate(cert_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parsuje dane certyfikatu i wyciaga najwazniejsze pola.

    Argumenty:
        cert_data: slownik z kluczami binary_der oraz cert_dict z fetch_cert

    Zwraca:
        Slownik z informacjami o certyfikacie
    """
    cert_dict = cert_data.get("cert_dict", {})
    cert_der = cert_data.get("binary_der")

    result = {
        "subject_cn": "unknown",
        "issuer": "unknown",
        "not_before": None,
        "not_after": None,
        "san": [],
        "key_bits": None,
        "sig_alg": None,
    }

    if not cert_dict:
        return result

    subject = cert_dict.get("subject", ())
    for rdn in subject:
        for name_type, value in rdn:
            if name_type == "commonName":
                result["subject_cn"] = value
                break

    issuer = cert_dict.get("issuer", ())
    issuer_parts = []
    for rdn in issuer:
        for name_type, value in rdn:
            if name_type in ("commonName", "organizationName", "countryName"):
                issuer_parts.append(value)
    result["issuer"] = ", ".join(issuer_parts) if issuer_parts else "unknown"

    result["not_before"] = cert_dict.get("notBefore")
    result["not_after"] = cert_dict.get("notAfter")

    san_list = cert_dict.get("subjectAltName", [])
    result["san"] = [value for name_type, value in san_list if name_type == "DNS"]

    if cert_der:
        openssl_data = _parse_with_openssl(cert_der)
        if openssl_data:
            result["key_bits"] = openssl_data.get("key_bits")
            result["sig_alg"] = openssl_data.get("sig_alg")

    return result


def _parse_with_openssl(cert_der: bytes) -> Optional[Dict[str, Any]]:
    """
    Uzywa CLI OpenSSL do wyciagniecia dodatkowych danych.

    Argumenty:
        cert_der: certyfikat w formacie DER

    Zwraca:
        Slownik z key_bits i sig_alg albo None, jesli OpenSSL niedostepny
    """
    try:
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".der", delete=False) as f:
            cert_file = f.name
            f.write(cert_der)

        result = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-in", cert_file, "-noout", "-text"],
            capture_output=True,
            text=True,
            timeout=5
        )

        Path(cert_file).unlink(missing_ok=True)

        if result.returncode != 0:
            logger.debug("Polecenie OpenSSL sie nie powiodlo, przechodze dalej")
            return None

        output = result.stdout

        key_bits = _extract_key_bits(output)
        sig_alg = _extract_signature_algorithm(output)

        return {
            "key_bits": key_bits,
            "sig_alg": sig_alg
        }

    except FileNotFoundError:
        logger.debug("Brak OpenSSL, szczegoly certyfikatu beda ograniczone")
        return None
    except Exception as e:
        logger.debug(f"Blad podczas parsowania OpenSSL: {e}")
        return None


def _extract_key_bits(openssl_output: str) -> Optional[int]:
    """Pobiera dlugosc klucza z tekstowego wyjscia OpenSSL."""
    for line in openssl_output.split("\n"):
        line_lower = line.lower().strip()

        if "public-key:" in line_lower or "public key:" in line_lower:
            import re
            match = re.search(r"\((\d+)\s*bit\)", line_lower)
            if match:
                return int(match.group(1))

        if "rsa public key:" in line_lower or "rsa public-key:" in line_lower:
            import re
            match = re.search(r"\((\d+)\s*bit\)", line_lower)
            if match:
                return int(match.group(1))

    return None


def _extract_signature_algorithm(openssl_output: str) -> Optional[str]:
    """Pobiera algorytm podpisu z tekstowego wyjscia OpenSSL."""
    for line in openssl_output.split("\n"):
        if "Signature Algorithm:" in line:
            parts = line.split(":", 1)
            if len(parts) == 2:
                return parts[1].strip()

    return None


def calculate_days_left(not_after_str: Optional[str]) -> Optional[int]:
    """
    Liczy ile dni zostalo do wygasniecia certyfikatu.

    Argumenty:
        not_after_str: data notAfter w formacie np. 'Jan 1 12:00:00 2025 GMT'

    Zwraca:
        Liczbe dni do wygasniecia albo None przy bledzie
    """
    if not not_after_str:
        return None

    try:
        expiry_date = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
        expiry_date = expiry_date.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        delta = expiry_date - now

        return delta.days

    except Exception as e:
        logger.debug(f"Nie udalo sie sparsowac daty certyfikatu '{not_after_str}': {e}")
        return None


def is_weak_signature(sig_alg: Optional[str]) -> bool:
    """
    Sprawdza czy algorytm podpisu uwazany jest za slaby.

    Argumenty:
        sig_alg: nazwa algorytmu podpisu

    Zwraca:
        True gdy algorytm jest slaby (SHA1, MD5), w przeciwnym razie False
    """
    if not sig_alg:
        return False

    sig_alg_lower = sig_alg.lower()
    return "sha1" in sig_alg_lower or "md5" in sig_alg_lower


def is_weak_key_length(key_bits: Optional[int], sig_alg: Optional[str]) -> bool:
    """
    Sprawdza czy dlugosc klucza jest uznawana za slaba.

    Argumenty:
        key_bits: dlugosc klucza w bitach
        sig_alg: algorytm podpisu (pozwala odroznic RSA od EC)

    Zwraca:
        True gdy klucz jest slaby, w przeciwnym razie False
    """
    if key_bits is None:
        return False

    if sig_alg and "ecdsa" in sig_alg.lower():
        return key_bits < 256

    return key_bits < 2048
