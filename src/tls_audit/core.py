"""Glowna logika handshake TLS i pobierania certyfikatow."""

import socket
import ssl
import logging
from typing import Optional, Dict, Any
from dataclasses import dataclass


logger = logging.getLogger("tls-homework-checker")


@dataclass
class HandshakeResult:
    """Rezultat proby handshake TLS."""
    ok: bool
    version: Optional[str] = None
    cipher: Optional[str] = None
    error: Optional[str] = None


def try_handshake(
    host: str,
    port: int,
    tls_version: ssl.TLSVersion,
    timeout: int = 6
) -> HandshakeResult:
    """
    Wykonuje handshake TLS dla zadanej wersji protokolu.

    Argumenty:
        host: nazwa hosta
        port: numer portu
        tls_version: testowana wersja TLS (np. TLSv1_3 lub TLSv1_2)
        timeout: timeout polaczenia w sekundach

    Zwraca:
        HandshakeResult z informacja o powodzeniu i szczegolami
    """
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = tls_version
        context.maximum_version = tls_version

        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                version = ssock.version()
                cipher = ssock.cipher()
                cipher_name = cipher[0] if cipher else None

                logger.debug(
                    f"{host}:{port} - Handshake udany: {version}, cipher={cipher_name}"
                )

                return HandshakeResult(
                    ok=True,
                    version=version,
                    cipher=cipher_name
                )

    except ssl.SSLError as e:
        logger.debug(f"{host}:{port} - Blad SSL dla {tls_version.name}: {e}")
        return HandshakeResult(ok=False, error=f"Blad SSL: {str(e)}")

    except socket.timeout:
        logger.debug(f"{host}:{port} - Timeout polaczenia")
        return HandshakeResult(ok=False, error="Timeout polaczenia")

    except socket.gaierror as e:
        logger.debug(f"{host}:{port} - Blad rozwiazania DNS: {e}")
        return HandshakeResult(ok=False, error=f"Blad DNS: {str(e)}")

    except ConnectionRefusedError:
        logger.debug(f"{host}:{port} - Polaczenie odrzucone")
        return HandshakeResult(ok=False, error="Polaczenie odrzucone")

    except Exception as e:
        logger.debug(f"{host}:{port} - Nieoczekiwany blad: {e}")
        return HandshakeResult(ok=False, error=f"Blad: {str(e)}")


def fetch_cert(host: str, port: int, timeout: int = 6) -> Optional[Dict[str, Any]]:
    """
    Pobiera certyfikat SSL z serwera.

    Najpierw probuje TLS 1.3, a w razie potrzeby cofa sie do TLS 1.2.

    Argumenty:
        host: nazwa hosta
        port: numer portu
        timeout: timeout polaczenia w sekundach

    Zwraca:
        Slownik z danymi certyfikatu (binary_der, cert_dict) albo None
    """
    for tls_version in [ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2]:
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = tls_version
            context.maximum_version = tls_version

            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert_der = ssock.getpeercert(binary_form=True)
                    cert_dict = ssock.getpeercert()

                    if not cert_der:
                        logger.warning(f"{host}:{port} - Serwer nie zwrocil certyfikatu")
                        continue

                    logger.debug(f"{host}:{port} - Certyfikat pobrany")

                    return {
                        "binary_der": cert_der,
                        "cert_dict": cert_dict,
                        "tls_version": ssock.version()
                    }

        except Exception as e:
            logger.debug(
                f"{host}:{port} - Nie udalo sie pobrac certyfikatu dla {tls_version.name}: {e}"
            )
            continue

    logger.warning(f"{host}:{port} - Nie udalo sie pobrac certyfikatu")
    return None
