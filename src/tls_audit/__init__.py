"""TLS Homework Checker helpers (mostly for internal student use)."""

__version__ = "1.0.0"
__author__ = "TLS Homework Checker classmates"
__license__ = "MIT"

from .core import try_handshake, fetch_cert
from .cert import parse_certificate, calculate_days_left
from .eval import evaluate_host
from .io import load_targets, write_csv, write_html

__all__ = [
    "try_handshake",
    "fetch_cert",
    "parse_certificate",
    "calculate_days_left",
    "evaluate_host",
    "load_targets",
    "write_csv",
    "write_html",
]
