"""
WHOIS lookup module.

Requires: pip install python-whois
"""

import whois as whois_lib


def get_whois(domain: str) -> dict:
    try:
        w = whois_lib.whois(domain)
        return {
            "registrar": _stringify(w.get("registrar")),
            "creation_date": _stringify(w.get("creation_date")),
            "expiration_date": _stringify(w.get("expiration_date")),
            "name_servers": _stringify(w.get("name_servers")),
            "org": _stringify(w.get("org")),
            "country": _stringify(w.get("country")),
            "status": _stringify(w.get("status")),
            "raw_error": None,
        }
    except Exception as e:
        return {"raw_error": str(e)}


def _stringify(value):
    """WHOIS fields are inconsistently typed (str, list, datetime). Normalize to str."""
    if value is None:
        return None
    if isinstance(value, list):
        return [str(v) for v in value]
    return str(value)
