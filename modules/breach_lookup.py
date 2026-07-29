"""
Public breach-data lookup.

NOTE: Have I Been Pwned's domain-search API now requires a paid subscription
key. This module uses it IF a key is provided via HIBP_API_KEY, and degrades
gracefully to a clearly-labeled "unavailable" result if not.

Requires: pip install requests
"""

import os
import requests

HIBP_DOMAIN_URL = "https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"


def check_breaches(domain: str, timeout: int = 10) -> dict:
    api_key = os.environ.get("HIBP_API_KEY")

    if not api_key:
        return {
            "status": "unavailable",
            "reason": "HIBP_API_KEY not set - domain search requires a paid HIBP subscription key",
            "results": [],
        }

    try:
        resp = requests.get(
            HIBP_DOMAIN_URL.format(domain=domain),
            headers={"hibp-api-key": api_key, "User-Agent": "osint-tool/1.0"},
            timeout=timeout,
        )
        if resp.status_code == 404:
            return {"status": "ok", "results": [], "note": "no known breaches for this domain"}
        resp.raise_for_status()
        return {"status": "ok", "results": resp.json()}
    except Exception as e:
        return {"status": "error", "reason": str(e), "results": []}