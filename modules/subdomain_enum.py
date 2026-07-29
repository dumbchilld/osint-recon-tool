"""
Subdomain enumeration via public Certificate Transparency logs (crt.sh).

This is fully passive: it queries a public log of issued TLS certificates,
it does not touch the target's infrastructure at all.

Requires: pip install requests
"""

import requests


CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def enum_subdomains(domain: str, timeout: int = 20) -> dict:
    url = CRT_SH_URL.format(domain=domain)
    try:
        r = requests.get(url, timeout=timeout, headers={"User-Agent": "osint-tool/1.0"})
        r.raise_for_status()
        entries = r.json()
    except Exception as e:
        return {"subdomains": [], "error": str(e)}

    names = set()
    for entry in entries:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower()
            if name and not name.startswith("*."):
                names.add(name)

    return {"subdomains": sorted(names), "count": len(names), "error": None}
