"""
Gravatar existence check.

Gravatar's avatar-by-email-hash endpoint is *designed* to be queried
publicly (it's how every site with a Gravatar integration finds an
avatar for a given email) so this is the most reliable and least
ethically ambiguous check in the set.

GET https://www.gravatar.com/avatar/<md5(lowercased email)>?d=404
    -> 200 if a Gravatar profile/image exists for that email
    -> 404 if it does not
"""

import hashlib
import requests

NAME = "Gravatar"


def check(email: str, timeout: int = 10) -> dict:
    digest = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    url = f"https://www.gravatar.com/avatar/{digest}?d=404"

    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "osint-tool/1.0"})
        if resp.status_code == 200:
            return {
                "platform": NAME,
                "exists": True,
                "confidence": "high",
                "detail": "A Gravatar profile/avatar is registered to this email.",
            }
        if resp.status_code == 404:
            return {
                "platform": NAME,
                "exists": False,
                "confidence": "high",
                "detail": "No Gravatar profile is registered to this email.",
            }
        return {
            "platform": NAME,
            "exists": None,
            "confidence": "low",
            "detail": f"Unexpected status code {resp.status_code}.",
        }
    except Exception as e:
        return {"platform": NAME, "exists": None, "confidence": "low", "detail": f"Error: {e}"}
