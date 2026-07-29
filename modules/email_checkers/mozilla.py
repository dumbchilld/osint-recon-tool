"""
Mozilla accounts (Firefox Sync/Monitor) existence check.

Mozilla runs a small, official, publicly documented endpoint whose entire
purpose is letting a client check whether an email is already registered
*before* showing a sign-up vs. sign-in form:

GET https://api.accounts.firefox.com/v1/account/status?email={email}
    -> {"exists": true|false}

Being an intentionally public "does this email have an account" endpoint
makes it a reasonably safe one to include; even so, treat the result as
best-effort -- third-party APIs change without notice.
"""

import requests

NAME = "Mozilla account"


def check(email: str, timeout: int = 10) -> dict:
    url = "https://api.accounts.firefox.com/v1/account/status"
    try:
        resp = requests.get(
            url, params={"email": email}, timeout=timeout, headers={"User-Agent": "osint-tool/1.0"}
        )
        resp.raise_for_status()
        data = resp.json()
        exists = data.get("exists")
        return {
            "platform": NAME,
            "exists": bool(exists) if exists is not None else None,
            "confidence": "high" if exists is not None else "low",
            "detail": "A Mozilla account exists for this email." if exists else "No Mozilla account for this email.",
        }
    except Exception as e:
        return {"platform": NAME, "exists": None, "confidence": "low", "detail": f"Error: {e}"}
