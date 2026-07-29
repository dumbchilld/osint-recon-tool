"""
GitHub existence check.

Uses GitHub's public, documented search API to look for a user whose
*publicly visible* profile email matches. This only finds accounts
where the person has chosen to make their email public (e.g. in their
profile or commit metadata GitHub has indexed) -- it cannot see private
emails. Unauthenticated requests are rate-limited to 10/min by GitHub.

GET https://api.github.com/search/users?q={email}+in:email
"""

import requests

NAME = "GitHub"


def check(email: str, timeout: int = 10) -> dict:
    url = "https://api.github.com/search/users"
    try:
        resp = requests.get(
            url,
            params={"q": f"{email} in:email"},
            timeout=timeout,
            headers={"User-Agent": "osint-tool/1.0", "Accept": "application/vnd.github+json"},
        )
        if resp.status_code == 403:
            return {
                "platform": NAME,
                "exists": None,
                "confidence": "low",
                "detail": "GitHub rate-limited this request (unauthenticated search is 10/min). Try again shortly.",
            }
        resp.raise_for_status()
        data = resp.json()
        total = data.get("total_count", 0)
        if total > 0:
            login = data.get("items", [{}])[0].get("login")
            return {
                "platform": NAME,
                "exists": True,
                "confidence": "medium",
                "detail": f"Found a public GitHub account with this email as a public commit/profile address (login: {login}).",
            }
        return {
            "platform": NAME,
            "exists": False,
            "confidence": "low",
            "detail": "No GitHub account publicly exposes this email (it may still exist privately).",
        }
    except Exception as e:
        return {"platform": NAME, "exists": None, "confidence": "low", "detail": f"Error: {e}"}
