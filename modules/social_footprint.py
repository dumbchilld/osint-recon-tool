"""
Social / email footprint discovery.

Deliberately scoped to genuinely public, organization-level sources only:
- Email addresses the organization has itself published on its public site
- Public GitHub organization info (if a GitHub org matching the domain exists)

Requires: pip install requests
"""

import re
import requests

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")


def discover_footprint(domain: str, timeout: int = 10) -> dict:
    emails = _find_published_emails(domain, timeout=timeout)
    github = _check_github_org(domain, timeout=timeout)

    return {
        "published_emails": emails,
        "github_org": github,
    }


def _find_published_emails(domain: str, timeout: int) -> dict:
    url = f"https://{domain}"
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "osint-tool/1.0"})
        resp.raise_for_status()
        found = set(EMAIL_REGEX.findall(resp.text))
        relevant = sorted(e for e in found if e.lower().endswith(domain.lower()))
        return {"emails": relevant, "count": len(relevant)}
    except Exception as e:
        return {"emails": [], "count": 0, "error": str(e)}


def _check_github_org(domain: str, timeout: int) -> dict:
    org_guess = domain.split(".")[0]
    try:
        resp = requests.get(
            f"https://api.github.com/orgs/{org_guess}",
            timeout=timeout,
            headers={"User-Agent": "osint-tool/1.0"},
        )
        if resp.status_code == 404:
            return {"found": False, "org_guess": org_guess}
        resp.raise_for_status()
        data = resp.json()
        return {
            "found": True,
            "org_guess": org_guess,
            "public_repos": data.get("public_repos"),
            "public_members_url": data.get("public_members_url", "").replace("{/member}", ""),
        }
    except Exception as e:
        return {"found": False, "org_guess": org_guess, "error": str(e)}