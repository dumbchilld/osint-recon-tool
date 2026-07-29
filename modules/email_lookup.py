"""
Email footprint / account-existence lookup.

This is the "holehe-style" module: given a single email address, it asks
a small set of external services whether an account is registered to
that address, using each service's own public account-existence signal
(see modules/email_checkers/). It never attempts to log in, guess
passwords, or access an account -- it only reads the public "does this
email already have an account" signal each provider exposes.

Because this targets a *person*, not an organization's infrastructure,
main.py / the web app must obtain a separate, explicit authorization
confirmation scoped to the email before this runs -- see
core/authorization.py.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed

from modules.email_checkers import EMAIL_CHECKERS


def check_email_footprint(email: str, timeout: int = 10) -> dict:
    results = []
    with ThreadPoolExecutor(max_workers=len(EMAIL_CHECKERS) or 1) as pool:
        futures = {pool.submit(mod.check, email, timeout): mod.NAME for mod in EMAIL_CHECKERS}
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as e:
                results.append({
                    "platform": futures[future],
                    "exists": None,
                    "confidence": "low",
                    "detail": f"Checker crashed: {e}",
                })

    results.sort(key=lambda r: r["platform"])
    found_count = sum(1 for r in results if r["exists"] is True)

    return {
        "email": email,
        "checkers_run": len(results),
        "accounts_found": found_count,
        "results": results,
        "note": (
            "Best-effort, based on each provider's public account-existence "
            "signal. Absence of a result does not guarantee an account "
            "doesn't exist elsewhere -- this only covers the platforms "
            "listed above."
        ),
    }
