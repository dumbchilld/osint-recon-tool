"""
Pluggable email-existence checkers.

Each checker is a small module exposing:
    NAME: str                      -- display name of the platform
    def check(email, timeout=10) -> dict

The returned dict always has this shape so the UI/report can render it
uniformly:
    {
        "platform": "Gravatar",
        "exists": True | False | None,   # None = inconclusive/error
        "confidence": "high" | "medium" | "low",
        "detail": "human readable note",
    }

Gravatar, GitHub, and Mozilla each use an endpoint their own provider
publishes and intends for exactly this kind of lookup -- that's why
they're reported individually with high confidence.

Holehe (https://github.com/megadose/holehe) is also wired in here. It
checks 100+ additional platforms via password-recovery/signup flows
rather than one clean official endpoint per platform, so its results
are aggregated into a single lower-confidence entry rather than one
row per platform -- see modules/email_checkers/holehe_checker.py for
why, and always verify a specific result yourself before treating it
as certain.

To add another platform, drop a new file in this folder following the
same NAME / check() contract and register it in EMAIL_CHECKERS below.
"""
from . import gravatar, github, mozilla, holehe_checker

EMAIL_CHECKERS = [gravatar, github, mozilla, holehe_checker]