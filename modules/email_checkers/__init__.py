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

Why so few platforms are wired up out of the box: services like Instagram,
Spotify, Adobe, etc. expose account-existence signals through undocumented,
frequently-changing internal endpoints. Guessing at those and shipping
stale results would make this tool *less* trustworthy, not more -- a
false "not registered" is worse than no answer. The three checkers
included here (Gravatar, GitHub, Mozilla accounts) use endpoints their
own providers publish and intend for exactly this kind of lookup.

To add another platform, drop a new file in this folder following the
same NAME / check() contract and register it in EMAIL_CHECKERS below.
That mirrors the plugin pattern used by tools like holehe -- verify the
target site's current behavior yourself before trusting the result.
"""

from . import gravatar, github, mozilla

EMAIL_CHECKERS = [gravatar, github, mozilla]
