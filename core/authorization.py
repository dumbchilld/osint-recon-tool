"""
Authorization gate.

Every scan MUST pass through an authorization check before any collection
module runs. This is intentionally simple and hard to bypass: it requires
an exact typed confirmation and writes a timestamped log entry so there's
evidence of the authorized-scope process (see brief, Evaluation Criteria).

Domain scans and email lookups get separate consent text, because they
carry different risk: a domain scan touches an organization's public
infrastructure; an email lookup touches a specific person's account
footprint and is far more easily misused for stalking or harassment.
"""

import datetime
import os

LOG_PATH = os.path.join(os.path.dirname(__file__), "..", "authorization_forms", "log.txt")

CONFIRMATION_PHRASE = "I CONFIRM"

CONSENT_TEXT = {
    "domain": (
        "You must own this domain, or hold explicit written permission "
        "(signed authorization letter, lab environment, or CTF target) "
        "to run this scan."
    ),
    "email": (
        "You must be the owner of this email address, or hold the "
        "explicit, informed consent of the person it belongs to, to run "
        "this lookup. Do not use this against someone without their "
        "knowledge -- account-enumeration results can be misused to "
        "stalk or harass a real person."
    ),
}


def is_confirmation_valid(confirmed_text: str) -> bool:
    return (confirmed_text or "").strip() == CONFIRMATION_PHRASE


def log_authorization(target: str, target_type: str, source: str = "cli") -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    with open(LOG_PATH, "a") as f:
        f.write(
            f"{timestamp} | target={target} | type={target_type} | "
            f"confirmed_by=operator | source={source}\n"
        )


def confirm_authorization(target: str, target_type: str = "domain") -> bool:
    """CLI flow: prompts on stdin. Used by main.py."""
    print("=" * 60)
    print(f"TARGET: {target} ({target_type})")
    print(CONSENT_TEXT.get(target_type, CONSENT_TEXT["domain"]))
    print("=" * 60)

    resp = input(f"Type '{CONFIRMATION_PHRASE}' to proceed, anything else to abort: ")

    if not is_confirmation_valid(resp):
        print("Authorization not confirmed. Aborting scan.")
        return False

    log_authorization(target, target_type, source="cli")
    print("Authorization confirmed and logged. Proceeding.\n")
    return True
