#!/usr/bin/env python3
"""
AI-Integrated OSINT Tool — main entry point.

Usage:
    python main.py example.com
"""

import sys

from core.authorization import confirm_authorization
from core.aggregator import build_report_json
from core.report_builder import build_report, save_report
from modules.whois_lookup import get_whois
from modules.dns_lookup import get_dns_records
from modules.subdomain_enum import enum_subdomains
from modules.metadata_extract import extract_metadata
from modules.breach_lookup import check_breaches
from modules.social_footprint import discover_footprint
from modules.email_lookup import check_email_footprint
from ai.summarizer import summarize


def run_scan(domain: str, email: str | None = None) -> None:
    if not confirm_authorization(domain, target_type="domain"):
        sys.exit(1)

    email_footprint = None
    if email:
        if not confirm_authorization(email, target_type="email"):
            sys.exit(1)

    print(f"[1/7] Running WHOIS lookup on {domain}...")
    whois_data = get_whois(domain)

    print(f"[2/7] Running DNS + SPF/DMARC checks on {domain}...")
    dns_data = get_dns_records(domain)

    print(f"[3/7] Enumerating subdomains via crt.sh for {domain}...")
    subdomain_data = enum_subdomains(domain)

    print(f"[4/7] Extracting public document/image metadata for {domain}...")
    metadata_data = extract_metadata(domain)

    print(f"[5/7] Checking public breach data for {domain}...")
    breach_data = check_breaches(domain)

    print(f"[6/7] Discovering public social/email footprint for {domain}...")
    social_data = discover_footprint(domain)

    if email:
        print(f"[6b/7] Checking account footprint for {email}...")
        email_footprint = check_email_footprint(email)

    findings = build_report_json(
        domain, whois_data, dns_data, subdomain_data,
        metadata_data, breach_data, social_data,
        email_footprint=email_footprint,
    )

    print("[7/7] Sending findings to AI model for risk summary...")
    try:
        ai_summary = summarize(findings)
    except RuntimeError as e:
        print(f"  Skipping AI summary: {e}")
        ai_summary = "*(AI summary unavailable — GEMINI_API_KEY not set)*"

    report_text = build_report(domain, findings, ai_summary)
    path = save_report(domain, report_text)

    print(f"\nDone. Report saved to: {path}")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        print("Usage: python main.py <domain> [email]")
        sys.exit(1)

    target_email = sys.argv[2] if len(sys.argv) == 3 else None
    run_scan(sys.argv[1], email=target_email)