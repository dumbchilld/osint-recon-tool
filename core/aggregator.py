"""
Merges individual module outputs into a single structured findings JSON.
This is the object handed to the AI summarizer and the report builder.
"""

import datetime


def build_report_json(
    domain: str,
    whois_data: dict,
    dns_data: dict,
    subdomain_data: dict,
    metadata_data: dict,
    breach_data: dict,
    social_data: dict,
    email_footprint: dict | None = None,
    domain_extra: dict | None = None,
) -> dict:
    report = {
        "target": domain,
        "scan_time_utc": datetime.datetime.utcnow().isoformat() + "Z",
        "whois": whois_data,
        "dns": dns_data,
        "subdomains": subdomain_data,
        "metadata_findings": metadata_data,
        "breach_findings": breach_data,
        "social_footprint": social_data,
    }
    if email_footprint is not None:
        report["email_footprint"] = email_footprint
    if domain_extra is not None:
        report["domain_extra"] = domain_extra
    return report