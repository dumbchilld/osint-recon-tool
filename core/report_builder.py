"""
Builds the final combined report: raw technical findings + AI executive summary.
Output is Markdown (renders cleanly, easy to screenshot or convert to PDF).
"""

import json
import os


def build_report(domain: str, findings: dict, ai_summary: str) -> str:
    lines = []
    lines.append(f"# OSINT Risk Brief: {domain}")
    lines.append(f"\n*Scan time (UTC):* {findings.get('scan_time_utc')}\n")

    lines.append("## Executive Summary (AI-generated)\n")
    lines.append(ai_summary.strip())
    lines.append("")

    lines.append("## Technical Findings\n")

    lines.append("### WHOIS\n")
    lines.append("```json")
    lines.append(json.dumps(findings.get("whois", {}), indent=2))
    lines.append("```\n")

    lines.append("### DNS Records (incl. SPF / DMARC)\n")
    lines.append("```json")
    lines.append(json.dumps(findings.get("dns", {}), indent=2))
    lines.append("```\n")

    if "domain_extra" in findings:
        lines.append("### IP, Geolocation & Server Fingerprint\n")
        lines.append("```json")
        lines.append(json.dumps(findings["domain_extra"], indent=2))
        lines.append("```\n")

    sub = findings.get("subdomains", {})
    lines.append(f"### Subdomains (via crt.sh) — {sub.get('count', 0)} found\n")
    for name in sub.get("subdomains", []):
        lines.append(f"- {name}")
    if sub.get("error"):
        lines.append(f"\n*Error:* {sub['error']}")
    lines.append("")

    lines.append("### Public Document/Image Metadata\n")
    lines.append("```json")
    lines.append(json.dumps(findings.get("metadata_findings", {}), indent=2))
    lines.append("```\n")

    lines.append("### Breach Data Lookup\n")
    lines.append("```json")
    lines.append(json.dumps(findings.get("breach_findings", {}), indent=2))
    lines.append("```\n")

    lines.append("### Social / Email Footprint\n")
    lines.append("```json")
    lines.append(json.dumps(findings.get("social_footprint", {}), indent=2))
    lines.append("```\n")

    if "email_footprint" in findings:
        ef = findings["email_footprint"]
        lines.append(f"### Email Account Footprint — {ef.get('email')}\n")
        lines.append(f"*{ef.get('accounts_found', 0)} of {ef.get('checkers_run', 0)} checked platforms show a registered account.*\n")
        for r in ef.get("results", []):
            mark = {"True": "✅ registered", "False": "— not found", "None": "? inconclusive"}[str(r.get("exists"))]
            lines.append(f"- **{r['platform']}**: {mark} — {r['detail']}")
        lines.append(f"\n*{ef.get('note', '')}*\n")

    return "\n".join(lines)


def save_report(domain: str, report_text: str, out_dir: str = "reports") -> str:
    os.makedirs(out_dir, exist_ok=True)
    safe_name = domain.replace(".", "_")
    path = os.path.join(out_dir, f"{safe_name}_report.md")
    with open(path, "w") as f:
        f.write(report_text)
    return path