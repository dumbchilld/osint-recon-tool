"""
Sends structured OSINT findings to Gemini and gets back a prioritized,
plain-English risk summary. Uses Google AI Studio's free tier.
"""

import json
import os
import google.generativeai as genai

SYSTEM_PROMPT = """You are a security analyst producing an executive risk brief \
from passive OSINT reconnaissance findings.

Given structured JSON findings for a domain, do the following:
1. Identify the TOP 3 exposure risks, ranked by severity (High/Medium/Low).
2. Flag concrete anomalies (e.g. missing SPF/DMARC records, unusually many \
exposed subdomains, WHOIS privacy not enabled, stale registration data).
3. Write a short plain-English summary (3-5 sentences) suitable for a \
non-technical stakeholder, avoiding jargon.

Do not speculate beyond what is in the provided data. If a field is missing \
or errored, note it as "unknown" rather than guessing."""


def summarize(findings: dict, model_name: str = "gemini-flash-latest") -> str:
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError(
            "GEMINI_API_KEY environment variable is not set. "
            "Get a free key at https://aistudio.google.com before running."
        )

    genai.configure(api_key=api_key)
    model = genai.GenerativeModel(model_name=model_name, system_instruction=SYSTEM_PROMPT)

    prompt = f"Here are the OSINT findings as JSON:\n\n{json.dumps(findings, indent=2)}"
    response = model.generate_content(prompt)

    return response.text