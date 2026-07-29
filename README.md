# AI-Integrated OSINT Tool (v1)

A passive reconnaissance tool that consolidates WHOIS, DNS/SPF/DMARC, and
subdomain enumeration into a single dashboard, then uses an AI model
(Claude) to summarize the findings into a plain-English risk brief for
non-technical stakeholders.

## Scope & Authorized Use

**This tool must only be run against domains you own, or have explicit
written permission to assess** (e.g. lab environments, CTF targets, or a
signed authorization letter from the target organization). Every scan
requires a typed confirmation before it runs, and that confirmation is
logged to `authorization_forms/log.txt`. See
`authorization_forms/sample_authorization_form.md` for the scope template
used before each scan.

## What v1 includes

- WHOIS lookup
- DNS record lookup (A, MX, TXT, NS) + explicit SPF and DMARC presence checks
- Subdomain enumeration via public certificate transparency logs (crt.sh) —
  fully passive, does not touch target infrastructure
- AI-generated executive risk summary (top 3 risks, anomalies, plain-English
  brief) via the Claude API
- Combined technical + AI-narrative Markdown report

## What v1 does not include (planned next iteration)

- Public metadata extraction from documents/websites
- Public breach-data lookups (HIBP's domain-search API now requires a paid
  key — needs a decision on whether to include before building)
- Social/email footprint discovery

These are stubbed in the output JSON as `"status": "not implemented in v1"`
rather than silently omitted, so the report is honest about its own
coverage.

## Setup

```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=your_key_here   # get one at console.anthropic.com
```

## Usage

```bash
python main.py example-lab-target.com
```

You'll be prompted to confirm authorization before anything runs:

```
============================================================
TARGET: example-lab-target.com
You must own this domain, or hold explicit written
permission (signed authorization letter, lab environment,
or CTF target) to run this scan.
============================================================
Type 'I CONFIRM' to proceed, anything else to abort:
```

The report is saved to `reports/<domain>_report.md`.

## Architecture

```
1. Confirm authorization (core/authorization.py)
2. Run passive collection modules (modules/*.py)
3. Normalize findings into structured JSON (core/aggregator.py)
4. Send JSON to Claude for risk summarization (ai/summarizer.py)
5. Render combined technical + AI report (core/report_builder.py)
```

## AI Integration Approach

The structured findings JSON is passed to Claude with a system prompt
instructing it to act as a security analyst: identify the top 3 exposure
risks, flag concrete anomalies (e.g. missing SPF/DMARC), and write a
plain-English summary for non-technical stakeholders. The prompt
explicitly instructs the model not to speculate beyond the provided data.

## Sample Output

See `reports/example-lab-target_com_report.md` for a sample report
(generated with mock findings, for demonstration — a real scan will
populate this with live data).

## Known Limitations

- WHOIS data structure varies significantly by TLD and registrar; some
  fields may come back as `None` for certain domains.
- crt.sh is a free public service with no SLA and can occasionally be slow
  or rate-limited.
- The AI summary quality depends on the completeness of upstream findings —
  garbage in, garbage out.

## Web app + email footprint module (v2)

**New:** a FastAPI web UI (`webapp/`) over the same scan pipeline, plus an
optional email account-footprint check (`modules/email_lookup.py`) inspired
by tools like [holehe](https://github.com/megadose/holehe) — it checks a
handful of providers' own public "does this email have an account" signals
(Gravatar, GitHub public search, Mozilla accounts). See that module's
docstring for why only three platforms are wired up rather than dozens:
guessing at unofficial endpoints produces unreliable results, which is worse
than no result in an OSINT tool.

Because an email lookup targets a specific person rather than an
organization's infrastructure, the web form requires a **second**, separately
typed authorization confirmation before it will run — see
`core/authorization.py`.

Run locally:
```
pip install -r requirements.txt
uvicorn webapp.app:app --reload
```
Free deployment instructions: see `DEPLOY.md`.
