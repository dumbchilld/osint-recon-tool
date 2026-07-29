"""
Web front end for the OSINT tool.

Design intent: this is a thin layer over the existing core/ + modules/
pipeline used by main.py — it does not duplicate scan logic, it just
drives the same functions from HTTP requests instead of argv, and adds
a web-appropriate version of the authorization gate (checkbox + typed
confirmation instead of stdin input()).

Accounts: a simple SQLite-backed username/password login (core/user_store.py).
Passwords are salted + hashed (PBKDF2), never stored or shown in plaintext
anywhere, including the admin panel.

State for in-progress scans is kept in memory (SCANS dict), which is fine
for a single-worker deployment (see DEPLOY.md) and a college-project scope.
"""

import os
import sys
import threading
import uuid
import datetime

from fastapi import FastAPI, Request, Form, Depends
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

# Make the project root (parent of webapp/) importable so we can reuse
# the exact same core/ and modules/ code the CLI uses.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.authorization import is_confirmation_valid, log_authorization, CONSENT_TEXT, CONFIRMATION_PHRASE
from core.aggregator import build_report_json
from core.report_builder import build_report
from core.user_store import init_db, create_user, verify_user, list_users
from modules.whois_lookup import get_whois
from modules.dns_lookup import get_dns_records
from modules.subdomain_enum import enum_subdomains
from modules.metadata_extract import extract_metadata
from modules.breach_lookup import check_breaches
from modules.social_footprint import discover_footprint
from modules.email_lookup import check_email_footprint
from modules.domain_extra import get_domain_extra
from ai.summarizer import summarize

BASE_DIR = os.path.dirname(__file__)

app = FastAPI(title="AI-Integrated OSINT Tool")
app.mount("/static", StaticFiles(directory=os.path.join(BASE_DIR, "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))

SECRET_KEY = os.environ.get("SESSION_SECRET", "dev-only-change-me-in-production")
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, same_site="lax")

ADMIN_KEY = os.environ.get("ADMIN_KEY", "")

init_db()

# scan_id -> scan state dict. In-memory by design — see module docstring.
SCANS: dict[str, dict] = {}

STEP_LABELS = [
    "WHOIS lookup",
    "DNS / SPF / DMARC checks",
    "IP, geolocation & server fingerprint",
    "Subdomain enumeration (crt.sh)",
    "Public document & image metadata",
    "Breach data lookup",
    "Organization social footprint",
    "Email account footprint",
    "AI risk summary",
]


def current_user(request: Request):
    return request.session.get("username")


def require_login(request: Request):
    user = current_user(request)
    if not user:
        return None
    return user


# ---------------------------------------------------------------- auth ----

@app.get("/signup", response_class=HTMLResponse)
def signup_form(request: Request):
    if current_user(request):
        return RedirectResponse(url="/")
    return templates.TemplateResponse("signup.html", {"request": request})


@app.post("/signup")
def signup_submit(request: Request, username: str = Form(...), email: str = Form(""), password: str = Form(...)):
    ok, msg = create_user(username, email, password)
    if not ok:
        return templates.TemplateResponse("signup.html", {"request": request, "error": msg}, status_code=400)
    request.session["username"] = username.strip().lower()
    return RedirectResponse(url="/", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    if current_user(request):
        return RedirectResponse(url="/")
    return templates.TemplateResponse("login.html", {"request": request})


@app.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    if not verify_user(username, password):
        return templates.TemplateResponse("login.html", {
            "request": request, "error": "Incorrect username or password.",
        }, status_code=400)
    request.session["username"] = username.strip().lower()
    return RedirectResponse(url="/", status_code=303)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login")


@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request, key: str = ""):
    if not ADMIN_KEY or key != ADMIN_KEY:
        return PlainTextResponse("Not authorized. Append ?key=<ADMIN_KEY> (set via the ADMIN_KEY env var).", status_code=403)
    return templates.TemplateResponse("admin_users.html", {"request": request, "users": list_users()})


# ---------------------------------------------------------------- about ----

@app.get("/about", response_class=HTMLResponse)
def about(request: Request):
    return templates.TemplateResponse("about.html", {"request": request, "user": current_user(request)})

@app.get("/how-it-works", response_class=HTMLResponse)
def how_it_works(request: Request):
    return templates.TemplateResponse("how_it_works.html", {"request": request, "user": current_user(request)})

# ------------------------------------------------------------- pipeline ----

def _new_scan_state(domain: str, email: str | None, owner: str) -> dict:
    steps = list(STEP_LABELS)
    if not email:
        steps = [s for s in steps if s != "Email account footprint"]
    return {
        "domain": domain,
        "email": email,
        "owner": owner,
        "status": "running",
        "steps": [{"label": s, "done": False} for s in steps],
        "findings": None,
        "ai_summary": None,
        "report_md": None,
        "error": None,
        "created_at": datetime.datetime.utcnow().isoformat() + "Z",
    }

def _mark_done(scan_id: str, label: str) -> None:
    for step in SCANS[scan_id]["steps"]:
        if step["label"] == label:
            step["done"] = True


def run_pipeline(scan_id: str) -> None:
    state = SCANS[scan_id]
    domain = state["domain"]
    email = state["email"]
    try:
        whois_data = get_whois(domain)
        _mark_done(scan_id, "WHOIS lookup")

        dns_data = get_dns_records(domain)
        _mark_done(scan_id, "DNS / SPF / DMARC checks")

        domain_extra = get_domain_extra(domain)
        _mark_done(scan_id, "IP, geolocation & server fingerprint")

        subdomain_data = enum_subdomains(domain)
        _mark_done(scan_id, "Subdomain enumeration (crt.sh)")

        metadata_data = extract_metadata(domain)
        _mark_done(scan_id, "Public document & image metadata")

        breach_data = check_breaches(domain)
        _mark_done(scan_id, "Breach data lookup")

        social_data = discover_footprint(domain)
        _mark_done(scan_id, "Organization social footprint")

        email_footprint = None
        if email:
            email_footprint = check_email_footprint(email)
            _mark_done(scan_id, "Email account footprint")

        findings = build_report_json(
            domain, whois_data, dns_data, subdomain_data,
            metadata_data, breach_data, social_data,
            email_footprint=email_footprint,
            domain_extra=domain_extra,
        )
        state["findings"] = findings

        try:
            ai_summary = summarize(findings)
        except RuntimeError as e:
            ai_summary = f"*(AI summary unavailable — {e})*"
        _mark_done(scan_id, "AI risk summary")

        state["ai_summary"] = ai_summary
        state["report_md"] = build_report(domain, findings, ai_summary)
        state["status"] = "done"
    except Exception as e:
        state["status"] = "error"
        state["error"] = str(e)


# --------------------------------------------------------------- routes ----

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse(url="/login")
    return templates.TemplateResponse("index.html", {
        "request": request,
        "user": user,
        "consent_domain": CONSENT_TEXT["domain"],
        "consent_email": CONSENT_TEXT["email"],
        "phrase": CONFIRMATION_PHRASE,
    })


@app.post("/scan")
def start_scan(
    request: Request,
    domain: str = Form(...),
    email: str = Form(""),
    domain_confirm: str = Form(""),
    email_confirm: str = Form(""),
):
    user = current_user(request)
    if not user:
        return RedirectResponse(url="/login")

    domain = domain.strip().lower().replace("https://", "").replace("http://", "").strip("/")
    email = email.strip()

    if not is_confirmation_valid(domain_confirm):
        return templates.TemplateResponse("index.html", {
            "request": request,
            "user": user,
            "consent_domain": CONSENT_TEXT["domain"],
            "consent_email": CONSENT_TEXT["email"],
            "phrase": CONFIRMATION_PHRASE,
            "error": f"Type '{CONFIRMATION_PHRASE}' exactly in the domain authorization box to proceed.",
        }, status_code=400)

    if email and not is_confirmation_valid(email_confirm):
        return templates.TemplateResponse("index.html", {
            "request": request,
            "user": user,
            "consent_domain": CONSENT_TEXT["domain"],
            "consent_email": CONSENT_TEXT["email"],
            "phrase": CONFIRMATION_PHRASE,
            "error": f"You entered an email — type '{CONFIRMATION_PHRASE}' in the email authorization box too, or leave the email field blank.",
        }, status_code=400)

    log_authorization(domain, "domain", source=f"web:{user}")
    if email:
        log_authorization(email, "email", source=f"web:{user}")

    scan_id = uuid.uuid4().hex[:12]
    SCANS[scan_id] = _new_scan_state(domain, email or None, owner=user)

    thread = threading.Thread(target=run_pipeline, args=(scan_id,), daemon=True)
    thread.start()

    return RedirectResponse(url=f"/scan/{scan_id}", status_code=303)


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
def scan_progress(request: Request, scan_id: str):
    if not current_user(request):
        return RedirectResponse(url="/login")
    state = SCANS.get(scan_id)
    if not state:
        return RedirectResponse(url="/")
    return templates.TemplateResponse("progress.html", {
        "request": request, "scan_id": scan_id, "domain": state["domain"], "email": state["email"],
    })


@app.get("/api/scan/{scan_id}/status")
def scan_status(request: Request, scan_id: str):
    if not current_user(request):
        return JSONResponse({"error": "not authenticated"}, status_code=401)
    state = SCANS.get(scan_id)
    if not state:
        return JSONResponse({"error": "unknown scan_id"}, status_code=404)
    return {
        "status": state["status"],
        "steps": state["steps"],
        "error": state["error"],
    }


@app.get("/scan/{scan_id}/report", response_class=HTMLResponse)
def scan_report(request: Request, scan_id: str):
    if not current_user(request):
        return RedirectResponse(url="/login")
    state = SCANS.get(scan_id)
    if not state:
        return RedirectResponse(url="/")
    if state["status"] != "done":
        return RedirectResponse(url=f"/scan/{scan_id}")

    findings = state["findings"]
    return templates.TemplateResponse("report.html", {
        "request": request,
        "scan_id": scan_id,
        "domain": state["domain"],
        "email": state["email"],
        "findings": findings,
        "ai_summary": state["ai_summary"],
    })


@app.get("/scan/{scan_id}/report.md")
def scan_report_md(request: Request, scan_id: str):
    if not current_user(request):
        return RedirectResponse(url="/login")
    state = SCANS.get(scan_id)
    if not state or state["status"] != "done":
        return JSONResponse({"error": "report not ready"}, status_code=404)
    return PlainTextResponse(state["report_md"], media_type="text/markdown")
@app.get("/history", response_class=HTMLResponse)
def scan_history(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse(url="/login")
    my_scans = [
        {"scan_id": sid, **state}
        for sid, state in SCANS.items()
        if state.get("owner") == user
    ]
    my_scans.sort(key=lambda s: s["created_at"], reverse=True)
    return templates.TemplateResponse("history.html", {
        "request": request, "scans": my_scans, "user": user,
    })
