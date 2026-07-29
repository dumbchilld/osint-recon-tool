# Deploying (free) — Render

1. Push this repo to GitHub.
2. On https://render.com → New → Web Service → connect the repo.
   Render auto-detects `render.yaml`; otherwise set manually:
   - Build command: `pip install -r requirements.txt`
   - Start command: `uvicorn webapp.app:app --host 0.0.0.0 --port $PORT --workers 1`
3. Add environment variables:
   - `GEMINI_API_KEY` (free key: https://aistudio.google.com). Without it, scans still run — the AI summary section just says it's unavailable.
   - `SESSION_SECRET` — any long random string, used to sign login session cookies. **Set this in production** (a default is used locally, but don't ship that default live).
   - `ADMIN_KEY` — a password of your choosing. Visiting `/admin/users?key=<ADMIN_KEY>` shows everyone who's signed up (username/email/signup time only — passwords are never retrievable, even by you).
4. Deploy. Free tier spins down when idle, so the first request after a
   while takes ~30-60s to wake up.

Keep `--workers 1`: scan state lives in memory (see webapp/app.py docstring),
so multiple workers would each have their own copy and progress polling
would break. Fine for a single-instance free-tier deployment / college
project; a real multi-user deployment would move SCANS into Redis/a DB.

## Running locally
```
pip install -r requirements.txt
uvicorn webapp.app:app --reload
```
Visit http://127.0.0.1:8000
