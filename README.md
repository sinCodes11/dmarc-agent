<div align="center">
  <img src="assets/banner.svg" width="100%"/>
</div>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-blue?style=flat-square" alt="python">
  <img src="https://img.shields.io/badge/email-SPF%20%2F%20DKIM%20%2F%20DMARC-ff0033?style=flat-square" alt="email">
  <img src="https://img.shields.io/badge/service-FastAPI-009688?style=flat-square" alt="service">
  <img src="https://img.shields.io/badge/license-All_rights_reserved-red?style=flat-square" alt="License: all rights reserved">
</p>

Audits a domain's email authentication (SPF, DKIM, DMARC) from live DNS, assigns a HIGH / MEDIUM / LOW risk level, and writes copy-paste DNS records, a staged DMARC rollout plan, and a plain-English explanation a business owner can read. It is built for the IT-provider workflow: run it on a client domain, send them the HTML report, then follow [RUNBOOK.md](RUNBOOK.md) from signed client to `p=reject`.

The repo has two parts: the `dmarc_agent` CLI (the analysis engine), and a FastAPI + static frontend SaaS wrapper around it in `backend/` and `frontend/`.

## Quick start (CLI)

```bash
pip install -r requirements.txt
python -m dmarc_agent analyze example.com                          # terminal report
python -m dmarc_agent analyze example.com --dkim-selector selector1
python -m dmarc_agent analyze example.com --format html --output report.html
python -m dmarc_agent verify-dkim selector1 example.com
python -m dmarc_agent parse-report aggregate.xml                   # DMARC aggregate (rua) report
python tests/test_regressions.py                                   # offline checks, no DNS needed
```

DKIM is only checked for a selector you supply. The tool never guesses selector names, so "no selector" is reported as *unknown*, not *missing*.

## How it was built with AI

- **Spec first.** Before any code, I wrote [CLAUDE.md](CLAUDE.md) with Claude: an 800-line operating spec covering RFC 7208/6376/7489 parsing rules, the risk-classification logic, the exact report sections, and hard prohibitions (never invent DKIM selectors or keys, never skip the `p=none` stage). The supporting specs (`spf-validator.md`, `dns-fetcher.md`, `dmarc-parser.md`, `report-generator.md`) cover one module each.
- **Implementation with Claude Code.** Claude Code built each module against the spec, and the modules cite it. For example, `risk_classifier.py` implements the spec's decision table line for line. Most commits were pair-written with Claude Code; in the git history they carry a `Co-Authored-By: Huey` trailer, my name for it.
- **From CLI to SaaS in a week (Feb 19–25, 2026).** I added the FastAPI backend, Stripe checkout, HubSpot lead push, auth, dashboard, billing webhook, scheduled rescans and Alembic migrations, then debugged the Railway deploy (Dockerfile `$PORT` handling, the asyncpg URL scheme, blocking DNS calls moved off the event loop).
- **Testing it on real domains.** Running it against a domain that is fully enforced (`p=reject`, `-all`) exposed two client-facing bugs. The report told the owner that spoofed mail was "flagged but not blocked", and the terminal renderer swallowed the `[selector]` and `[domain]` placeholders, printing the DNS name `._domainkey..`. Both are fixed, and each has a regression check in `tests/test_regressions.py`.

## Project Structure

```text
backend/
  main.py
  scanner.py
  emailer.py
  models.py
  requirements.txt
  .env.example
frontend/
  index.html
  results.html
  assets/
    style.css
    app.js
requirements.txt
README.md
```

## Local Development

1. Create and activate a virtual environment.
```bash
python3 -m venv .venv
source .venv/bin/activate
```

2. Install dependencies.
```bash
pip install -r requirements.txt
```

3. Configure environment variables.
```bash
cp backend/.env.example .env
# then edit .env
```

4. Run the backend.
```bash
uvicorn backend.main:app --reload
```

5. Open the app.
- Landing page: `http://127.0.0.1:8000/`
- Results page: `http://127.0.0.1:8000/results.html?scan_id=<id>`
- Health: `http://127.0.0.1:8000/health`

## Environment Variables

| Variable | Description |
|----------|-------------|
| `RESEND_API_KEY` | Resend email API key |
| `FROM_EMAIL` | Sender address for reports |
| `SCAN_CACHE_TTL_SECONDS` | Cache TTL (default: `3600`) |
| `ALLOWED_ORIGINS` | CORS origins (comma-separated, `*` for dev) |

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `POST /api/scan` | Initiate a domain scan |
| `GET /api/scan/{scan_id}` | Fetch scan results |
| `POST /api/scan/{scan_id}/report` | Email the report |
| `GET /health` | Health check |

## Railway Deployment

1. Push this repo to GitHub.
2. In Railway, create a new project from the repo.
3. Start command (or `Procfile`):
```bash
uvicorn backend.main:app --host 0.0.0.0 --port $PORT
```
4. Add environment variables from `backend/.env.example`.
5. Deploy and test `/health` then `/api/scan`.

## Notes

- Accounts, dashboard and scheduled rescans use PostgreSQL via SQLAlchemy and Alembic (`backend/alembic/`). Public signup is disabled, so accounts are created through Stripe checkout.
- The `dmarc_agent` package sits at the repo root so the Railway and Docker builds can import it.
- The hosted instance is not currently running.

## Author

**Daniel Gregg Jr**
- Portfolio: [daniel-eportfolio.web.app](https://daniel-eportfolio.web.app)
- LinkedIn: [linkedin.com/in/daniel-sin-1881ske89](https://linkedin.com/in/daniel-sin-1881ske89)
