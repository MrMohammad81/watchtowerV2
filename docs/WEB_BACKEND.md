# Web backend notes

The web interface is served by `run_web.py` (FastAPI + uvicorn). Address and port come from `data/web.json`
(written by the installer); `--host`, `--port`, `--ssl-certfile`, `--ssl-keyfile` override them.

Account: `python run_web.py --create-user` / `--reset-password` (run as the service user).
Sessions last 6 hours (`WATCHTOWER_SESSION_HOURS`). Everything under `/api` except `/api/auth/*` needs a session.

## API

| Route | Purpose |
|---|---|
| `GET /api/auth/state` | setup needed? signed in? session expired? |
| `POST /api/auth/setup` `login` `logout` `change-password` | account |
| `POST /api/auth/reset/request` `reset/confirm` | password reset by a code sent to Telegram/Discord |
| `GET /api/onboarding`, `POST /api/onboarding/{keys\|notifications}` | first-run guide |
| `GET /api/tree` | companies > domains with counts |
| `GET /api/overview` | numbers, recent changes, scan status, notification channels |
| `GET /api/subdomains`, `/api/new`, `/api/updates` | tables: `company`, `domain`, `q`, `sort`, `order`, `page`, `per_page` |
| `GET /api/export.csv` | all matches as CSV |
| `GET /api/scan/status` | state, last result, `problems` (why a scan cannot start) |
| `POST /api/scan/start` `stop` | run or stop a scan (409 `cannot_scan`, `scan_running`, `not_running`) |
| `POST /api/targets`, `/api/targets/{company}/domains` | add a company / a domain (needs the first-run guide to be finished) |
| `DELETE /api/targets/{company}[/domains/{domain}]` | remove (and delete the stored data); refused during a scan |
| `GET`/`PUT /api/schedule` | daily time, enabled, threads (cron needs Linux/macOS) |
| `GET`/`PUT /api/settings` | API keys, tokens, paths, threads; secrets are never returned |
| `GET /api/update[?check=true]`, `POST /api/update/apply` | version, check GitHub, update and restart |

## Search (`q`)

`status:403  status:4xx  tech:nginx  title:"admin panel"  url:api  size:>10kb  size:1k-5k  bruteforce:true  -status:404  word`

Terms are ANDed, a leading `-` negates, values are matched literally.

## Notes

- Company and domain names are taken from `data/targets.yml`; names that exist only in MongoDB show with underscores.
- The database address is set by the installer (`MONGO_URI` in `data/runtime.json`) and cannot be changed from the web.
- Removing data is refused while a scan runs; adding is allowed.
