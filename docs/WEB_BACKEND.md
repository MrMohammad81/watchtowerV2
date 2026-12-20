# Web backend and interface

```
pip install -r requirements-web.txt
python3 run_web.py                    # http://127.0.0.1:8000
```

Add `data/auth.json` to `.gitignore` (it holds the password hash and the session signing key).

Open http://127.0.0.1:8000/ for the web interface (it needs a modern browser; it works on phones too).

## Interface

| Page | What it does |
|---|---|
| Overview | totals, latest subdomains, recent changes, which notification channels are configured |
| Company / domain (sidebar tree) | tabs Subdomains, New (24h), Updates; one search box, sortable columns, pagination, details panel, CSV export |
| Targets | add a company with its domains, add or remove domains, delete a company |
| Notifications | Telegram bot token and chat ID, Discord webhook URL |
| Settings | daily schedule and threads, resolver and wordlist paths, API keys, MongoDB address, external tool check, change password |

"Run scan" / "Stop scan" in the top bar start and stop a scan (the same `run_scan.py` that cron uses).
The page address keeps the search, sort and page, so a refresh or a copied link shows the same view.

### Preview with sample data

```
pip install -r requirements-dev.txt
python3 tests/dev_server.py            # http://127.0.0.1:8001  (demo / demo-password-1)
```

No MongoDB and no scan needed; the data disappears when it stops.

### Windows

The web interface runs on Windows. Install Python 3 from python.org and tick "Add python.exe to PATH",
then `py -m pip install -r requirements-web.txt` and `py run_web.py`. If Windows opens the Microsoft Store
instead, Python is not installed yet. Scanning itself (`run_scan.py`, puredns, massdns ...) needs Linux or macOS.

## First run

With no account, the server prints a one-time setup code in the terminal. Open
the printed address, enter the code and choose a username and a password (at
least 10 characters). The setup page disappears once the account exists.
After 5 wrong codes a new code is printed.

Without the web page:

```
python3 run_web.py --create-user
python3 run_web.py --reset-password   # also signs out every session
```

Password reset from the login page sends a six-digit code (valid 10 minutes,
5 tries) to Telegram or Discord, whichever is configured.

## Sessions

Sessions last 6 hours (`WATCHTOWER_SESSION_HOURS` changes it). After that the next click shows the sign-in page with a notice and, once you sign in, returns to the page you were on. The cookie is
HttpOnly and SameSite=Strict, and `Secure` when the request came over HTTPS.
Five wrong logins from one address lock it out for 10 minutes. Changing the
password signs out every other session.

By default the server listens on 127.0.0.1 only. To use it from elsewhere,
put it behind an HTTPS reverse proxy. The proxy must pass the `Host` header
unchanged: state-changing requests whose `Origin` differs from `Host` are refused.

## API (all need a session, except /api/auth/*)

| Route | Purpose |
|---|---|
| `GET /api/auth/state` | setup needed? signed in? session expired? |
| `POST /api/auth/setup` `login` `logout` `change-password` | account |
| `POST /api/auth/reset/request` `reset/confirm` | password reset by code |
| `GET /api/tree` | companies > domains with counts |
| `GET /api/overview` | numbers, recent changes, scan status, which channels are configured |
| `GET /api/subdomains` | table: `company`, `domain`, `q`, `sort`, `order`, `page`, `per_page` |
| `GET /api/new` | same, only the last `hours` (default 24) |
| `GET /api/updates` | changes: `company`, `domain`, `q`, `field`, `page`, `per_page` |
| `GET /api/export.csv` | all matches as CSV (`new_only=true` for the last 24 h) |
| `GET /api/scan/status` | running / last result |
| `POST /api/scan/start` `stop` | run or stop a scan (409 if one is already running / none is running) |
| `POST /api/targets` `{name, domains}` | add a company |
| `POST /api/targets/{company}/domains` `{domain}` | add a domain |
| `DELETE /api/targets/{company}/domains/{domain}` | remove a domain and its stored data |
| `DELETE /api/targets/{company}` | delete a company and its stored data |
| `GET` `PUT /api/schedule` | `{enabled, time "HH:MM", threads}` (cron needs Linux/macOS; threads work everywhere) |
| `GET` `PUT /api/settings` | `{values: {...}}`; secrets are never returned, only whether they are set |

Leave `company` out for every company, `domain` out for every domain of the company.
`sort` is one of `url status title size first_seen last_change`.

## Search (`q`)

```
status:403   status:4xx   tech:nginx   title:"admin panel"   url:api
size:>10kb   size:1k-5k   bruteforce:true   -status:404   admin
```

Terms are combined with AND, a leading `-` negates, values are matched
literally. Plain words match URL, title, tech or status. On `/api/updates`,
`status:`, `tech:`, `title:` match what the field changed to.

## Changing targets and settings

- Targets are written to `data/targets.yml` (YAML comments are not kept when it is rewritten) and
  removals also delete the data in MongoDB. Removing is refused while a scan is running.
  Domains may be pasted as URLs (`https://Example.com/path` becomes `example.com`).
- The schedule is one marked block in the crontab of the user running the server; the rest of the crontab is
  untouched. The block contains the `PATH` of the server process, so start the web server from a shell
  where the scan tools (httpx, puredns ...) are found. The thread count is not in the cron line.
- Notification, key and path settings are saved to `data/runtime.json` and apply from the next scan.

## Notes

- Company and domain names come from `data/targets.yml`. A name that is only in
  the database shows with underscores (`example_com`), because the scanner stores
  dots and dashes as underscores.
- CSV cells that start with `= + - @` get a leading `'` so spreadsheets do not run them.
- Page titles come from the scanned sites. Escape them when showing them in HTML.

## Tests

```
pip install -r requirements-dev.txt
python3 tests/test_phase2.py
```
