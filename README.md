<div align="center">

# 🛡️ Watchtower

**Subdomain and network discovery with change monitoring, in one web interface.**

Find every subdomain of the companies you watch, see which ones are alive, and get told the moment something new appears or something changes.

</div>

[![English](https://img.shields.io/badge/Language-English-blue?style=for-the-badge)](README.md) [![Persion](https://img.shields.io/badge/Language-%D9%81%D8%A7%D8%B1%D8%B3%DB%8C-green?style=for-the-badge)](README.fa.md)


---

## Contents

- [What it does](#-what-it-does)
- [Network recon](#-network-recon)
- [Features](#-features)
- [The web interface](#-the-web-interface)
- [Where the data comes from](#-where-the-data-comes-from)
- [Tools and libraries used](#-tools-and-libraries-used)
- [Installation](#-installation)
- [First run](#-first-run)
- [Using Watchtower](#-using-watchtower)
- [Command line](#-command-line)
- [Notifications](#-notifications)
- [Updating](#-updating)
- [Security and HTTPS](#-security-and-https)
- [Files, data and backups](#-files-data-and-backups)
- [Troubleshooting](#-troubleshooting)
- [Project structure](#-project-structure)
- [Tests](#-tests)
- [Author](#-author)

---

## 🔎 What it does

You give Watchtower **companies**, and each company has one or more **domains**. For every domain it:

1. collects subdomains from 10 passive sources and from DNS brute force,
2. resolves them (`massdns`, `dnsx`) and probes the live ones with `httpx` (status code, title, technologies, page size),
3. stores the result in MongoDB,
4. compares it with the previous scan and tells you (Telegram / Discord) about **new subdomains** and about **changes** in status, title, technologies or DNS-brute-force findings.

Everything is managed from a web page. A scan can run once a day by itself, or whenever you press **Run scan**.

```
 targets.yml ──► sources + brute force ──► resolve ──► httpx ──► MongoDB ──► changes ──► Telegram / Discord
   (web UI)         (10 + puredns)       massdns/dnsx   status/title/tech/size     (new / updated)
```

## 🛰️ Network recon

Each company can also have **networks**: single IPs, CIDR ranges (IPv4 and IPv6) and ASNs. Network recon is separate from the domain scan (its own lock, schedule and data) and is shown in violet in the interface.

```
scope ─► passive (InternetDB, reverse DNS) ─► naabu top 100 ─► nmap / tlsx / httpx
      ─► names and virtual hosts ─► possible CVEs ─► changes ─► Telegram / Discord
```

**Adding scope** (Targets → company → Network): one entry per line, `value` or `label | value`, for example `office | 198.51.100.0/24`. An ASN is only recorded; press **Show prefixes** and add the ones the program lists. **Exclude** takes IPs, CIDRs and domain names. Domain exclusions apply to network recon only, not to the domain scan.

| Step | What happens |
|---|---|
| Passive | Shodan InternetDB and reverse DNS. Nothing is sent to IPv4 hosts; DNS queries are still made. |
| Ports | `naabu` top 100 plus ports already known, in /24 blocks, resumable. A port missed twice in a row is closed. |
| Services | `nmap -sV`, `tlsx` and `httpx` on open ports only; repeated every 7 days. |
| Names | PTR, certificates, redirects and known domains. In-scope names join the next domain scan. Out-of-scope names get no HTTP request. |
| CVEs | Shodan CVEDB by product version, with KEV and EPSS. **A version match is a lead, not a confirmed vulnerability.** |
| Priority | high: KEV, database or login/admin page. medium: CVSS ≥ 7, remote access or file share. low: the rest. |

**IPv6** ranges are too large to sweep. Addresses come from AAAA records and a reverse-DNS tree walk; active scans also try the first 256 addresses of each /64 found. The server needs working IPv6.

**Running it:** the **Network scan** button (next to Run scan) scans every company; a company page has **Start scan**; a host page has **Full port scan**. Set how often it runs in **Settings → Network scan schedule** (daily, every 2 or 3 days, weekly, monthly), with the packets-per-second limit.

**Search:** an IP, a domain, a port, `priority:high`, `tag:database`, `tag:kev` or a CVE number.

> Scan only what the program authorises, and check its rules for rate limits before an active scan.

## ✨ Features

- **One-command installer** that checks every requirement first and only installs what is missing (system packages, Python, scanning tools, MongoDB).
- **Runs as a service**: starts on boot, restarts if it stops, status with `systemctl`.
- **Web interface** (works on desktop, tablet and phone): overview, searchable and paginated subdomain tables, change history, targets, notifications and settings.
- **One search box** for everything: `status:403 tech:nginx -title:login size:>10kb bruteforce:true`.
- **Daily schedule** written into cron by the interface, with a **thread** setting (default 1). A scheduled run is skipped if a scan is still running.
- **Run scan / Stop scan** buttons. The button stays off, and says why, until the database works, a domain exists and the required tools are installed.
- **Page size** (`Content-Length`) stored for every live subdomain. Size changes are stored quietly and are not reported as updates, because dynamic pages change size all the time.
- **Change tracking**: status, title and technology changes are saved with the old and the new value.
- **DNS brute-force findings are kept and marked**, and can be filtered.
- **Guided first run**: API keys → notifications → add your first company.
- **Update button** in Settings that pulls the new version from GitHub and restarts Watchtower.
- **CSV export** of any filtered list.
- **Login** with a one-time setup code, 6-hour sessions, password reset by Telegram/Discord code or from the server.
- The classic **command line** (`watchtower ...`) still works.

## 🖥️ The web interface

| Page | What you do there |
|---|---|
| **Overview** | Totals, latest subdomains, recent changes, whether notifications are set up, and why a scan cannot start if it cannot. |
| **Company / domain** (sidebar tree) | Three tabs: **Subdomains**, **New (24h)**, **Updates**. Search, sort by any column, page through results, open a details panel, export CSV. Click a URL to open the site. |
| **Network** (inside a company) | Hosts, ports, services, certificates, names and possible CVEs; host history; CSV export. |
| **Targets** | Add a company with its domains and networks, add or remove them, delete a company. Domains can be pasted as URLs (`https://Example.com/path` becomes `example.com`). |
| **Notifications** | Telegram bot token + chat ID, Discord webhook. |
| **Settings** | Daily schedule and threads, API keys, wordlist/resolver paths, installed-tool check and install, network scan schedule, **updates**, change password. |

The top bar shows the scan state (idle / scanning / last result) and holds **Run scan** and **Stop scan**.

Fonts (Inter and JetBrains Mono) are loaded from Google Fonts; without internet access the page falls back to the system fonts and works the same.

## 🌐 Where the data comes from

**10 passive sources + 1 active method**

| # | Source | Needs a key? |
|---|---|---|
| 1 | [crt.sh](https://crt.sh) certificate transparency | no |
| 2 | [subfinder](https://github.com/projectdiscovery/subfinder) (many sources inside) | optional provider keys |
| 3 | [DNSDumpster](https://dnsdumpster.com) API | yes (DNSDumpster key) |
| 4 | [github-subdomains](https://github.com/gwen001/github-subdomains) (code search) | yes (GitHub token) |
| 5 | [Shodan](https://www.shodan.io) through `shosubgo` | yes (Shodan key) |
| 6 | [urlscan.io](https://urlscan.io) | no |
| 7 | [RapidDNS](https://rapiddns.io) | no |
| 8 | [subdomain.center](https://subdomain.center) | no |
| 9 | [Chaos](https://chaos.projectdiscovery.io) by ProjectDiscovery | yes (Chaos key) |
| 10 | [Wayback Machine](https://web.archive.org) (URLs seen in the past) | no |
| + | **DNS brute force** with `puredns` and a wordlist (top 20,000 names by default) | no |

Sources that need a key are skipped (with a log line) when the key is empty. Add the keys you have in **Settings → API keys**.

## 🧰 Tools and libraries used

**External tools**, installed by the installer:

| Tool | Used for |
|---|---|
| [subfinder](https://github.com/projectdiscovery/subfinder) | passive subdomain discovery |
| [chaos-client](https://github.com/projectdiscovery/chaos-client) | Chaos dataset |
| [dnsx](https://github.com/projectdiscovery/dnsx) | DNS resolution checks |
| [httpx](https://github.com/projectdiscovery/httpx) | status code, title, technologies, page size |
| [puredns](https://github.com/d3mondev/puredns) | DNS brute force |
| [massdns](https://github.com/blechschmidt/massdns) | fast bulk DNS resolution |
| [shosubgo](https://github.com/incogbyte/shosubgo) | Shodan subdomains |
| [github-subdomains](https://github.com/gwen001/github-subdomains) | subdomains found in GitHub code |
| [naabu](https://github.com/projectdiscovery/naabu) | network port discovery (needs `libpcap-dev`) |
| [nmap](https://nmap.org) | service and version detection |
| [tlsx](https://github.com/projectdiscovery/tlsx) | TLS certificates |
| `curl` | virtual host checks |

Network recon also asks three free services: Shodan InternetDB, Shodan CVEDB and RIPEstat. InternetDB is free for non-commercial use; check its terms for your case.

**Python packages (7):** `requests`, `pymongo`, `PyYAML`, `colorama`, `tldextract` (scanner) and `fastapi`, `uvicorn` (web interface).

**Other components:** MongoDB (storage), cron (schedule), systemd (service), git (updates). The web interface itself is plain HTML, CSS and JavaScript: no build step and no front-end framework.

## 📦 Installation

### Requirements

- A Linux server or VM with **Debian 12, Ubuntu 22.04 or Ubuntu 24.04** (MongoDB 8.0), or Ubuntu 20.04 / Debian 11 (MongoDB 7.0). The installer uses `apt`; on other systems install the requirements by hand and run the installer with `--skip-system --skip-tools --db-mode existing`.
- Root access (`sudo`), internet access, about 2 GB of free disk space.
- A CPU with **AVX** if MongoDB is installed on the same machine (MongoDB 5+ needs it; almost every modern VPS has it).
- On Windows or macOS: use a Linux VM or WSL2. The scanning tools and cron are Linux-only.

### Install

```bash
git clone https://github.com/MrMohammad81/watchtowerV2.git
cd watchtowerV2
sudo bash install.sh
```

(`bash install.sh` works even if the file lost its execute permission, which happens when a repository passes through Windows.)

Cloning with `git` matters: it is what lets the **Update** button work later. (Downloaded a ZIP instead? The installer will ask for the GitHub address and connect the folder to it.)

The installer shows what it finds and only installs what is missing:

| Step | What it checks, and installs if missing |
|---|---|
| 1. System packages | `git`, `curl`, `make`, `gcc`, `python3-venv`, `cron`, `nmap`, `libpcap-dev`, CA certificates |
| 2. Python | a virtual environment in `.venv` and the Python packages |
| 3. Scanning tools | the 9 Go tools (builds them with a temporary Go toolchain that is removed afterwards) and `massdns` (built from source) |
| 4. Wordlist | `config/wordlist.txt` (SecLists top 20,000) and `config/resolver.txt` |
| 5. **Database** | installs MongoDB (official repository) or connects to one you already have, creates a database user with a strong password, turns on authentication and tests the connection |
| 6. Settings | default settings (1 thread) and an empty targets list |
| 7. **Network** | detects the server's IP, asks which **address** and **port** to use, checks the port is free, creates the **systemd service**, offers to open the port in `ufw` |
| 8. Start | starts the service, waits until it answers and prints the address and your **setup code** |

Questions you may be asked:

- **MongoDB**: install it here (recommended), or use an existing one (then give its address). When installing, you choose the database user name and password (Enter generates a strong password, stored in `data/runtime.json`).
- **Address to listen on**: `0.0.0.0` (all addresses, the default) or one specific address.
- **Port**: default `8000`. If it is taken, you are told and offered the next free one.
- **GitHub address for updates**: only if the folder is not a git clone.

At the end you see something like:

```
================================================================
  Watchtower is installed and running.

  Open:   http://203.0.113.10:8000/
  Setup code (use it to create your account):   K7QD-4M2X

  Status:   systemctl status watchtower
  Logs:     journalctl -u watchtower -f
  Restart:  sudo systemctl restart watchtower
================================================================
```

> The service runs as the user that owns the project folder (root if you installed as root). Tools go to `/usr/local/bin`.

### Unattended install

```bash
sudo bash install.sh --yes --port 8443 --db-mode local --db-user watchtower --db-password 'a-strong-password'
sudo bash install.sh --yes --db-mode existing --db-uri 'mongodb://user:pass@10.0.0.5:27017/?authSource=admin'
```

| Option | Meaning |
|---|---|
| `--yes` | do not ask questions, use defaults and the options below |
| `--dry-run` | show what would be done without changing anything |
| `--host`, `--port` | address and port to listen on |
| `--db-mode local\|existing`, `--db-uri`, `--db-user`, `--db-password` | database choices |
| `--repo-url`, `--branch` | GitHub address and branch used for updates |
| `--tools-only` | only install missing system packages and scanning tools |
| `--skip-tools`, `--skip-system` | do not install the scanning tools / the system packages |
| `--uninstall` | remove the service and the `watchtower` command (data and tools stay) |

The installer can be run again at any time; steps that are already done are skipped. To change the address or port later, edit `data/web.json` and run `sudo systemctl restart watchtower`.

## 🚀 First run

1. Open the address the installer printed.
2. Enter the **setup code**, choose a user name and a password (at least 10 characters). The setup page disappears after this.
3. Watchtower guides you once through three steps (you can skip any key or channel you do not have):
   1. **API keys** (Settings): Shodan, Chaos, GitHub token, DNSDumpster. Each one enables more sources.
   2. **Notifications**: Telegram and/or Discord.
   3. **Add a company** (Targets): a name and its domains.
4. Press **Run scan** (or enable the daily schedule in Settings).

Adding companies is unlocked after steps 1 and 2 have been passed through once.

Lost the setup code? `journalctl -u watchtower | grep "Setup code"`.

## 📘 Using Watchtower

### Search

The search box above every table understands:

| You type | Meaning |
|---|---|
| `admin` | the word appears in the URL, title, technologies or status |
| `status:403` / `status:4xx` | exact status code / a whole class |
| `tech:nginx` | technology contains |
| `title:"admin panel"` | title contains (quotes for spaces) |
| `url:api` | address contains |
| `size:>10kb`, `size:1k-5k`, `size:<500` | page size (units: `b`, `kb`, `mb`) |
| `bruteforce:true` | found by DNS brute force |
| `-status:404` | a leading minus negates a filter |

Terms are combined with AND. Values are matched literally, never as patterns. The search, sort order and page are kept in the address bar, so you can copy or refresh a view.

### Scans

- **Run scan** starts the same program cron uses. It is greyed out, with the reason shown, when the database cannot be reached, there is no domain to scan, or `httpx`/`dnsx` are missing.
- **Stop scan** ends the scan and every tool it started. Domains that already finished are saved; domains in progress are discarded and scanned again next time. The daily schedule stays on.
- **Daily schedule** (Settings): pick the time (server time) and the thread count (1–20, default 1). Watchtower writes one marked block into the crontab of the service user and leaves the rest of the crontab alone. Raising threads speeds scans up but needs more CPU and bandwidth; the thread count is the number of domains scanned at the same time.
- If a scan is still running when the schedule fires, that run is skipped.
- Removing a domain or company is refused while a scan is running.

### Reading the results

- **Subdomains**: every live subdomain with status, size, title, technologies, first seen and last change. The purple *BruteForce* badge marks subdomains found by DNS brute force.
- **New (24h)**: subdomains first seen in the last 24 hours.
- **Updates**: what changed (status, title, technologies, brute-force flag) with the previous and the new value.

Only live subdomains (answering HTTP/HTTPS) are stored, so counts mean *live* subdomains.

## ⌨️ Command line

The installer adds a `watchtower` command (it runs `main.py` from the project's Python environment):

```bash
watchtower -u example.com                          # scan one domain
watchtower --targets-file data/targets.yml         # scan every target (--threads N to override)
watchtower --programs                              # list companies
watchtower --domains company1                      # list the domains of a company
watchtower --show-httpx company1 --status 200 --title admin
watchtower --show-httpx company1 --dns-check true  # only DNS brute-force finds
watchtower --show-new company1                     # new in the last 24 hours
watchtower --show-updates company1 --tech nginx
watchtower --drop company1                         # delete a company
watchtower --drop company1 --domain-name example.com   # delete one domain
watchtower --update                                # update from GitHub (the web button does the same)
```

| Option | Meaning |
|---|---|
| `-u`, `--domain` | scan a single domain |
| `--targets-file`, `--threads` | scan a YAML list, override the thread count |
| `--programs`, `--domains COMPANY` | list companies / domains |
| `--show-httpx`, `--show-new`, `--show-updates COMPANY` | query stored results |
| `--domain-name` | restrict a query or `--drop` to one domain |
| `--status`, `--title`, `--tech`, `--url`, `--dns-check` | filters for the queries above |
| `--drop COMPANY` | delete a company or (with `--domain-name`) a domain |
| `--update` | update Watchtower from GitHub |

Network recon from the shell (inside the project folder):

```bash
.venv/bin/python run_network.py                            # every company with a network scope
.venv/bin/python run_network.py --company company1         # one company
.venv/bin/python run_network.py --company company1 --passive
.venv/bin/python run_network.py --company company1 --rate 300 --fresh
.venv/bin/python run_network.py --company company1 --full-port 198.51.100.10
```

Control a running scan from the shell with `python3 run_scan.py --status` and `--stop` (run inside the project folder with `.venv/bin/python`).

## 📢 Notifications

Watchtower sends:

- a summary after the first scan of a domain,
- every **new subdomain**,
- **changes** in status, title and technologies,
- DNS brute-force finds with status 200, 403 or 404,
- a **CSV file** when the message would be too long.

### Telegram

1. In Telegram, talk to **@BotFather**, send `/newbot` and copy the **bot token**.
2. Add the bot to your group or channel (as an admin for channels), or start a chat with it.
3. Get the **chat ID**: send a message in that chat, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` and read `"chat":{"id": ...}` (group IDs look like `-1001234567890`).
4. Enter both in **Notifications → Telegram**.

### Discord

1. In your server: *Channel settings → Integrations → Webhooks → New webhook*.
2. Copy the **webhook URL** and enter it in **Notifications → Discord**.

Saved tokens and webhooks are never shown again in the interface; type a new value to replace one. New values apply from the next scan.

## 🔄 Updating

**Settings → Updates → Check for updates.** If a newer version exists on GitHub you see the list of changes and an **Update now** button. Watchtower pulls the new version (your local edits to tracked files are kept), installs new Python packages if needed and restarts itself; the page reloads when it is back. Updates are refused while a scan is running.

**New tools after an update.** When the service runs as root, it installs missing network tools by itself after restarting (log: `data/run/tools-install.log`), and **Settings → External tools** has an **Install missing tools** button. Otherwise run `sudo bash install.sh --tools-only` in the project folder. Updates are also refused while a network scan is running.

This needs the folder to be a git clone with a GitHub address (`git remote -v`). `watchtower --update` does the same from the shell.

## 🔐 Security and HTTPS

- Everything except the login pages needs a signed-in session. Sessions last **6 hours** (set `WATCHTOWER_SESSION_HOURS` to change it), then you are asked to sign in again and returned to the page you were on.
- Passwords are stored as scrypt hashes. After 5 wrong logins an address is locked out for 10 minutes. Changing the password signs out every session.
- Cookies are `HttpOnly` and `SameSite=Strict` (and `Secure` over HTTPS); state-changing requests from other sites are refused; the pages ship a strict Content-Security-Policy.
- API keys, tokens and webhooks are stored in `data/runtime.json` (mode 0600) and are never sent back to the browser.
- Page titles come from the sites you scan; they are always shown as plain text. CSV exports neutralise cells that start with `=`, `+`, `-` or `@`.

**Without HTTPS your password and session cookie cross the network in clear text.** If you open the port to the internet, use one of these:

1. **Built-in HTTPS** (self-signed certificate; your browser warns once):

   ```bash
   cd /path/to/watchtower
   openssl req -x509 -newkey rsa:4096 -sha256 -days 825 -nodes \
     -keyout data/tls.key -out data/tls.crt -subj "/CN=watchtower" \
     -addext "subjectAltName=IP:YOUR_SERVER_IP"
   chmod 600 data/tls.key
   ```

   Add the two paths to `data/web.json`, then restart:

   ```json
   {"host": "0.0.0.0", "port": 8000,
    "ssl_certfile": "/path/to/watchtower/data/tls.crt",
    "ssl_keyfile":  "/path/to/watchtower/data/tls.key"}
   ```

   ```bash
   sudo systemctl restart watchtower
   ```

2. **A reverse proxy** with a real certificate (Caddy or nginx) in front of `127.0.0.1:PORT`. Set `"host": "127.0.0.1"` in `data/web.json` and keep the `Host` header unchanged.

3. **SSH tunnel** (no exposure at all): set `"host": "127.0.0.1"` and use `ssh -L 8000:127.0.0.1:8000 user@server`.

Use a long, unique password: the login lockout is per address.

## 🗂️ Files, data and backups

| Path | Contents |
|---|---|
| `data/targets.yml` | companies and domains (written by the Targets page, read by every scan; not tracked by git, see `data/targets.example.yml` for the format) |
| `data/runtime.json` | values saved from the interface: database address, API keys, tokens, threads (mode 0600) |
| `data/auth.json` | your account (password hash, session key) |
| `data/web.json` | address, port and optional TLS files chosen at install time |
| `data/onboarding.json` | progress of the first-run guide |
| `data/run/` | scan lock and state, `cron.log`, `manual.log`, the setup code until the account exists |
| `data/run/network.log`, `network-cron.log` | output of network scans |
| `data/run/network_schedule.json` | network schedule and rate |
| `config/settings.py` | defaults; `runtime.json` overrides them |
| `config/wordlist.txt`, `config/resolver.txt` | brute-force wordlist and DNS resolvers |

The `data/` files with secrets are listed in `.gitignore`; never commit them.

**Database layout:** one MongoDB database per company, `<company>_db` (dots and dashes become `_`). Per domain two collections: `<domain>_httpx_results` and `<domain>_update_logs`. Network recon adds `net_hosts`, `net_services`, `net_names`, `net_seeds`, `net_changes` and `net_meta`.

```json
{
  "url": "https://admin.example.com",
  "status": "200",
  "title": "Admin Login",
  "tech": ["nginx", "php"],
  "content_length": 4312,
  "bruteforce": true,
  "created_at": "2026-12-19T09:00:00",
  "updated_at": "2026-12-19T09:00:00"
}
```

Update log entries look like `{"url": "...", "diff": {"status": {"old": "200", "new": "403"}}, "updated_at": "..."}`.

**Backup:** copy `data/` and dump the database (`mongodump --uri "<your MONGO_URI>" --out backup/`).

**Forgot your password?** Use *Forgot password* on the login page (a code is sent to Telegram or Discord), or on the server, as the service user:

```bash
cd /path/to/watchtower && sudo -u SERVICE_USER .venv/bin/python run_web.py --reset-password
```

**Uninstall:** `sudo bash install.sh --uninstall` removes the service and the `watchtower` command. Your data, MongoDB and the tools stay; remove them by hand if you want them gone.

## 🩺 Troubleshooting

| Problem | What to do |
|---|---|
| Page does not open | `systemctl status watchtower`, `journalctl -u watchtower -n 50`. Check the port is open in the firewall / cloud security group and that you use `http://` with the right port. |
| "Port … is already in use" | Another program uses the port. Change `port` in `data/web.json` and restart the service. |
| "Run scan" is grey | Hover for the reason: database unreachable, no domain added, or `httpx` / `dnsx` missing (Settings shows which tools are installed). |
| Scan never finds anything | Check `data/run/manual.log` (or `cron.log`). Missing API keys only disable their own sources. |
| Cron scans do not run | `crontab -l` for the service user should contain the `watchtower-begin` block; `systemctl status cron`. The block copies the `PATH` of the web service, so tools must be installed in `/usr/local/bin` or another folder on that `PATH`. |
| Network scan fails at once | See `data/run/network.log`. A missing tool is listed in Settings → External tools. |
| No IPv6 results | The server needs IPv6 (`ip -6 route`); hosts without any DNS record may not be found. |
| MongoDB will not start | `journalctl -u mongod -n 30`. A CPU without AVX cannot run MongoDB 5+; use an external MongoDB (installer option 2). |
| "Cannot reach the database" | Check `systemctl status mongod` and the `MONGO_URI` line in `data/runtime.json`. |
| Update button says "not a git clone" | Run `git init`/`git remote add origin <url>` in the folder, or re-run `sudo bash install.sh`. |
| Telegram message not received | The bot must be in the chat and, for groups, allowed to post; the chat ID of a group starts with `-100`. |

## 🧱 Project structure

```
watchtower/
├── install.sh / install.py     installer (checks, installs, creates the service)
├── main.py                     command-line entry point (`watchtower`)
├── run_web.py                  starts the web interface (the service runs this)
├── run_scan.py                 runs/stops scans under a lock (cron and the Run scan button use it)
├── run_network.py              network recon (its own lock and schedule)
├── network/                    scope, passive, ports, services, names, IPv6, CVE, storage, notify, schedule
├── cli/                        command-line options
├── core/                       scanner, subdomain sources, notifications, scan lock/state, readiness checks
├── database/                   MongoDB access used by scans
├── helpers/ services/ utils/   formatting, Telegram/Discord senders, logging
├── config/                     settings.py (defaults), runtime_config.py, resolver.txt, wordlist.txt
├── web/                        FastAPI backend (auth, API, targets, cron, updater, settings)
│   └── static/                 the interface: index.html, app.css, app.js
├── data/                       your data (targets.yml, runtime.json, auth.json, ...)
├── docs/                       extra notes
└── tests/                      automated tests and a sample-data preview server
```

## 🧪 Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python tests/test_phase1.py      # scan lock, stop, settings file
.venv/bin/python tests/test_phase2.py      # login, search, API
.venv/bin/python tests/test_phase3.py      # targets, schedule, scan control, settings
.venv/bin/python tests/test_features.py    # readiness checks, first-run guide, updates
.venv/bin/python tests/test_installer.py   # installer logic
.venv/bin/python tests/test_network_scope.py
.venv/bin/python tests/test_network_discovery.py
chmod +x tests/fakes/bin/*                  # stand-ins for naabu, nmap, ...
.venv/bin/python tests/test_network_e2e.py  # full network scan against the stand-ins
```

Preview the interface with sample data, without MongoDB or scans: `.venv/bin/python tests/dev_server.py` and open `http://127.0.0.1:8001` (user `demo`, password `demo-password-1`).

The `Dockerfile` in this repository builds the command-line tool only (no web interface or installer); use the installer above for the full system.

## 👨‍💻 Author

Made with ❤️ by **MohammadHossein Mohit**

Use Watchtower only on domains and networks you own or are authorised to test.
