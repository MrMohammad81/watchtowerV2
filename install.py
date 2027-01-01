#!/usr/bin/env python3
"""
Watchtower installer (Debian / Ubuntu).

    sudo bash install.sh                # asks a few questions, installs everything, starts the service
    sudo bash install.sh --dry-run      # shows what it would do, changes nothing
    sudo bash install.sh --uninstall    # removes the service (your data stays)

Each requirement is checked first and only installed when it is missing:
system packages, Python environment, the scanning tools, MongoDB, wordlist.
At the end Watchtower runs as a systemd service (starts on boot, restarts on
failure) and the one-time code for creating your account is shown.
"""
import argparse
import getpass
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

SERVICE = "watchtower"
UNIT_PATH = f"/etc/systemd/system/{SERVICE}.service"
VENV = os.path.join(ROOT, ".venv")
VENV_PY = os.path.join(VENV, "bin", "python")
DATA = os.path.join(ROOT, "data")
WEB_JSON = os.path.join(DATA, "web.json")
BIN_DIR = "/usr/local/bin"
DEFAULT_REPO = "https://github.com/MrMohammad81/watchtowerV2.git"
WORDLIST_URL = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-20000.txt"
DEFAULT_RESOLVERS = ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"]

# tool -> go install path
GO_TOOLS = {
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "chaos": "github.com/projectdiscovery/chaos-client/cmd/chaos@latest",
    "dnsx": "github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "httpx": "github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "puredns": "github.com/d3mondev/puredns/v2@latest",
    "shosubgo": "github.com/incogbyte/shosubgo@latest",
    "github-subdomains": "github.com/gwen001/github-subdomains@latest",
    "naabu": "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "tlsx": "github.com/projectdiscovery/tlsx/cmd/tlsx@latest",
}
SAMPLE_TARGETS = """targets:
  - name: company1
    domains:
      - example.com
      - example.org
  - name: company2
    domains:
      - test.com
"""
PY_MODULES = "fastapi, uvicorn, pymongo, yaml, requests, colorama, tldextract"
EXTRA_BIN_DIRS = ["/usr/local/bin", "/usr/local/go/bin", os.path.expanduser("~/go/bin"), "/root/go/bin", "/opt/go/bin"]

DRY = False
YES = False


# ----------------------------- output + prompts ----------------------------- #

def say(text=""):
    print(text, flush=True)


def step(n, title):
    say(f"\n\033[1m[{n}] {title}\033[0m")


def ok(text):
    say(f"  \033[32m✔\033[0m {text}")


def info(text):
    say(f"  • {text}")


def warn(text):
    say(f"  \033[33m!\033[0m {text}")


def fail(text):
    say(f"\n\033[31mError:\033[0m {text}")
    sys.exit(1)


def ask(question, default=None, secret=False):
    if YES:
        return default
    suffix = f" [{default}]" if default not in (None, "") else ""
    prompt = f"  ? {question}{suffix}: "
    try:
        value = getpass.getpass(prompt) if secret else input(prompt)
    except EOFError:
        value = ""
    value = value.strip()
    return value if value else default


def ask_yes(question, default=True):
    if YES:
        return default
    answer = ask(question + (" (Y/n)" if default else " (y/N)"), "")
    return default if answer == "" else answer.lower().startswith("y")


def ask_choice(question, options, default):
    """options: list of (key, label). Returns the chosen key."""
    if YES:
        return default
    say(f"  ? {question}")
    for key, label in options:
        say(f"      {key}) {label}")
    keys = [k for k, _ in options]
    while True:
        answer = ask("Your choice", default)
        if answer in keys:
            return answer
        warn(f"Please type one of: {', '.join(keys)}")


def run(cmd, check=True, env=None, cwd=None, quiet=False, input_text=None):
    """Run a command (or just print it with --dry-run)."""
    shown = cmd if isinstance(cmd, str) else " ".join(cmd)
    if DRY:
        say(f"    (dry-run) {shown}")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    result = subprocess.run(cmd, shell=isinstance(cmd, str), env=env, cwd=cwd, input=input_text, text=True,
                            capture_output=quiet)
    if check and result.returncode != 0:
        detail = (result.stderr or "").strip().splitlines()[-1:] if quiet else []
        fail(f"This command failed: {shown}" + (f"\n  {detail[0]}" if detail else ""))
    return result


# ----------------------------- detection helpers ----------------------------- #

def find_tool(name):
    """Path of a command, looking in PATH and the usual Go install folders."""
    found = shutil.which(name)
    if found:
        return found
    for folder in EXTRA_BIN_DIRS:
        candidate = os.path.join(folder, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def os_release():
    data = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    data[k] = v.strip('"')
    except OSError:
        pass
    return data


def cpu_arch():
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(os.uname().machine)


def local_ip():
    """The address this machine uses to reach the network (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def public_ip(timeout=4):
    if DRY:
        return None
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=timeout) as r:
            value = r.read().decode().strip()
        return value if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", value) else None
    except Exception:
        return None


def port_is_free(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def next_free_port(host, start):
    for port in range(start, min(start + 200, 65535)):
        if port_is_free(host, port):
            return port
    return None


def service_user():
    """The account the service runs as: whoever owns this folder (never an unrelated account)."""
    owner = pwd.getpwuid(os.stat(ROOT).st_uid)
    return owner.pw_name, owner.pw_gid


def venv_python(code, *args, input_text=None):
    return subprocess.run([VENV_PY, "-c", code, *args], capture_output=True, text=True, input=input_text)


# ----------------------------- step 1: system packages ----------------------------- #

APT_UPDATED = False


def apt_install(packages):
    global APT_UPDATED
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if not APT_UPDATED:
        run(["apt-get", "update", "-qq"], env=env, quiet=True)
        APT_UPDATED = True
    run(["apt-get", "install", "-y", "-qq", "-o", "Dpkg::Use-Pty=0", *packages], env=env, quiet=True)


def venv_module_works():
    return subprocess.run([sys.executable, "-c", "import venv, ensurepip"], capture_output=True).returncode == 0


def system_packages():
    step(1, "System packages")
    checks = [
        ("git", "git", lambda: find_tool("git")),
        ("curl", "curl", lambda: find_tool("curl")),
        ("make", "make", lambda: find_tool("make")),
        ("gcc (C compiler)", "build-essential", lambda: find_tool("gcc")),
        ("python3-venv", "python3-venv", venv_module_works),
        ("cron", "cron", lambda: find_tool("crontab")),
        ("nmap", "nmap", lambda: find_tool("nmap")),
        ("libpcap headers", "libpcap-dev", lambda: os.path.isfile("/usr/include/pcap.h")),
        ("ca-certificates", "ca-certificates", lambda: os.path.isdir("/etc/ssl/certs")),
    ]
    missing = []
    for label, package, present in checks:
        if present():
            ok(f"{label} is installed")
        else:
            info(f"{label} is missing")
            missing.append(package)
    if missing:
        if not shutil.which("apt-get"):
            fail("Automatic installation needs apt (Debian/Ubuntu). Install these yourself and run the installer again: "
                 + ", ".join(sorted(set(missing))))
        info("Installing: " + ", ".join(sorted(set(missing))))
        apt_install(sorted(set(missing)))
        ok("System packages installed")
    # cron must be running for the daily schedule
    if shutil.which("systemctl") and os.path.isdir("/run/systemd/system"):
        run(["systemctl", "enable", "--now", "cron"], check=False, quiet=True)


# ----------------------------- step 2: python ----------------------------- #

def python_environment():
    step(2, "Python environment")
    if sys.version_info < (3, 9):
        fail(f"Python 3.9 or newer is required (found {sys.version.split()[0]}).")
    if not os.path.isfile(VENV_PY):
        info("Creating the virtual environment (.venv)")
        run([sys.executable, "-m", "venv", VENV])
    else:
        ok("Virtual environment exists")
    if not DRY and venv_python(f"import {PY_MODULES}").returncode == 0:
        ok("Python packages are installed")
        return
    info("Installing Python packages")
    run([VENV_PY, "-m", "pip", "install", "-q", "--upgrade", "pip"])
    requirement_files = [f for f in ("requirements.txt", "requirements-web.txt") if os.path.isfile(os.path.join(ROOT, f))]
    pip_args = [arg for f in requirement_files for arg in ("-r", os.path.join(ROOT, f))]
    run([VENV_PY, "-m", "pip", "install", "-q", *pip_args])
    if not DRY:
        check = venv_python(f"import {PY_MODULES}")
        if check.returncode != 0:
            fail("Some Python packages are still missing after the installation: "
                 + (check.stderr.strip().splitlines() or ["unknown error"])[-1]
                 + f"\nTry:  {VENV_PY} -m pip install -r requirements.txt -r requirements-web.txt")
    ok("Python packages installed")


# ----------------------------- step 3: scanning tools ----------------------------- #

def go_version_ok(go):
    try:
        out = subprocess.run([go, "version"], capture_output=True, text=True).stdout
        m = re.search(r"go(\d+)\.(\d+)", out)
        return bool(m) and (int(m.group(1)), int(m.group(2))) >= (1, 22)
    except OSError:
        return False


def download_go(workdir):
    arch = cpu_arch()
    if not arch:
        fail(f"Unsupported CPU ({os.uname().machine}); install the tools yourself (see README).")
    try:
        with urllib.request.urlopen("https://go.dev/VERSION?m=text", timeout=15) as r:
            version = r.read().decode().splitlines()[0].strip()
    except Exception:
        version = "go1.24.5"
    url = f"https://go.dev/dl/{version}.linux-{arch}.tar.gz"
    info(f"Downloading {version} (only used to build the tools)")
    tarball = os.path.join(workdir, "go.tgz")
    run(["curl", "-fsSL", "-o", tarball, url])
    run(["tar", "-C", workdir, "-xzf", tarball])
    return os.path.join(workdir, "go", "bin", "go")


def scanning_tools():
    step(3, "Scanning tools")
    status = {name: find_tool(name) for name in list(GO_TOOLS) + ["massdns"]}
    for name, path in status.items():
        (ok(f"{name} is installed ({path})") if path else info(f"{name} is missing"))
    missing_go = [n for n in GO_TOOLS if not status[n]]

    if missing_go:
        with tempfile.TemporaryDirectory(prefix="watchtower-go-") as work:
            go = find_tool("go")
            if go and go_version_ok(go):
                ok(f"Go is installed ({go})")
            else:
                go = download_go(work) if not DRY else "go"
            env = dict(os.environ, GOBIN=BIN_DIR, GOPATH=os.path.join(work, "gopath"),
                       GOCACHE=os.path.join(work, "cache"), GOFLAGS="-buildvcs=false", CGO_ENABLED="0", GOTOOLCHAIN="auto",
                       PATH=os.path.dirname(go) + os.pathsep + os.environ.get("PATH", ""))
            for name in missing_go:
                info(f"Building {name} (a few minutes the first time)")
                # naabu links against libpcap, so it is the one tool that needs cgo
                run([go, "install", GO_TOOLS[name]], env=dict(env, CGO_ENABLED="1") if name == "naabu" else env)
                ok(f"{name} installed")
            run(["chmod", "-R", "u+w", work], check=False, quiet=True)   # Go's module cache is read-only

    if not status["massdns"]:
        info("Building massdns")
        with tempfile.TemporaryDirectory(prefix="watchtower-massdns-") as work:
            run(["git", "clone", "--depth", "1", "https://github.com/blechschmidt/massdns.git", work + "/massdns"])
            run(["make"], cwd=work + "/massdns")
            run(["install", "-m", "755", work + "/massdns/bin/massdns", BIN_DIR + "/massdns"])
        ok("massdns installed")


def wordlists():
    step(4, "Wordlist and resolvers")
    config = os.path.join(ROOT, "config")
    wordlist, resolvers = os.path.join(config, "wordlist.txt"), os.path.join(config, "resolver.txt")
    if os.path.isfile(wordlist) and os.path.getsize(wordlist) > 0:
        ok("Wordlist exists (config/wordlist.txt)")
    else:
        info("Downloading the subdomain wordlist (top 20,000 names)")
        run(["curl", "-fsSL", "-o", wordlist, WORDLIST_URL])
        ok("Wordlist downloaded")
    if os.path.isfile(resolvers) and os.path.getsize(resolvers) > 0:
        ok("Resolvers file exists (config/resolver.txt)")
    elif not DRY:
        with open(resolvers, "w") as f:
            f.write("\n".join(DEFAULT_RESOLVERS) + "\n")
        ok("Resolvers file created")


# ----------------------------- step 5: database ----------------------------- #

def build_mongo_uri(user, password, host="127.0.0.1", port=27017):
    return (f"mongodb://{urllib.parse.quote(user, safe='')}:{urllib.parse.quote(password, safe='')}@{host}:{port}/"
            "?authSource=admin")


def mongo_repo_line(os_id, codename):
    """(apt source line, mongodb version, key url) for the official MongoDB repository, or None."""
    table = {("ubuntu", "noble"): ("ubuntu", "multiverse", "8.0"), ("ubuntu", "jammy"): ("ubuntu", "multiverse", "8.0"),
             ("ubuntu", "focal"): ("ubuntu", "multiverse", "7.0"), ("debian", "bookworm"): ("debian", "main", "8.0"),
             ("debian", "bullseye"): ("debian", "main", "7.0")}
    entry = table.get((os_id, codename))
    if not entry:
        return None
    distro, component, version = entry
    arch = {"amd64": "amd64", "arm64": "arm64"}.get(cpu_arch(), "amd64")
    line = (f"deb [ arch={arch} signed-by=/usr/share/keyrings/mongodb-server-{version}.gpg ] "
            f"https://repo.mongodb.org/apt/{distro} {codename}/mongodb-org/{version} {component}")
    return line, version, f"https://www.mongodb.org/static/pgp/server-{version}.asc"


def enable_mongod_auth(text):
    """Return mongod.conf text with authorization switched on (other settings untouched)."""
    if re.search(r"(?m)^[ \t]+authorization[ \t]*:[ \t]*enabled\b", text):
        return text
    if re.search(r"(?m)^[ \t]+authorization[ \t]*:", text):                    # present but disabled
        return re.sub(r"(?m)^([ \t]+authorization[ \t]*:).*$", r"\1 enabled", text, count=1)
    if re.search(r"(?m)^security[ \t]*:[ \t]*$", text):                         # empty security section
        return re.sub(r"(?m)^security[ \t]*:[ \t]*$", "security:\n  authorization: enabled", text, count=1)
    return text.rstrip("\n") + "\n\nsecurity:\n  authorization: enabled\n"


def mongo_ping(uri, timeout_ms=4000):
    code = ("import sys, pymongo\n"
            f"c = pymongo.MongoClient(sys.argv[1], serverSelectionTimeoutMS={timeout_ms})\n"
            "c.admin.command('ping'); c.list_database_names()\n")
    return venv_python(code, uri).returncode == 0


def install_local_mongo():
    release = os_release()
    repo = mongo_repo_line(release.get("ID", ""), release.get("VERSION_CODENAME", ""))
    if not repo:
        fail("Automatic MongoDB installation is not available for this system "
             f"({release.get('PRETTY_NAME', 'unknown')}). Install MongoDB yourself and run the installer again, "
             "choosing \"use an existing MongoDB\".")
    line, version, key_url = repo
    info(f"Adding the official MongoDB {version} repository")
    run(f"curl -fsSL {key_url} | gpg --dearmor --yes -o /usr/share/keyrings/mongodb-server-{version}.gpg")
    if not DRY:
        with open("/etc/apt/sources.list.d/mongodb-org.list", "w") as f:
            f.write(line + "\n")
    global APT_UPDATED
    APT_UPDATED = False
    apt_install(["gnupg", "mongodb-org"])
    run(["systemctl", "enable", "--now", "mongod"])
    for _ in range(30):
        if DRY or mongo_ping("mongodb://127.0.0.1:27017"):
            break
        time.sleep(1)
    else:
        fail("MongoDB was installed but did not start. Check: journalctl -u mongod -n 30 "
             "(MongoDB 5+ needs a CPU with AVX support).")
    ok("MongoDB installed and running")


def secure_local_mongo(user, password):
    """Create the database user, then require a login."""
    code = ("import sys, pymongo\n"
            "user, pwd = sys.stdin.read().split('\\n', 1)\n"
            "c = pymongo.MongoClient('mongodb://127.0.0.1:27017', serverSelectionTimeoutMS=5000)\n"
            "c.admin.command('createUser', user, pwd=pwd, roles=[{'role': 'root', 'db': 'admin'}])\n")
    if not DRY:
        result = venv_python(code, input_text=f"{user}\n{password}")
        if result.returncode != 0 and "already exists" not in result.stderr:
            fail("Could not create the database user: " + (result.stderr.strip().splitlines() or ["unknown error"])[-1]
                 + "\nIf this MongoDB already asks for a login, run the installer again and choose \"use an existing MongoDB\".")
    conf = "/etc/mongod.conf"
    if not DRY:
        with open(conf) as f:
            text = f.read()
        updated = enable_mongod_auth(text)
        if updated != text:
            with open(conf, "w") as f:
                f.write(updated)
    run(["systemctl", "restart", "mongod"])


def database():
    step(5, "Database (MongoDB)")
    from config import runtime_config

    existing_uri = runtime_config.load().get("MONGO_URI")
    if existing_uri and not DRY and mongo_ping(existing_uri):
        ok("The saved database connection works; keeping it")
        return
    local = find_tool("mongod")
    if local:
        ok(f"MongoDB is installed on this server ({local})")
    mode_default = "2" if local else "1"
    mode = ARGS.db_mode and {"local": "1", "existing": "2"}[ARGS.db_mode] or ask_choice(
        "How should Watchtower store its data?",
        [("1", "Install MongoDB on this server (recommended)"), ("2", "Use a MongoDB that already exists (this server or another)")],
        mode_default)

    if mode == "1":
        if not local:
            install_local_mongo()
        else:
            run(["systemctl", "enable", "--now", "mongod"], check=False, quiet=True)
        user = ARGS.db_user or ask("Database user name to create", "watchtower")
        password = ARGS.db_password or ask("Password for that user (Enter = generate a strong one)", "", secret=True)
        if not password:
            password = secrets.token_urlsafe(24)
            info("A strong password was generated and saved in data/runtime.json")
        secure_local_mongo(user, password)
        uri = build_mongo_uri(user, password)
    else:
        default = "mongodb://127.0.0.1:27017"
        uri = ARGS.db_uri or ask("MongoDB address (mongodb://user:password@host:27017/?authSource=admin)", default)
        if not uri.startswith(("mongodb://", "mongodb+srv://")):
            fail("The address must start with mongodb:// or mongodb+srv://")

    if DRY:
        info("(dry-run) would test the connection and save it")
        return
    if not mongo_ping(uri):
        fail("Could not connect to MongoDB with those details. Check the address, user and password, then run the installer again.")
    runtime_config.save({"MONGO_URI": uri})
    ok("Database connection works and is saved")


# ----------------------------- step 6: settings + updates ----------------------------- #

def initial_settings():
    step(6, "Settings")
    from config import runtime_config
    if not DRY:
        os.makedirs(DATA, exist_ok=True)
        if "THREADS" not in runtime_config.load():
            runtime_config.save({"THREADS": 1})
        targets = os.path.join(DATA, "targets.yml")
        sample = re.sub(r"\s+", "", SAMPLE_TARGETS)
        if os.path.isfile(targets):
            with open(targets) as f:
                is_sample = re.sub(r"\s+", "", f.read()) == sample
        else:
            is_sample = True
        if is_sample:   # never scan the example companies that ship with the repository
            with open(targets, "w") as f:
                f.write("targets: []\n")
    ok("Default settings written (1 thread, no targets yet)")


def update_source():
    """Make sure the folder is a git clone so the Settings page can update it."""
    if os.path.isdir(os.path.join(ROOT, ".git")):
        remote = subprocess.run(["git", "remote", "get-url", "origin"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
        ok(f"Updates will come from {remote or 'the git repository (no origin set)'}")
        return
    url = ARGS.repo_url or ask("GitHub address used for updates (Enter to skip, updates then stay off)", DEFAULT_REPO)
    if not url:
        warn("Skipped: the Settings page will not be able to update Watchtower.")
        return
    branch = ARGS.branch or "main"
    run(["git", "init", "-q", "-b", branch], cwd=ROOT)
    run(["git", "remote", "add", "origin", url], cwd=ROOT)
    fetched = run(["git", "fetch", "-q", "origin", branch], cwd=ROOT, check=False, quiet=True)
    if fetched.returncode == 0:
        run(["git", "reset", "-q", f"origin/{branch}"], cwd=ROOT, check=False, quiet=True)   # keeps your files as they are
        run(["git", "branch", "-q", "--set-upstream-to", f"origin/{branch}", branch], cwd=ROOT, check=False, quiet=True)
        ok(f"Updates will come from {url}")
    else:
        warn("Could not reach that address now; check it later with: git remote -v")


# ----------------------------- step 7: service ----------------------------- #

def render_unit(user, group, host, port, extra_path=""):
    path = ":".join(p for p in [os.path.join(VENV, "bin"), extra_path, "/usr/local/bin", "/usr/bin", "/bin", "/usr/local/go/bin"] if p)
    return f"""[Unit]
Description=Watchtower (subdomain monitoring web interface)
After=network-online.target mongod.service
Wants=network-online.target

[Service]
Type=simple
User={user}
Group={group}
WorkingDirectory={ROOT}
Environment=PATH={path}
Environment=PYTHONUNBUFFERED=1
ExecStart="{VENV_PY}" "{os.path.join(ROOT, 'run_web.py')}"
Restart=always
RestartSec=5
# restarting the web interface must not kill a scan that is running
KillMode=process

[Install]
WantedBy=multi-user.target
"""


def choose_address():
    step(7, "Network address and port")
    ip = local_ip()
    pub = public_ip()
    info(f"This server's address: {ip}" + (f"   (public address: {pub})" if pub and pub != ip else ""))
    host = ARGS.host or ask(f"Address to listen on (0.0.0.0 = every address, reachable on {ip})", "0.0.0.0")
    if host in ("", None):
        host = "0.0.0.0"
    if host != "0.0.0.0" and not port_is_free(host, 0):
        fail(f"{host} is not an address of this server. Use 0.0.0.0, or one of its real addresses ({ip}).")
    wanted = ARGS.port or 8000
    port = None
    while port is None:
        raw = str(wanted) if ARGS.port or YES else ask("Port for the web interface", str(wanted))
        if not raw.isdigit() or not 1 <= int(raw) <= 65535:
            warn("A port is a number from 1 to 65535.")
            wanted = 8000
            if YES or ARGS.port:
                fail("Invalid port.")
            continue
        candidate = int(raw)
        if port_is_free(host if host != "0.0.0.0" else "0.0.0.0", candidate):
            port = candidate
        else:
            suggestion = next_free_port(host, candidate + 1)
            warn(f"Port {candidate} is already in use by another program.")
            if YES or ARGS.port:
                fail(f"Port {candidate} is busy. Run again with --port {suggestion}.")
            wanted = suggestion
    user, _ = service_user()
    if port < 1024 and user != "root":
        warn(f"Ports below 1024 need root, but the service runs as {user}. Choose a higher port.")
        fail("Run the installer again with a port of 1024 or higher.")
    ok(f"Listening on {host}:{port}")
    return host, port, ip, pub


def own_files(user, group):
    for sub in (".venv", "data", "config", ".git"):
        path = os.path.join(ROOT, sub)
        if os.path.exists(path):
            run(["chown", "-R", f"{user}:{group}", path], check=False, quiet=True)
    run(["chmod", "700", DATA], check=False, quiet=True)


def install_service(host, port):
    user, gid = service_user()
    group = __import__("grp").getgrgid(gid).gr_name
    if not DRY:
        with open(WEB_JSON, "w") as f:
            json.dump({"host": host, "port": port}, f)
    own_files(user, group)

    extra = ":".join(sorted({os.path.dirname(p) for p in (find_tool(t) for t in list(GO_TOOLS) + ["massdns"]) if p
                             and os.path.dirname(p) not in ("/usr/local/bin", "/usr/bin", "/bin")}))
    if not (shutil.which("systemctl") and os.path.isdir("/run/systemd/system")):
        warn("systemd was not found, so no service was created. Start Watchtower with:")
        say(f"      {VENV_PY} {os.path.join(ROOT, 'run_web.py')}")
        return False
    if not DRY:
        with open(UNIT_PATH, "w") as f:
            f.write(render_unit(user, group, host, port, extra))
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", SERVICE], quiet=True)
    run(["systemctl", "restart", SERVICE])
    ok(f"Service \"{SERVICE}\" installed (runs as {user}, starts on boot, restarts if it stops)")
    return True


def command_line_shortcut():
    """A `watchtower` command that works from any folder (the same program as main.py)."""
    path = os.path.join(BIN_DIR, "watchtower")
    script = f'#!/bin/sh\ncd "{ROOT}" && exec "{VENV_PY}" "{os.path.join(ROOT, "main.py")}" "$@"\n'
    if not DRY:
        with open(path, "w") as f:
            f.write(script)
        os.chmod(path, 0o755)
    ok("Command \"watchtower\" installed (try: watchtower --programs)")


def open_firewall(port):
    ufw = find_tool("ufw")
    if not ufw:
        return
    status = subprocess.run([ufw, "status"], capture_output=True, text=True).stdout
    if "inactive" in status or "Status: active" not in status:
        return
    if ask_yes(f"The firewall (ufw) is on. Open port {port} so you can reach Watchtower?", True):
        run([ufw, "allow", f"{port}/tcp"], check=False)
        ok(f"Port {port} opened")


# ----------------------------- finish ----------------------------- #

def wait_and_show(host, port, ip, pub, service_ok):
    step(8, "Starting")
    if DRY or not service_ok:
        return
    probe_host = "127.0.0.1" if host == "0.0.0.0" else host
    url = f"http://{probe_host}:{port}/api/auth/state"
    state = None
    for _ in range(60):
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                state = json.loads(r.read().decode())
            break
        except Exception:
            time.sleep(1)
    if state is None:
        say(subprocess.run(["journalctl", "-u", SERVICE, "-n", "25", "--no-pager"], capture_output=True, text=True).stdout)
        fail(f"Watchtower did not start. The last log lines are above (journalctl -u {SERVICE}).")
    ok("Watchtower is running")

    shown_host = ip if host == "0.0.0.0" else host
    code = None
    if state.get("setup_required"):
        code_file = os.path.join(DATA, "run", "setup_code")
        for _ in range(15):
            if os.path.isfile(code_file):
                with open(code_file) as f:
                    code = f.read().strip()
                break
            time.sleep(1)

    say("\n" + "=" * 64)
    say("  Watchtower is installed and running.\n")
    say(f"  Open:   http://{shown_host}:{port}/" + (f"   or   http://{pub}:{port}/" if pub and pub != shown_host and host == "0.0.0.0" else ""))
    if code:
        say(f"  Setup code (use it to create your account):   \033[1m{code}\033[0m")
    elif state.get("setup_required"):
        say(f"  Setup code: see   journalctl -u {SERVICE} | grep 'Setup code'")
    else:
        say("  An account already exists; sign in with it.")
    say("")
    say(f"  Status:   systemctl status {SERVICE}")
    say(f"  Logs:     journalctl -u {SERVICE} -f")
    say(f"  Restart:  sudo systemctl restart {SERVICE}")
    say("  Plain HTTP sends your password unencrypted; see the README (HTTPS) before using it over the internet.")
    say("=" * 64)


def uninstall():
    step("-", "Removing the service")
    if shutil.which("systemctl"):
        run(["systemctl", "disable", "--now", SERVICE], check=False, quiet=True)
    for leftover in (UNIT_PATH, os.path.join(BIN_DIR, "watchtower")):
        if os.path.exists(leftover) and not DRY:
            os.remove(leftover)
    run(["systemctl", "daemon-reload"], check=False, quiet=True)
    ok("Service removed. Your data (data/, MongoDB) and the installed tools were left in place.")


ARGS = None


def main():
    global DRY, YES, ARGS
    p = argparse.ArgumentParser(description="Watchtower installer")
    p.add_argument("--dry-run", action="store_true", help="show what would be done, change nothing")
    p.add_argument("--yes", "-y", action="store_true", help="do not ask questions; use defaults and the options below")
    p.add_argument("--uninstall", action="store_true", help="remove the service (data stays)")
    p.add_argument("--host", help="address to listen on (default 0.0.0.0)")
    p.add_argument("--port", type=int, help="port (default 8000)")
    p.add_argument("--db-mode", choices=["local", "existing"], help="install MongoDB here, or use an existing one")
    p.add_argument("--db-uri", help="existing MongoDB address")
    p.add_argument("--db-user", help="database user to create (local mode)")
    p.add_argument("--db-password", help="password for that user (local mode)")
    p.add_argument("--repo-url", help="GitHub address used for updates")
    p.add_argument("--branch", help="branch used for updates (default main)")
    p.add_argument("--skip-tools", action="store_true", help="do not install the scanning tools")
    p.add_argument("--skip-system", action="store_true", help="do not install system packages")
    p.add_argument("--tools-only", action="store_true", help="only install missing packages and scanning tools")
    ARGS = p.parse_args()
    DRY, YES = ARGS.dry_run, ARGS.yes

    if os.geteuid() != 0 and not DRY:
        fail("Run the installer as root:  sudo bash install.sh")
    say("\033[1mWatchtower installer\033[0m" + ("  (dry run: nothing is changed)" if DRY else ""))
    if ARGS.uninstall:
        return uninstall()
    if ARGS.tools_only:
        system_packages()
        scanning_tools()
        wordlists()
        return ok("Tools are ready")

    if not ARGS.skip_system:
        system_packages()
    python_environment()
    if not ARGS.skip_tools:
        scanning_tools()
    wordlists()
    database()
    initial_settings()
    update_source()
    host, port, ip, pub = choose_address()
    service_ok = install_service(host, port)
    command_line_shortcut()
    open_firewall(port)
    wait_and_show(host, port, ip, pub, service_ok)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        say("\nCancelled. Run the installer again at any time; finished steps are skipped.")
        sys.exit(130)
