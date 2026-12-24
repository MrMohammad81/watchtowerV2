#!/usr/bin/env python3
"""
Start the Watchtower web backend.

    python3 run_web.py                    # http://127.0.0.1:8000
    python3 run_web.py --port 9000
    python3 run_web.py --host 0.0.0.0 --port 8443 --ssl-certfile data/tls.crt --ssl-keyfile data/tls.key
    python3 run_web.py --create-user      # create the account without the setup page
    python3 run_web.py --reset-password   # set a new password (needs server access)

By default it only listens on 127.0.0.1. To open it to the network, serve it over HTTPS
(--ssl-certfile and --ssl-keyfile, or a reverse proxy): without HTTPS the password and
the session cookie travel in clear text.
"""
import argparse
import getpass
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

REQUIRED = {"fastapi": "fastapi", "uvicorn": "uvicorn", "pymongo": "pymongo", "yaml": "PyYAML", "requests": "requests"}


def check_dependencies():
    import importlib
    missing = []
    for module, package in REQUIRED.items():
        try:
            importlib.import_module(module)
        except ImportError:
            missing.append(package)
    if missing:
        sys.exit("Missing Python packages: " + ", ".join(missing) +
                 "\nInstall everything with:  python -m pip install -r requirements-web.txt")


check_dependencies()

from web import auth, onboarding  # noqa: E402

WEB_JSON = os.path.join(BASE_DIR, "data", "web.json")


def saved_web():
    """Settings chosen during installation (data/web.json)."""
    try:
        with open(WEB_JSON, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def saved_address():
    data = saved_web()
    try:
        return str(data.get("host") or "127.0.0.1"), int(data.get("port") or 8000)
    except (TypeError, ValueError):
        return "127.0.0.1", 8000


def port_is_free(host, port):
    import socket
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def ask_password():
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match.")
    return first


def main():
    parser = argparse.ArgumentParser(description="Watchtower web backend")
    saved_host, saved_port = saved_address()
    parser.add_argument("--host", default=saved_host, help=f"address to listen on (default: {saved_host})")
    parser.add_argument("--port", type=int, default=saved_port, help=f"port (default: {saved_port})")
    parser.add_argument("--ssl-certfile", default=saved_web().get("ssl_certfile"), help="certificate (PEM) to serve HTTPS")
    parser.add_argument("--ssl-keyfile", default=saved_web().get("ssl_keyfile"), help="private key (PEM) for the certificate")
    parser.add_argument("--create-user", action="store_true", help="create the account from the terminal")
    parser.add_argument("--reset-password", action="store_true", help="set a new password from the terminal")
    args = parser.parse_args()

    try:
        if args.create_user:
            if auth.has_user():
                sys.exit("An account already exists. Use --reset-password to change its password.")
            username = input("Username: ").strip()
            auth.create_user(username, ask_password())
            onboarding.start()
            print("Account created.")
            return

        if args.reset_password:
            if not auth.has_user():
                sys.exit("No account exists yet. Use --create-user or open the setup page.")
            auth.set_password(ask_password())
            print("Password changed. All sessions were signed out.")
            return
    except auth.AuthError as e:
        sys.exit(str(e))

    import uvicorn

    if bool(args.ssl_certfile) != bool(args.ssl_keyfile):
        sys.exit("Give both --ssl-certfile and --ssl-keyfile.")
    for path in (args.ssl_certfile, args.ssl_keyfile):
        if path and not os.path.isfile(path):
            sys.exit(f"File not found: {path}")

    if not port_is_free(args.host, args.port):
        sys.exit(f"Port {args.port} on {args.host} is already in use. Choose another with --port, "
                 "or change the port saved in data/web.json.")

    https = bool(args.ssl_certfile)
    if args.host not in ("127.0.0.1", "localhost", "::1") and not https:
        print(f"WARNING: listening on {args.host} without HTTPS. Passwords and sessions are sent unencrypted; "
              "use --ssl-certfile/--ssl-keyfile or a reverse proxy with HTTPS.", flush=True)

    os.environ["WATCHTOWER_PUBLIC_URL"] = f"{'https' if https else 'http'}://{args.host}:{args.port}/"
    from web import tools
    if tools.install_after_update():
        print("Installing tools this version needs; see data/run/tools-install.log", flush=True)

    uvicorn.run("web.app:app", host=args.host, port=args.port, log_level="info",
                ssl_certfile=args.ssl_certfile, ssl_keyfile=args.ssl_keyfile)

if __name__ == "__main__":
    main()
