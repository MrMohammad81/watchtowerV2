#!/usr/bin/env python3
"""
Start the Watchtower web backend.

    python3 run_web.py                    # http://127.0.0.1:8000
    python3 run_web.py --port 9000
    python3 run_web.py --create-user      # create the account without the setup page
    python3 run_web.py --reset-password   # set a new password (needs server access)

By default it only listens on 127.0.0.1. Anything else should sit behind HTTPS
(for example a reverse proxy), because logins and tokens cross the network.
"""
import argparse
import getpass
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from web import auth  # noqa: E402


def ask_password():
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match.")
    return first


def main():
    parser = argparse.ArgumentParser(description="Watchtower web backend")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--create-user", action="store_true", help="create the account from the terminal")
    parser.add_argument("--reset-password", action="store_true", help="set a new password from the terminal")
    args = parser.parse_args()

    try:
        if args.create_user:
            if auth.has_user():
                sys.exit("An account already exists. Use --reset-password to change its password.")
            username = input("Username: ").strip()
            auth.create_user(username, ask_password())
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

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: listening on {args.host}. Put this behind HTTPS before exposing it.", flush=True)

    os.environ["WATCHTOWER_PUBLIC_URL"] = f"http://{args.host}:{args.port}/"
    uvicorn.run("web.app:app", host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
