#!/usr/bin/env bash
# Watchtower installer: run it with   sudo bash install.sh
set -e
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$SELF")"

if [ "$(id -u)" -ne 0 ]; then
  echo "The installer needs root. Running it again with sudo..."
  exec sudo -E bash "$SELF" "$@"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is not installed. Installing it..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y python3
  else
    echo "Please install Python 3 and run this again."; exit 1
  fi
fi

exec python3 install.py "$@"
