#!/bin/bash
# Launcher (used by launchd on macOS; works anywhere with bash). Reads secrets and settings from a private env file so the
# token is never in the plist or in git.
#
#   ~/.config/agent-board/env  (chmod 600, directory 700), for example:
#     AGENT_BOARD_PORT=8765
#     AGENT_BOARD_BIND_TAILSCALE=1   # bind this machine's Tailscale IPv4 instead of loopback
#     AGENT_BOARD_ALLOWED_HOSTS=my-board-host,my-board-host.<your-tailnet>.ts.net   # MagicDNS names clients use
#     # AGENT_BOARD_TLS_CERT=... AGENT_BOARD_TLS_KEY=...   # optional HTTPS (tailscale cert), see SECURITY.md
#     # AGENT_BOARD_RETENTION_DAYS=30
#     # Migration only (default off): accept the old shared token as any not-yet-claimed session.
#     # AGENT_BOARD_LEGACY_SHARED_TOKEN=1
#     # AGENT_BOARD_TOKEN=<old shared token>
#   Client credentials are minted with deploy/admin.sh and stored hashed in the database.
#     # AGENT_BOARD_HOST=100.x.y.z    # optional explicit bind address (default 127.0.0.1)
#     # AGENT_BOARD_PORT=8765
#     # AGENT_BOARD_DB=$HOME/Library/Application Support/agent-board/board.sqlite

set -u
umask 077
ENV_FILE="${AGENT_BOARD_ENV_FILE:-$HOME/.config/agent-board/env}"
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [[ ! -r "$ENV_FILE" ]]; then
  echo "agent-board: missing $ENV_FILE" >&2
  exit 78
fi
# refuse an env file that someone else owns or can write (it is sourced as shell code)
if [[ -n "$(find "$ENV_FILE" \( ! -user "$(id -u)" -o -perm -020 -o -perm -002 \) -print 2>/dev/null)" ]]; then
  echo "agent-board: $ENV_FILE must be owned by $(id -un) and not group/world writable (chmod 600)" >&2
  exit 78
fi
set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a
export AGENT_BOARD_ENV_FILE="$ENV_FILE"   # the server checks its permissions at startup

if [[ -z "${AGENT_BOARD_HOST:-}" && "${AGENT_BOARD_BIND_TAILSCALE:-0}" == "1" ]]; then
  TS="$(command -v tailscale || echo /Applications/Tailscale.app/Contents/MacOS/Tailscale)"
  # Tailscale may not be up yet at login: wait up to ~2 minutes before giving up (launchd will retry).
  for _ in $(seq 1 60); do
    AGENT_BOARD_HOST="$("$TS" ip -4 2>/dev/null | head -n1)"
    [[ -n "$AGENT_BOARD_HOST" ]] && break
    sleep 2
  done
  [[ -n "$AGENT_BOARD_HOST" ]] || { echo "agent-board: no Tailscale IPv4; refusing to bind elsewhere" >&2; exit 75; }
fi
export AGENT_BOARD_HOST="${AGENT_BOARD_HOST:-127.0.0.1}"

export AGENT_BOARD_DB="${AGENT_BOARD_DB:-$HOME/Library/Application Support/agent-board/board.sqlite}"
mkdir -p -m 700 "$(dirname "$AGENT_BOARD_DB")" "$APP_DIR/logs"
cd "$APP_DIR"
exec "$APP_DIR/venv/bin/python" -m agent_board --http
