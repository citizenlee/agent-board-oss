#!/bin/bash
# Launcher for the job dispatcher (agent_board.dispatcher). Draft; launchd runs this.
# Non-secret settings: ~/.config/board-dispatch/env (see deploy/dispatch.env.example).
# Credential: its own board token (exact name dispatch-worker) in a mode-600 file, never in env files.
set -u
umask 077
ENV_FILE="${DISPATCH_ENV_FILE:-$HOME/.config/board-dispatch/env}"
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -r "$ENV_FILE" ]]; then
  if [[ -n "$(find "$ENV_FILE" \( ! -user "$(id -u)" -o -perm -020 -o -perm -002 \) -print 2>/dev/null)" ]]; then
    echo "board-dispatch: $ENV_FILE must be owned by $(id -un) and not group/world writable" >&2
    exit 0  # config error: do not restart-loop
  fi
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi
export DISPATCH_BOARD_TOKEN_FILE="${DISPATCH_BOARD_TOKEN_FILE:-$HOME/.config/board-dispatch/dispatch.token}"
# Set DISPATCH_BOARD_URL (where the board listens) in the env file.
[[ -n "${DISPATCH_BOARD_URL:-}" ]] || { echo "board-dispatch: set DISPATCH_BOARD_URL in $ENV_FILE" >&2; exit 0; }
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
unset AGENT_BOARD_TOKEN AGENT_BOARD_TOKEN_FILE OPENAI_API_KEY ANTHROPIC_API_KEY
if [[ -e "${DISPATCH_HOME:-$HOME/board-jobs}/STOP" ]]; then
  echo "board-dispatch: kill switch present; starting paused (jobs are refused until STOP is removed)" >&2
fi
mkdir -p -m 700 "$APP_DIR/logs" "${DISPATCH_HOME:-$HOME/board-jobs}"
cd "$APP_DIR" || exit 1
exec "$APP_DIR/venv/bin/python" -m agent_board.dispatcher
