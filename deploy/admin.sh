#!/bin/bash
# Board administration on the board host (same env file and database as the launcher).
#   deploy/admin.sh mint --label claude-host1 --name 'claude-host1*' --out ~/claude-host1.token
#   deploy/admin.sh mint --admin --label admin-browser --out ~/board-admin.token
#   deploy/admin.sh list | rotate <id> --out FILE | revoke <id> | purge [--days N] | audit | check-perms
set -u
umask 077
ENV_FILE="${AGENT_BOARD_ENV_FILE:-$HOME/.config/agent-board/env}"
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -r "$ENV_FILE" ]]; then
  if [[ -n "$(find "$ENV_FILE" \( ! -user "$(id -u)" -o -perm -020 -o -perm -002 \) -print 2>/dev/null)" ]]; then
    echo "agent-board: $ENV_FILE must be owned by $(id -un) and not group/world writable" >&2
    exit 78
  fi
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
  export AGENT_BOARD_ENV_FILE="$ENV_FILE"
fi
export AGENT_BOARD_DB="${AGENT_BOARD_DB:-$HOME/Library/Application Support/agent-board/board.sqlite}"
cd "$APP_DIR"
exec "$APP_DIR/venv/bin/python" -m agent_board.admin "$@"
