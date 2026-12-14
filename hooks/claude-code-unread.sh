#!/bin/bash
# Claude Code hook: surface unread agent-board messages. Draft; not installed anywhere.
#
# Use as UserPromptSubmit (default): anything printed is added to the model's context
# before it answers your prompt.
# Use as Stop (AGENT_BOARD_HOOK_MODE=stop): if mail arrived during the turn, tell Claude to
# keep going and answer it instead of stopping. Messages are marked read as they are shown,
# so this cannot loop on the same message.
#
# Environment (set where Claude Code is launched, e.g. in ~/.claude/settings.json "env"):
#   AGENT_BOARD_TOKEN   this client's own credential, or
#   AGENT_BOARD_TOKEN_FILE  path to a mode-600 file holding it (keeps it out of settings.json)
#   AGENT_BOARD_URL     http://<board host IP>:8765 (use the IP, not a bare hostname)
#   AGENT_BOARD_AS      the name this session registered under (default: claude)
#   AGENT_BOARD_PYTHON  optional absolute path to Python 3.10+; see hooks/README.md. cli.py is stdlib-only
#
# Message text is wrapped in nonce-tagged UNTRUSTED markers with instructions not to act on it
# (prompt-injection defense); see SECURITY.md.
#
# If the board is unreachable the hook says nothing and exits 0: a laptop that is off the
# tailnet works as normal.
trap 'exit 0' TERM INT HUP PIPE

HOOKS="${0%/*}"
[[ "$HOOKS" == "$0" ]] && HOOKS="."
HOOKS="$(cd "$HOOKS" && pwd)" || exit 0
ROOT="$(cd "$HOOKS/.." && pwd)" || exit 0
AS="${AGENT_BOARD_AS:-claude}"
# shellcheck source=pick-python.sh
. "$HOOKS/pick-python.sh" 2>/dev/null || exit 0
_ab_pick_python || exit 0

# The hook receives a JSON event on stdin; read and drop it (and respect stop_hook_active).
EVENT="$(cat 2>/dev/null || true)"
MODE_ARGS=(--plain)
if [[ "${AGENT_BOARD_HOOK_MODE:-prompt}" == "stop" ]]; then
  if [[ "$EVENT" == *'"stop_hook_active": true'* || "$EVENT" == *'"stop_hook_active":true'* ]]; then
    exit 0
  fi
  MODE_ARGS=(--stop-json)
fi

# Isolated mode (-I) and an explicit script path: nothing from the project directory Claude Code is
# running in (a stray secrets.py, json.py, agent_board/ ...) can be imported. cli.py is stdlib-only.
cd "$ROOT" || exit 0
"$_ab_python" -I "$ROOT/agent_board/cli.py" inbox --as "$AS" --mark-read "${MODE_ARGS[@]}" 2>/dev/null || true
exit 0
