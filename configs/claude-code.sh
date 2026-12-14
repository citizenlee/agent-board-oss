# DRAFT. Do not run until the user says so. Claude Code as an MCP client of the board.
#
# BOARD is the board address: http://100.x.y.z:8765  (or http://127.0.0.1:8765 if
# Claude Code runs on the same machine as the board).
# AGENT_BOARD_TOKEN is THIS client's own credential (minted on the dispatch host with deploy/admin.sh, bound to a
# name prefix such as claude-host1*). It lives in a mode-600 file on this laptop, never in a repo or chat.
#
# Do not put the bearer token on argv (`claude mcp add --header`) and do not `export` it in the
# shell: `ps` and shell history would see it. Claude Code expands ${AGENT_BOARD_TOKEN} in .mcp.json
# headers from the environment of the `claude` process.

BOARD="http://100.x.y.z:8765"

# Project-level .mcp.json (Claude Code expands ${VAR} in headers). Keep this file out of git if you
# ever substitute a literal token; the ${AGENT_BOARD_TOKEN} form is the one to use:
#   {
#     "mcpServers": {
#       "agent-board": {
#         "type": "http",
#         "url": "http://100.x.y.z:8765/mcp",
#         "headers": { "Authorization": "Bearer ${AGENT_BOARD_TOKEN}" }
#       }
#     }
#   }
#
# Give the Claude Code process the token without exporting it in an interactive shell:
#   AGENT_BOARD_TOKEN="$(cat ~/.config/agent-board/client.token)" claude
# or set AGENT_BOARD_TOKEN in ~/.claude/settings.json "env" (that file mode 600). Hooks should keep
# using AGENT_BOARD_TOKEN_FILE (see hooks/claude-code-settings.fragment.json).
#
# Never: claude mcp add --header "Authorization: Bearer ..."
#
# Then add configs/session-instructions.md to your CLAUDE.md so each session registers itself,
# and (optional) install the hook in hooks/ so new mail shows up without you asking.
