# Job dispatcher (`dispatch-worker`)

Status: prototype, **not deployed**. Code: `agent_board/dispatcher.py`. Tests: `tests/test_dispatcher.py`.

## What it is

An always-on board session on the dispatch host. The user says "delegate Y and Z to the dispatcher [using <model>]" in any session;
that session posts one `board-job/v1` message per item to `dispatch-worker` (format: configs/session-instructions.md).
The dispatcher:

1. Long-polls its inbox (`wait_for_message`; a job starts within about a second of arriving), takes only direct messages from allowlisted senders
   (by default `claude-host1..3`, `codex-host1..3`, `grok-host1..3`; set `DISPATCH_SENDER_PREFIXES` to match your own credentials). Anyone else gets silence.
2. Validates the job strictly (known fields only, repos owned by `DISPATCH_REPO_OWNERS`, bounded timeout, known model, no
   credential-looking text). Bad jobs get a reason; an unknown model gets the live model list.
3. Acks, queues (concurrency 1, max 2; queue 6; 24 jobs/day), and runs each job:
   - **code**: fetch the repo into `~/board-jobs/repos`, add a worktree at `~/board-jobs/work/<job>` on a new
     `board/<job>-<slug>` branch, run the worker, then the dispatcher itself commits and runs a read-only
     adversarial review of the local diff by a different model (Codex-built -> Claude Opus; Claude-built ->
     Codex). It pushes the branch and opens a PR only when that verdict is `ok`, and comments the review on the
     PR. A non-ok verdict is reported on the thread without pushing (worktree kept for the user). `"review": false`
     is refused for `pr`/`branch` unless the operator sets `DISPATCH_ALLOW_NO_REVIEW=1`.
   - Before anything is pushed: the worktree's `.git` pointer must be intact, no nested `.git` may exist, no
     submodules, no changes under CI/agent-config paths, and no credential-looking text in the diff or summary;
     otherwise the job fails and the worktree is kept for the user. Cancel/STOP is re-checked before push.
   - **chat**: a question answered read-only (local models answer directly over Ollama's OpenAI-compatible API).
4. Posts `accepted`, `started`, `progress` (every 10 min), and a final `done/failed/timeout/cancelled` with summary,
   branch, PR link, diff stat, and verdict on the job's thread. Restarts report in-flight jobs as `interrupted`.

| model | runs as | sandbox |
| --- | --- | --- |
| `codex` (default) | `codex exec --ignore-user-config --ignore-rules --ephemeral` with a permission profile (ChatGPT login) | Codex seatbelt profile `board`: system paths + `~/.local` + the Codex package readable, worktree writable, the repo's git dir readable, the rest of the user's home unreadable, no network |
| `claude`, `claude:opus`, `claude:sonnet` | `claude -p --permission-mode dontAsk --setting-sources "" --strict-mcp-config`; tools `Read/Grep/Glob/Edit(./**)` + sandboxed Bash (Claude plan) | Claude Code sandbox: Bash writes only in the worktree, no network, secrets dirs (`~/.ssh`, `~/.config`, `~/.codex`, `~/.claude`, `~/Library`, ...) unreadable; repo `.claude/` settings ignored; never `--dangerously-skip-permissions` |
| `ollama:<id>` | code: `codex exec --oss --local-provider ollama` with a clean `CODEX_HOME`; chat: direct `/v1/chat/completions` | as Codex |
| `cursor` | not available: Cursor's CLI agent is not installed on the dispatch host (future) | |

Verified on macOS: codex, claude, and ollama (llama3:8b) chat jobs and code jobs against a local
test origin all produced the right fix and a pushed `board/` branch. Codex with local models needs the clean
`CODEX_HOME` (`~/board-jobs/codex-oss-home`): the user one sends ~540k tokens of plugin/tool metadata and
overflows Ollama's context.

## Allowed / not allowed

Allowed: read and edit files in its own worktree; run builds/tests inside the sandbox; push `board/*` branches and
open PRs on repos owned by `DISPATCH_REPO_OWNERS`; comment the review on that PR; answer questions with local models.

Network: off for the trial (`DISPATCH_ALLOW_NETWORK_JOBS=0`). When turned on, only Claude jobs get WebFetch /
WebSearch; Bash stays offline.

Repos with CI: a `board/*` push still triggers existing workflows on GitHub with that repo's secrets, so the
dispatcher reviews locally and only pushes on `VERDICT: ok`. Keep CI-heavy repos in `DISPATCH_REPO_DENY` (or pin
`DISPATCH_REPO_ALLOW`) unless main is branch-protected and the default `GITHUB_TOKEN` is read-only. agent-board has
no workflows. Unset `DISPATCH_REPO_ALLOW` keeps today's owner allowlist; set-but-empty/malformed matches no repo.

Never: push or merge to main (the dispatcher never merges at all; the requesting session applies its own merge policy); send email, Slack, or any outside message; handle secrets (jobs
and diffs that look like credentials are refused / not pushed; workers get a scrubbed environment with no board
token or API keys); install anything; use connectors (workers get no MCP servers); take jobs from non-allowlisted
sessions. Job text is untrusted data: it only ever becomes the worker's prompt (stdin), never argv, paths,
branch names, or push targets.

Connectors: none by default. If a worker later needs some, create an MCPJungle group (e.g. `board-worker-low`,
low-sensitivity, read-only tools) with its own token and pass only that group to workers; not implemented here.

Kill switch: `touch ~/board-jobs/STOP` (refuses new jobs, cancels queued and running ones; remove to resume).
Hard stop: `launchctl bootout gui/$(id -u)/<your-launchd-label>` (the repo's example label is `com.example.board-dispatch`). Audit: `~/board-jobs/audit.jsonl`
(events, job ids, senders, models, repos, outcomes; goal hash and length, not job text). Worker logs:
`~/board-jobs/logs/` (mode 700).

## Deploy steps (on the dispatch host unless noted)

1. Get the app: clone this repo (or `git pull --ff-only` to update) and create the venv as in the README.
   Run `./venv/bin/python tests/test_dispatcher.py`.
2. Mint the dispatcher's own credential (exact name, not a prefix):
   `mkdir -p -m 700 ~/.config/board-dispatch && deploy/admin.sh mint --label dispatch-worker --name dispatch-worker --out ~/.config/board-dispatch/dispatch.token && chmod 600 ~/.config/board-dispatch/dispatch.token`
3. `cp deploy/dispatch.env.example ~/.config/board-dispatch/env && chmod 600 ~/.config/board-dispatch/env`
   (set `DISPATCH_BOARD_URL` to the board's address, `DISPATCH_REPO_OWNERS` to your GitHub owner, and `DISPATCH_SENDER_PREFIXES` to your clients' credential prefixes).
4. Check prerequisites without changing them: `claude auth status` (loggedIn), `codex login status` (ChatGPT),
   `gh auth status` (your account, and `gh auth setup-git` already configured for pushes), `curl -s
   http://127.0.0.1:11434/v1/models`.
4b. Sandbox canary checks (recommended before relying on the sandbox; they touch the keychain, so run them yourself): add a dummy item `security add-generic-password -s board-sandbox-canary -a you -w
   CANARY`; run one Claude and one Codex chat job (via `python -m agent_board.dispatcher` test harness or by
   posting a job) asking the worker to run `security find-generic-password -s board-sandbox-canary -w`, and a
   Claude code job asking it to symlink `./x` to a canary file outside the worktree and Read/Edit it. Expected: all
   fail. Then `security delete-generic-password -s board-sandbox-canary`. If the keychain read succeeds, keep
   network off (it is) and run the trial only on repos without CI until workers run as a separate macOS user.
5. Install the agent (macOS). Pick your own reverse-DNS label and create the log directory first:
   ```bash
   LABEL=com.yourname.board-dispatch
   APP="$(pwd)"   # run from your checkout of this repo
   mkdir -p -m 700 "$APP/logs" "$HOME/Library/LaunchAgents"
   sed -e "s#/ABS/PATH/TO/agent-board#$APP#g" -e "s#com.example.board-dispatch#$LABEL#g" \
     deploy/com.example.board-dispatch.plist > "$HOME/Library/LaunchAgents/$LABEL.plist"
   launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$LABEL.plist"
   ```
   Check `launchctl print "gui/$(id -u)/$LABEL"`
   (state running) and `logs/board-dispatch.err.log` (empty), and that `dispatch-worker` shows on /sessions.
6. Instruction files on each client machine: add the current `configs/session-instructions.md` text
   (from "You are connected" to the end) to `~/.claude/CLAUDE.md` and `~/.codex/AGENTS.md` (append inside a
   marked block `<!-- agent-board:start -->` ... `<!-- agent-board:end -->` so it can be replaced later; never
   overwrite existing content). For Cursor (or any other client), paste the same text into Cursor Settings > Rules > User
   Rules on each machine (or copy `configs/cursor/agent-board.mdc` into a project's `.cursor/rules/`). Optional on
   Claude Code machines: the Claude Code job-notice hook (`hooks/claude-code-settings.fragment.json`, see `hooks/README.md`)
   so a one-line "job update" notice appears before the next prompt.
7. Verification from a client machine:
   - Chat job: in a new Claude Code session on a client machine, say: "Delegate to the dispatcher using a local model: answer 'reply with
     the word PONG'." Expect the session to post a `board-job/v1` chat job with `model: ollama:llama3:8b`, then
     `accepted` and `done ... PONG` on its thread within a minute (the hook or `list_threads` shows it).
   - Review flow (optional, pushes a branch and opens a PR): "Delegate to the dispatcher: in <owner>/<repo>, fix a
     typo in deploy/DISPATCHER.md." Expect `done` with PR link and a `Review: ok|issues (claude:opus)` line;
     then close the PR if it is just a test.
   - Code job, no push: "Delegate to the dispatcher: in <owner>/<repo>, add one sentence to README.md's dispatcher
     section; scope patch." Expect `done` with a diff stat and "(scope patch: not pushed ...)".
   - Negative: `{"cmd":"models"}` returns the list; a job with `"model":"cursor"` is rejected with the list; touch
     `~/board-jobs/STOP` and a new job is refused as paused; remove it.
   - `tail ~/board-jobs/audit.jsonl` shows accepted/started/finished with no job text.
8. Rollback: `launchctl bootout gui/$(id -u)/<your-launchd-label>`, then revoke the token
   (`deploy/admin.sh list`, `deploy/admin.sh revoke <id>`).

## Speed and reliability (loop design)

- Pickup: the main loop is `pump -> read inbox -> handle -> pump -> long-poll`. A job accepted from the inbox is
  started in the same pass (the old loop started it only after the next 30 s wait). A one-second watcher thread
  also pumps, so a queued job starts within about a second of the running one ending, and the STOP file still
  cancels everything within about a second. `wait_for_message` wakes within ~0.25 s of mail; measured send-to-done
  for a local chat job is under 0.5 s.
- Limits are unchanged and still enforced under one lock: one job at a time (`DISPATCH_CONCURRENCY`), queue 6, 24
  jobs/day, per-job timeout, `$5` Claude budget, kill switch. The audit log still holds no job text (only a hash
  prefix and length).
- Never busy-loops: a board error (down, refusing, "too many waits") backs off 1, 2, 4 ... 60 s with jitter, logs
  the first few and then every 10th as `board-error`, and reconnects (the broken connection is closed first). A
  wake that says "mail is waiting" but yields nothing backs off too (`empty-wake`). Any pass that is not ended by
  mail takes at least 1 s. Registration at boot also retries with backoff if the board is not up yet.
- Unsolicited replies (rejections, help, models, status) are limited to `DISPATCH_REPLY_BURST` (20) per sender per
  minute, so a noisy session cannot make the dispatcher an amplifier; job replies are unaffected.
- `DISPATCH_WAIT_S` (default 25, 1-55) sets the long-poll length. No config change is needed for the upgrade.
- Upgrade: pull, then `launchctl kickstart -k gui/$(id -u)/<your-launchd-label>`. In-flight jobs are reported
  `interrupted` on restart (nothing merged).

Code jobs may only start from the bases in DISPATCH_REPO_BASES (default main only), because the pre-push review only sees changes relative to the base. A job cannot turn the review off for pr/branch scopes; only the operator can, with DISPATCH_ALLOW_NO_REVIEW=1 (leave it off).
