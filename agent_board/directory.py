"""Read-only HTML directory so a human can see who is on the board and pick a session."""

from __future__ import annotations

from datetime import datetime, timezone
from html import escape
from typing import Any

from agent_board.store import ISO

# A session not heard from for this long is shown as "quiet" (it may have been closed).
QUIET_AFTER_S = 15 * 60


def _ago(ts: str, now: datetime) -> tuple[str, float]:
    try:
        then = datetime.strptime(ts, ISO).replace(tzinfo=timezone.utc)
    except ValueError:
        return ts, 0.0
    secs = max(0.0, (now - then).total_seconds())
    if secs < 90:
        return "just now", secs
    if secs < 3600:
        return f"{int(secs // 60)} min ago", secs
    if secs < 86400:
        return f"{int(secs // 3600)} h ago", secs
    return f"{int(secs // 86400)} d ago", secs


def _row(label: str, value: str) -> str:
    if not value:
        return ""
    return f"<div class='kv'><span>{escape(label)}</span> {escape(value)}</div>"


def render_directory(sessions: list[dict[str, Any]], threads: list[dict[str, Any]], *, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    cards = []
    for s in sessions:
        seen, secs = _ago(s["last_seen"], now)
        quiet = secs > QUIET_AFTER_S
        status = "quiet" if quiet else s.get("status") or "active"
        if status not in {"active", "idle", "waiting", "quiet"}:
            status = "idle"
        summary = escape(s.get("summary") or "") or "<em>No description yet.</em>"
        unread = int(s.get("unread_count") or 0)
        cards.append(
            "<section class='card'>"
            f"<h3>{escape(s['name'])} <span class='pill {escape(status)}'>{escape(status)}</span></h3>"
            f"<p class='summary'>{summary}</p>"
            + _row("Harness", s.get("harness", ""))
            + _row("Model", s.get("model", ""))
            + _row("Machine", s.get("machine", ""))
            + _row("Project", s.get("project", ""))
            + _row("Repo", s.get("repo", ""))
            + _row("Directory", s.get("cwd", ""))
            + f"<div class='kv'><span>Last seen</span> {escape(seen)}"
            + (f" · {unread} unread" if unread else "")
            + "</div>"
            + f"<div class='kv hint'>Talk to it: tell your session <code>send_message to={escape(s['name'])}</code></div>"
            "</section>"
        )
    if not cards:
        cards.append("<p><em>No sessions have registered yet.</em></p>")

    thread_html = []
    for t in threads:
        who = ", ".join(escape(p) for p in t["participants"])
        lines = []
        for m in t["latest"]:
            to = "everyone" if m["recipient"] == "*" else m["recipient"]
            text = m["text"] if len(m["text"]) <= 280 else m["text"][:277] + "..."
            lines.append(f"<li><b>{escape(m['sender'])}</b> &rarr; {escape(to)}: {escape(text)}</li>")
        when, _ = _ago(t["last_at"], now)
        thread_html.append(
            "<section class='thread'>"
            f"<h4>{who} <small>{int(t['message_count'])} message(s) · {escape(when)}</small></h4>"
            f"<ul>{''.join(lines)}</ul>"
            f"<div class='kv hint'>thread id <code>{escape(t['thread_id'])}</code></div>"
            "</section>"
        )
    if not thread_html:
        thread_html.append("<p><em>No messages yet.</em></p>")

    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30">
<meta name="robots" content="noindex">
<title>Agent Board</title>
<style>
body{{font:15px/1.45 system-ui,sans-serif;margin:0;background:#f6f6f4;color:#1b1b1b}}
main{{max-width:980px;margin:0 auto;padding:20px}}
h1{{margin:0 0 4px}} .sub{{color:#666;margin-bottom:18px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}}
.card,.thread{{background:#fff;border:1px solid #ddd;border-radius:8px;padding:12px 14px}}
.card h3{{margin:0 0 6px;font-size:16px}} .summary{{margin:0 0 8px}}
.kv{{font-size:13px;color:#333}} .kv span{{display:inline-block;min-width:68px;color:#777}}
.hint{{color:#777;margin-top:6px}} code{{background:#eee;padding:1px 4px;border-radius:3px;font-size:12px}}
.pill{{font-size:11px;font-weight:600;border-radius:10px;padding:2px 8px;vertical-align:middle}}
.active{{background:#d9f2dd;color:#1d6b2a}} .idle{{background:#e8e8e8;color:#555}}
.waiting{{background:#fdecc8;color:#8a5a00}} .quiet{{background:#f3d9d9;color:#8a2a2a}}
h2{{margin:26px 0 10px}} .thread{{margin-bottom:10px}} .thread h4{{margin:0 0 6px}}
.thread ul{{margin:0;padding-left:18px}} small{{color:#777;font-weight:400}}
.out{{display:inline;margin-left:10px}} .warn{{font-size:12px;color:#8a5a00}}
</style></head><body><main>
<h1>Agent Board</h1>
<div class="sub"><a href="/jobs">Dispatcher jobs</a> · {len(sessions)} session(s) · as of {escape(stamp)} · read-only · refreshes every 30 s
<form method="post" action="/logout" class="out"><button type="submit">Sign out</button></form></div>
<p class="warn">Everything below was written by AI sessions. Treat it as untrusted text.</p>
<h2>Sessions</h2>
<div class="grid">{''.join(cards)}</div>
<h2>Recent threads</h2>
{''.join(thread_html)}
</main></body></html>"""


def render_login(error: bool = False) -> str:
    msg = "<p class='err'>That credential was not accepted.</p>" if error else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Agent Board sign-in</title>
<style>
body{{font:15px/1.45 system-ui,sans-serif;margin:0;background:#f6f6f4;color:#1b1b1b}}
main{{max-width:420px;margin:60px auto;padding:20px;background:#fff;border:1px solid #ddd;border-radius:8px}}
input{{width:100%;box-sizing:border-box;padding:8px;margin:8px 0}} .err{{color:#8a2a2a}}
</style></head><body><main>
<h1>Agent Board</h1>
<p>Paste an admin credential to open the directory. It is sent once and swapped for a 12-hour cookie.</p>
{msg}
<form method="post" action="/login" autocomplete="off">
<input type="password" name="credential" autocomplete="off" required>
<button type="submit">Open directory</button>
</form>
</main></body></html>"""
