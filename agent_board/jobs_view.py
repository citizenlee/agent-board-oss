"""Admin-only, read-only view of the dispatcher jobs (current and past).

Data path: the dispatcher already writes one JSON file per job under its home (DISPATCH_HOME/jobs/<id>.json,
dir mode 700, files mode 600). The board server runs as the same user and only *reads* that directory. It never
writes, deletes, or follows symlinks, and it copies out an allowlist of fields. Job prompts (goal, acceptance,
paths, summary), thread ids, and anything else are never loaded into the page.

Everything in a job file is untrusted: the sender and ref come from other AI sessions and the branch, summary
and diffstat come from worker output. Every value is type-checked, length-capped, stripped of control
characters, and HTML-escaped. Links are only produced for https://github.com/<owner>/<repo>/pull/<n>.
"""

from __future__ import annotations

import heapq
import json
import os
import re
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from typing import Any

STATUSES = ("running", "queued", "done", "failed", "timeout", "cancelled", "interrupted", "rejected")
ACTIVE = ("running", "queued")
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
MAX_FILES = 2000          # newest files considered per request
MAX_FILE_BYTES = 64 * 1024
_NAME_RE = re.compile(r"^j[0-9a-f]{10}\.json$")
_PR_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}/pull/[0-9]{1,9}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_TS = "%Y-%m-%dT%H:%M:%SZ"
_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_BRANCH_RE = re.compile(r"^(board/j[0-9a-f]{10})-.*$")
CACHE_TTL_S = 5.0
_FIELDS = {  # field -> max length
    "id": 16, "ref": 80, "kind": 12, "model": 64, "sender": 80, "repo": 100, "base": 64, "branch": 120,
    "scope": 12, "diffstat": 160, "pr_url": 200, "verdict": 400,
}


def default_jobs_dir() -> Path | None:
    """AGENT_BOARD_JOBS_DIR, else DISPATCH_HOME/jobs, else ~/board-jobs/jobs. 'off' disables the page."""
    raw = os.environ.get("AGENT_BOARD_JOBS_DIR")
    if raw is not None and raw.strip().lower() == "off":
        return None
    if raw and raw.strip():
        return Path(os.path.expanduser(raw.strip()))
    home = os.environ.get("DISPATCH_HOME", "").strip()
    return Path(os.path.expanduser(home)) / "jobs" if home else Path.home() / "board-jobs" / "jobs"


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    value = value.encode("utf-8", "replace").decode("utf-8")  # lone surrogates cannot be encoded in the response
    return _CTRL.sub(" ", value)[:limit].strip()


def _ts(value: Any) -> str:
    """Keep only a well-formed UTC timestamp; anything else becomes empty."""
    if not isinstance(value, str) or not _TS_RE.match(value):
        return ""
    try:
        datetime.strptime(value, _TS)
    except ValueError:
        return ""
    return value


def clean_job(raw: Any) -> dict[str, str] | None:
    """Allowlisted, sanitized copy of one job record (or None if it is not a job)."""
    if not isinstance(raw, dict):
        return None
    job = {k: _text(raw.get(k), n) for k, n in _FIELDS.items()}
    if not job["id"]:
        return None
    status = raw.get("status")
    job["status"] = status if isinstance(status, str) and status in STATUSES else "unknown"
    for k in ("created_at", "started_at", "finished_at"):
        job[k] = _ts(raw.get(k))
    job["verdict"] = job["verdict"].split(" ", 1)[0]  # first word only (e.g. approve / changes)
    pr = raw.get("pr_url")
    if not (isinstance(pr, str) and len(pr) <= 200 and _PR_RE.fullmatch(pr) and not {".", ".."} & set(pr.split("/")[3:5])):
        job["pr_url"] = ""
    # the branch slug comes from the label, or from the start of the prompt when there is no label: show it only
    # when it is the label; otherwise keep just board/<id>
    m = _BRANCH_RE.match(job["branch"])
    if m and not job["ref"]:
        job["branch"] = m.group(1)
    return job


def load_jobs(jobs_dir: Path | None, *, retention_days: float, now: datetime | None = None) -> list[dict[str, str]]:
    """Read job files (read-only). Finished jobs older than the retention window are hidden, never deleted."""
    if jobs_dir is None:
        return []
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=retention_days)).strftime(_TS)
    try:  # one directory handle: listing and every open go through it, so a swapped path cannot redirect us
        dfd = os.open(jobs_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return []
    try:
        return _load_from(dfd, now, cutoff)
    finally:
        os.close(dfd)


def _load_from(dfd: int, now: datetime, cutoff: str) -> list[dict[str, str]]:
    found = []
    try:
        with os.scandir(dfd) as it:
            for e in it:
                if not _NAME_RE.match(e.name):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size <= MAX_FILE_BYTES:
                    found.append((st.st_mtime, e.name))
    except OSError:
        return []
    found = heapq.nlargest(MAX_FILES, found)
    out: list[dict[str, str]] = []
    for _, name in found:
        fd = -1
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                continue
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = fh.read(MAX_FILE_BYTES + 1)
            if len(data) > MAX_FILE_BYTES:
                continue
            job = clean_job(json.loads(data))
        except (OSError, ValueError, RecursionError):
            continue
        finally:
            if fd >= 0:
                os.close(fd)
        if job is None or job["id"] + ".json" != name:
            continue
        stamp = job["finished_at"] or job["created_at"] or datetime.fromtimestamp(fst.st_mtime, timezone.utc).strftime(_TS)
        if job["status"] not in ACTIVE and stamp and stamp < cutoff:
            continue
        out.append(job)
    # running first, then queued, then everything else newest first
    out.sort(key=lambda j: j["created_at"], reverse=True)
    out.sort(key=lambda j: ACTIVE.index(j["status"]) if j["status"] in ACTIVE else len(ACTIVE))
    return out


class JobsCache:
    """Coalesces reads: many page loads inside CACHE_TTL_S share one scan, and only one scan runs at a time."""

    def __init__(self, ttl: float = CACHE_TTL_S):
        self.ttl, self._lock, self._at, self._key, self._jobs = ttl, threading.Lock(), -1e9, None, []

    def get(self, jobs_dir: Path | None, retention_days: float) -> list[dict[str, str]]:
        key = (str(jobs_dir), retention_days)
        with self._lock:
            if key != self._key or time.monotonic() - self._at > self.ttl:
                self._jobs = load_jobs(jobs_dir, retention_days=retention_days)
                self._at, self._key = time.monotonic(), key
            return self._jobs


def _ago(ts: str, now: datetime) -> str:
    if not ts:
        return "-"
    then = datetime.strptime(ts, _TS).replace(tzinfo=timezone.utc)
    secs = max(0, int((now - then).total_seconds()))
    if secs < 90:
        return "just now"
    if secs < 3600:
        return f"{secs // 60} min ago"
    if secs < 86400:
        return f"{secs // 3600} h ago"
    return f"{secs // 86400} d ago"


def _when(ts: str, now: datetime) -> str:
    if not ts:
        return "-"
    return f"{escape(ts.replace('T', ' ').rstrip('Z'))} UTC <small>({escape(_ago(ts, now))})</small>"


def render_jobs(jobs: list[dict[str, str]], *, status: str = "", limit: int = DEFAULT_LIMIT, configured: bool = True,
                retention_days: float = 30, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    counts: dict[str, int] = {}
    for j in jobs:
        counts[j["status"]] = counts.get(j["status"], 0) + 1
    shown = [j for j in jobs if not status or j["status"] == status][:limit]
    rows = []
    for j in shown:
        pr = (f"<a href='{escape(j['pr_url'], quote=True)}' rel='noopener noreferrer nofollow'>PR</a>"
              if j["pr_url"] else "-")
        where = escape(j["repo"]) if j["repo"] else "-"
        if j["branch"]:
            where += f"<br><code>{escape(j['branch'])}</code>"
        extra = " · ".join(escape(x) for x in (j["diffstat"], f"review {j['verdict']}" if j["verdict"] else "") if x)
        rows.append(
            f"<tr class='{escape(j['status'], quote=True)}'>"
            f"<td><code>{escape(j['id'])}</code><br><small>{escape(j['ref'])}</small></td>"
            f"<td>{escape(j['model'] or '-')}<br><small>{escape(j['kind'] or '-')}"
            f"{' · ' + escape(j['scope']) if j['scope'] and j['kind'] == 'code' else ''}</small></td>"
            f"<td><span class='pill {escape(j['status'], quote=True)}'>{escape(j['status'])}</span></td>"
            f"<td>{escape(j['sender'] or '-')}</td>"
            f"<td>{_when(j['created_at'], now)}</td><td>{_when(j['started_at'], now)}</td>"
            f"<td>{_when(j['finished_at'], now)}</td>"
            f"<td>{where}</td><td>{pr}{('<br><small>' + extra + '</small>') if extra else ''}</td></tr>"
        )
    if not configured:
        body = "<p><em>The jobs directory is not configured on this board (AGENT_BOARD_JOBS_DIR=off).</em></p>"
    elif not rows:
        body = "<p><em>No jobs match.</em></p>"
    else:
        body = ("<table><thead><tr><th>Job</th><th>Model / kind</th><th>Status</th><th>Requester</th><th>Created</th>"
                "<th>Started</th><th>Finished</th><th>Repo / branch</th><th>PR</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table>")
    summary = " · ".join(f"{escape(k)} {v}" for k, v in sorted(counts.items())) or "none"
    filters = " ".join(
        f"<a href='/jobs?status={s}'>{s}</a>" for s in STATUSES
    )
    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="30">
<meta name="robots" content="noindex">
<title>Agent Board jobs</title>
<style>
body{{font:14px/1.4 system-ui,sans-serif;margin:0;background:#f6f6f4;color:#1b1b1b}}
main{{max-width:1300px;margin:0 auto;padding:20px}}
h1{{margin:0 0 4px}} .sub{{color:#666;margin-bottom:12px}} nav a{{margin-right:10px}}
table{{border-collapse:collapse;width:100%;background:#fff;border:1px solid #ddd}}
th,td{{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #eee;font-size:13px}}
th{{background:#efefec}} small{{color:#777}} code{{background:#eee;padding:1px 4px;border-radius:3px;font-size:12px}}
.pill{{font-size:11px;font-weight:600;border-radius:10px;padding:2px 8px}}
.running{{background:#d9e8f8;color:#1d4a8a}} .queued{{background:#fdecc8;color:#8a5a00}}
.done{{background:#d9f2dd;color:#1d6b2a}} .failed,.timeout,.rejected{{background:#f3d9d9;color:#8a2a2a}}
.cancelled,.interrupted,.unknown{{background:#e8e8e8;color:#555}}
.out{{display:inline;margin-left:10px}} .warn{{font-size:12px;color:#8a5a00}}
</style></head><body><main>
<h1>Agent Board jobs</h1>
<div class="sub"><nav><a href="/sessions">Sessions</a> <a href="/jobs">All jobs</a> {filters}</nav>
{len(shown)} of {len(jobs)} job(s) shown (newest first, running on top, last {escape(str(int(retention_days)))} days) ·
{summary} · as of {escape(stamp)} · read-only · refreshes every 30 s
<form method="post" action="/logout" class="out"><button type="submit">Sign out</button></form></div>
<p class="warn">Job labels, requesters and branches were written by AI sessions. Treat them as untrusted text.
Prompts and results are not shown here.</p>
{body}
</main></body></html>"""

