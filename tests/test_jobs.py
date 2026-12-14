"""Tests for the admin-only /jobs page: auth, escaping, running vs finished rendering, PR link validation,
allowlisted fields (no prompts), read-only safe file handling."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx2

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_e2e import _free_port, board_server, mint  # noqa: E402

from agent_board import jobs_view  # noqa: E402

NOW = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
PAYLOADS = [
    "<script>alert(1)</script>",
    "\"'><img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "</style><style>body{display:none}</style>",
    "<meta http-equiv=refresh content='0;url=//evil'>",
]
SECRET_GOAL = "PROMPT-SENTINEL-do-not-show sk-live-abcdefghijklmnop"


def ts(minutes_ago: float) -> str:
    return (NOW - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def job(jid: str, status: str = "done", **kw) -> dict:
    base = {"id": jid, "sender": "claude-host1-x", "thread": "THREAD-SENTINEL", "goal": SECRET_GOAL, "kind": "code",
            "repo": "example-owner/agent-board", "base": "main", "paths": ["PATH-SENTINEL"],
            "acceptance": ["ACCEPT-SENTINEL"], "scope": "pr", "model": "codex", "network": False, "timeout_min": 30,
            "review": True, "ref": "label", "status": status, "created_at": ts(30), "started_at": ts(29),
            "finished_at": ts(20), "branch": f"board/{jid}-label", "pr_url": "", "diffstat": "1 file changed",
            "summary": "SUMMARY-SENTINEL", "verdict": "approve fine"}
    base.update(kw)
    return base


def put(d: Path, rec: dict, name: str | None = None) -> None:
    (d / (name or f"{rec['id']}.json")).write_text(json.dumps(rec))


def test_clean_and_load() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp) / "jobs"
        d.mkdir()
        put(d, job("j0000000001", "running", started_at=ts(1), finished_at="", pr_url=""))
        put(d, job("j0000000002", "queued", started_at="", finished_at="", created_at=ts(2)))
        put(d, job("j0000000003", "done", pr_url="https://github.com/example-owner/agent-board/pull/12", created_at=ts(100)))
        put(d, job("j0000000004", "failed", created_at=ts(10)))
        put(d, job("j0000000005", "done", created_at=ts(60 * 24 * 40), finished_at=ts(60 * 24 * 40)))  # past retention
        put(d, job("j0000000006", "running", created_at=ts(60 * 24 * 40), finished_at=""))  # active: always shown
        put(d, job("j0000000007", "weird-status"))
        put(d, job("j0000000008", "done", pr_url="javascript:alert(1)"))
        put(d, job("j0000000009", "done", pr_url="https://github.com.evil.example/a/b/pull/1"))
        put(d, job("j000000000a", "done", pr_url="https://github.com/a/b/pull/1?x=1"))
        put(d, job("j000000000b", "done", pr_url="http://github.com/a/b/pull/1"))
        put(d, job("j000000000c", "done", pr_url="https://github.com/a/b/pull/1\nsecond"))
        put(d, job("j000000000d", "done", sender="a\x1b[31mred\u202ebidi", ref="x" * 5000, created_at="not-a-time"))
        put(d, job("j000000000e"), name="j000000000f.json")        # id does not match the file name: ignored
        (d / "notes.json").write_text(json.dumps(job("j0000000010")))  # name not a job file: ignored
        (d / "j0000000011.json").write_text("{not json")
        (d / "j0000000012.json").write_text("[]")
        (d / "j0000000013.json").write_text(" " * (jobs_view.MAX_FILE_BYTES + 10))  # too big
        (d / "j0000000014.tmp").write_text(json.dumps(job("j0000000014")))
        secret = Path(tmp) / "outside.json"
        secret.write_text(json.dumps(job("j0000000015", ref="SYMLINK-SENTINEL")))
        os.symlink(secret, d / "j0000000015.json")                  # symlinks are never followed
        os.symlink(Path(tmp), d / "j0000000016.json")               # nor directories
        jobs = jobs_view.load_jobs(d, retention_days=30, now=NOW)
        ids = [j["id"] for j in jobs]
        assert ids[0:2] == ["j0000000001", "j0000000006"] and ids[2] == "j0000000002", ids  # running, then queued
        assert "j0000000005" not in ids and "j0000000006" in ids, "retention window hides old finished jobs only"
        for bad in ("j000000000f", "j000000000e", "j0000000010", "j0000000011", "j0000000012", "j0000000013",
                    "j0000000014", "j0000000015", "j0000000016"):
            assert bad not in ids, bad
        by = {j["id"]: j for j in jobs}
        assert by["j0000000003"]["pr_url"] == "https://github.com/example-owner/agent-board/pull/12"
        for i in ("08", "09", "0a", "0b", "0c"):
            assert by["j00000000" + i]["pr_url"] == "", i
        assert by["j0000000007"]["status"] == "unknown"
        assert by["j000000000d"]["created_at"] == "" and len(by["j000000000d"]["ref"]) == 80
        assert "\x1b" not in by["j000000000d"]["sender"] and "\u202e" not in by["j000000000d"]["sender"]
        assert by["j0000000003"]["verdict"] == "approve"
        blob = json.dumps(jobs)
        for s in ("SENTINEL", "sk-live", "goal", "summary", "thread"):
            assert s not in blob, s
        # branch slug derived from the prompt is not shown when there is no label; PR dot segments are refused
        c = jobs_view.clean_job(job("j0000000001", ref="", branch="board/j0000000001-secret-goal-text"))
        assert c["branch"] == "board/j0000000001", c["branch"]
        c = jobs_view.clean_job(job("j0000000001", ref="lbl", branch="board/j0000000001-lbl"))
        assert c["branch"] == "board/j0000000001-lbl"
        for u in ("https://github.com/a/b/pull/1\n", "https://github.com/../x/pull/1", "https://github.com/a/../pull/1", "https://github.com/./b/pull/1",
                  "https://github.com/a/b/pull/1" + "0" * 200, "https://github.com/a/b/pull/12345678901"):
            assert jobs_view.clean_job(job("j0000000001", pr_url=u))["pr_url"] == "", u
        assert jobs_view.clean_job(job("j0000000001", pr_url="https://github.com/a/b/pull/1"))["pr_url"]
        # lone surrogates cannot break encoding; non-padded timestamps are dropped
        c = jobs_view.clean_job(job("j0000000001", sender="a\ud800b", created_at="2026-1-1T0:0:0Z"))
        jobs_view.render_jobs([c], now=NOW).encode("utf-8")
        assert c["created_at"] == ""
        # deeply nested JSON and undated terminal rows
        (d / "j0000000020.json").write_text("[" * 30000 + "]" * 30000)  # under the size cap, over the parser depth
        undated = job("j0000000021", "done", created_at="", started_at="", finished_at="")
        put(d, undated)
        old = (NOW - timedelta(days=60)).timestamp()
        os.utime(d / "j0000000021.json", (old, old))
        ids2 = [j["id"] for j in jobs_view.load_jobs(d, retention_days=30, now=NOW)]
        assert "j0000000020" not in ids2 and "j0000000021" not in ids2, "undated terminal rows age out by file mtime"
        # the reader goes through a directory handle and refuses a symlinked directory
        link = Path(tmp) / "jobs-link"
        os.symlink(d, link)
        assert jobs_view.load_jobs(link, retention_days=30, now=NOW) == []
        cache = jobs_view.JobsCache(ttl=60)
        first = cache.get(d, 30)
        put(d, job("j0000000022", "queued"))
        assert cache.get(d, 30) is first, "reads inside the TTL share one scan"
        assert jobs_view.load_jobs(Path(tmp) / "missing", retention_days=30, now=NOW) == []
        assert jobs_view.load_jobs(None, retention_days=30, now=NOW) == []
    print("PASS jobs load: allowlist, retention, ordering, bad/oversize/symlink files ignored, PR url validation")


def test_render() -> None:
    running = jobs_view.clean_job(job("j0000000001", "running", finished_at="", started_at=ts(1)))
    done = jobs_view.clean_job(job("j0000000003", "done", pr_url="https://github.com/example-owner/agent-board/pull/12"))
    html = jobs_view.render_jobs([running, done], now=NOW)
    assert "<script" not in html.lower() and "SENTINEL" not in html and "sk-live" not in html
    assert html.index("j0000000001") < html.index("j0000000003")
    assert "pill running" in html and "pill done" in html
    assert "<a href='https://github.com/example-owner/agent-board/pull/12' rel='noopener noreferrer nofollow'>PR</a>" in html
    assert html.count("<a href='https://github.com/") == 1, "only the finished job has a PR link"
    assert "review approve" in html and "2 of 2 job(s) shown" in html
    only = jobs_view.render_jobs([running, done], status="running", now=NOW)
    assert "j0000000003" not in only and "1 of 2" in only
    assert "No jobs match" in jobs_view.render_jobs([], now=NOW)
    assert "not configured" in jobs_view.render_jobs([], configured=False, now=NOW)
    assert jobs_view.render_jobs([done] * 5, limit=2, now=NOW).count("<tr class=") == 2
    # hostile values in every free-text field
    evil = []
    for i, p in enumerate(PAYLOADS):
        rec = job(f"j00000000{i:02x}", "done", sender=p, ref=p, model=p, kind=p, repo=p, branch=p, diffstat=p,
                  verdict=p.replace(" ", ""), pr_url=p)
        c = jobs_view.clean_job(rec)
        assert c is not None
        evil.append(c)
    html = jobs_view.render_jobs(evil, now=NOW)
    for bad in ("<script", "<img", "<svg", "</style><style>", "<meta http-equiv=refresh content='0", "onerror=alert(1)>"):
        assert bad not in html, bad
    assert "&lt;script&gt;" in html
    # a status that is not on the list never reaches a class attribute unescaped
    odd = jobs_view.clean_job(job("j0000000001", "x' onmouseover='alert(1)"))
    assert odd["status"] == "unknown"
    print("PASS jobs render: running vs finished, PR links only for github pulls, every field escaped, no prompts")


async def test_http() -> None:
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp) / "jobs"
        d.mkdir()
        now = datetime.now(timezone.utc)
        fresh = (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        put(d, job("j0000000001", "running", created_at=fresh, started_at=fresh, finished_at="", ref=PAYLOADS[0]))
        put(d, job("j0000000002", "done", created_at=fresh, started_at=fresh, finished_at=fresh,
                   pr_url="https://github.com/example-owner/agent-board/pull/7", ref="shipit"))
        for i in range(3, 10):
            put(d, job(f"j00000000{i:02d}", "failed", created_at=fresh, started_at=fresh, finished_at=fresh))
        files_before = {p.name: p.read_text() for p in d.iterdir()}
        db = Path(tmp) / "board.sqlite"
        admin, client = mint(db, admin=True, label="user"), mint(db, "claude-x")
        from agent_board.store import BoardStore
        st = BoardStore(db)
        _, scoped = st.mint_token("claude-y", "client", "claude-y", "research")  # project-scoped client credential
        st.close()
        async with board_server(db, None, port, {"AGENT_BOARD_JOBS_DIR": str(d)}) as url:
            async with httpx2.AsyncClient() as http:
                bearer = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
                r = await http.get(f"{url}/jobs")
                assert r.status_code == 401 and r.headers.get("www-authenticate", "").startswith("Basic")
                assert SECRET_GOAL not in r.text and "j0000000001" not in r.text
                r = await http.get(f"{url}/jobs", headers=bearer("ab_000000000000.notacredentialnotacredential"))
                assert r.status_code == 401
                for t in (client, scoped):
                    r = await http.get(f"{url}/jobs", headers=bearer(t))
                    assert r.status_code == 403 and "j0000000001" not in r.text and "shipit" not in r.text
                for path in ("/jobs/", "/jobs%2F", "//jobs", "/JOBS", "/jobs;x", "/jobs/.", "/./jobs", "/x/../jobs"):
                    for h in ({}, bearer(client), bearer(scoped)):
                        r = await http.get(f"{url}{path}", headers=h)
                        assert r.status_code != 200 and "j0000000001" not in r.text and "shipit" not in r.text, (path, r.status_code)
                r = await http.get(f"{url}/jobs", headers={**bearer(client), "X-HTTP-Method-Override": "POST"})
                assert r.status_code == 403
                r = await http.get(f"{url}/jobs", headers={**bearer(admin), "Host": "evil.example"})
                assert r.status_code == 421
                r = await http.get(f"{url}/jobs", headers=bearer(client), cookies={"ab_session": "forged"})
                assert r.status_code == 403
                r = await http.get(f"{url}/jobs", cookies={"ab_session": "forged"})
                assert r.status_code == 401
                r = await http.get(f"{url}/jobs", params={"token": admin})
                assert r.status_code == 400
                # cookies from a client login cannot exist, and the cookie page needs the admin cookie
                r = await http.get(f"{url}/jobs", headers=bearer(admin))
                assert r.status_code == 200 and "frame-ancestors 'none'" in r.headers["content-security-policy"]
                assert "default-src 'none'" in r.headers["content-security-policy"]
                assert r.headers["cache-control"] == "no-store"
                page = r.text
                assert "<script" not in page.lower() and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
                assert "SENTINEL" not in page and "sk-live" not in page
                assert "pill running" in page and page.index("j0000000001") < page.index("j0000000002")
                assert "<a href='https://github.com/example-owner/agent-board/pull/7'" in page
                assert 'href="/jobs"' in page and 'href="/sessions"' in page
                basic = base64.b64encode(f"anyone:{admin}".encode()).decode()
                r = await http.get(f"{url}/jobs", headers={"Authorization": f"Basic {basic}"})
                assert r.status_code == 200
                basic = base64.b64encode(f"anyone:{client}".encode()).decode()
                assert (await http.get(f"{url}/jobs", headers={"Authorization": f"Basic {basic}"})).status_code == 403
                # filters and caps
                r = await http.get(f"{url}/jobs", params={"status": "failed"}, headers=bearer(admin))
                assert r.status_code == 200 and "j0000000001" not in r.text and "7 of 9" in r.text
                for q in ({"status": "<script>"}, {"limit": "0"}, {"limit": "-1"}, {"limit": "abc"}, {"limit": "501"},
                          {"limit": "١٢"}, {"limit": "9" * 5000}, {"limit": ""}, {"foo": "bar"}, {"limit": "3", "x": "1"}):
                    r = await http.get(f"{url}/jobs", params=q, headers=bearer(admin))
                    assert r.status_code == 400 and "<script" not in r.text, q
                r = await http.get(f"{url}/jobs", params={"limit": "3"}, headers=bearer(admin))
                assert r.status_code == 200 and r.text.count("<tr class=") == 3 and "3 of 9" in r.text
                r = await http.get(f"{url}/jobs?limit=1&limit=2", headers=bearer(admin))
                assert r.status_code == 400
                r = await http.get(f"{url}/jobs?status=done&status=failed", headers=bearer(admin))
                assert r.status_code == 400
                # the sessions page links to it; the login cookie works for both pages
                assert 'href="/jobs"' in (await http.get(f"{url}/sessions", headers=bearer(admin))).text
                ok = await http.post(f"{url}/login", data={"credential": admin}, headers={"Origin": url},
                                     follow_redirects=False)
                cookie = ok.cookies.get("ab_session")
                async with httpx2.AsyncClient(cookies={"ab_session": cookie}) as browser:
                    assert (await browser.get(f"{url}/jobs")).status_code == 200
                    await browser.post(f"{url}/logout")
                async with httpx2.AsyncClient(cookies={"ab_session": cookie}) as browser:
                    assert (await browser.get(f"{url}/jobs")).status_code == 401
                # the page is read-only: no write methods
                assert (await http.post(f"{url}/jobs", headers=bearer(admin))).status_code in (401, 403, 404, 405)
        after = {p.name: p.read_text() for p in d.iterdir()}
        assert after == files_before, "server left every job file untouched"
        # migration mode: the old shared token is admin-like for /sessions, but never opens /jobs
        legacy = "L" * 40
        async with board_server(db, legacy, _free_port(), {"AGENT_BOARD_JOBS_DIR": str(d)}) as url3:
            async with httpx2.AsyncClient() as http:
                lb = {"Authorization": f"Bearer {legacy}"}
                assert (await http.get(f"{url3}/sessions", headers=lb)).status_code == 200
                r = await http.get(f"{url3}/jobs", headers=lb)
                assert r.status_code == 403 and "j0000000001" not in r.text
                basic = base64.b64encode(f"x:{legacy}".encode()).decode()
                assert (await http.get(f"{url3}/jobs", headers={"Authorization": f"Basic {basic}"})).status_code == 403
                ok = await http.post(f"{url3}/login", data={"credential": legacy}, headers={"Origin": url3},
                                     follow_redirects=False)
                cookie = ok.cookies.get("ab_session")
                assert cookie, "migration-mode login hands out a cookie (as for /sessions)"
                assert (await http.get(f"{url3}/jobs", cookies={"ab_session": cookie})).status_code == 403  # but not for /jobs
                assert (await http.get(f"{url3}/jobs", headers=bearer(admin))).status_code == 200
        # a missing directory and 'off' both render an empty page, not an error
        for env in ({"AGENT_BOARD_JOBS_DIR": str(Path(tmp) / "nope")}, {"AGENT_BOARD_JOBS_DIR": "off"}):
            async with board_server(db, None, _free_port(), env) as url2:
                async with httpx2.AsyncClient() as http:
                    r = await http.get(f"{url2}/jobs", headers={"Authorization": f"Bearer {admin}"})
                    assert r.status_code == 200 and "<tr class=" not in r.text and str(tmp) not in r.text
    print("PASS jobs http: 401/403 for unauthenticated and client credentials, admin bearer/basic/cookie, CSP, filters, caps")


async def main() -> None:
    test_clean_and_load()
    test_render()
    await test_http()
    print("ALL JOBS TESTS PASSED")


if __name__ == "__main__":
    asyncio.run(main())

