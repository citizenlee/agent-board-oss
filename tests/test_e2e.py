"""End-to-end test: three MCP clients (claude, codex, clientb) share the board over real streamable HTTP."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

ROOT = Path(__file__).resolve().parents[1]
PYTHON = ROOT / "venv" / "bin" / "python"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _text(result) -> str:
    parts = []
    for block in getattr(result, "content", None) or []:
        text = getattr(block, "text", None)
        if text:
            parts.append(text)
    structured = getattr(result, "structured_content", None) or getattr(result, "data", None)
    if structured is not None and not parts:
        return json.dumps(structured)
    return "\n".join(parts)


def _data(result) -> dict:
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        # some SDKs wrap as {"result": {...}}
        if "error" in structured or "sessions" in structured or "messages" in structured or "name" in structured or "id" in structured or "threads" in structured or "timed_out" in structured:
            return structured
        if "result" in structured and isinstance(structured["result"], dict):
            return structured["result"]
        return structured
    raw = _text(result)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"tool result was not JSON: {raw!r}") from exc
    if isinstance(parsed, dict):
        return parsed
    raise AssertionError(f"unexpected tool result: {parsed!r}")


def mint(db: Path, name: str = "", *, admin: bool = False, label: str | None = None) -> str:
    """Mint a credential straight into the test database (what agent_board.admin does)."""
    from agent_board.store import BoardStore

    store = BoardStore(db)
    try:
        _, token = store.mint_token(label or name or "admin", "admin" if admin else "client", name)
    finally:
        store.close()
    return token


@asynccontextmanager
async def board_server(db: Path, token: str | None, port: int, extra_env: dict | None = None):
    """token: if set, run with the LEGACY shared token enabled (migration mode)."""
    env = os.environ.copy()
    env.pop("AGENT_BOARD_TOKEN", None)
    env.pop("AGENT_BOARD_LEGACY_SHARED_TOKEN", None)
    if token:
        env.update({"AGENT_BOARD_TOKEN": token, "AGENT_BOARD_LEGACY_SHARED_TOKEN": "1"})
    env.update(extra_env or {})
    env.update(
        {
            "AGENT_BOARD_DB": str(db),
            "AGENT_BOARD_HOST": "127.0.0.1",
            "AGENT_BOARD_PORT": str(port),
            "PYTHONPATH": str(ROOT),
        }
    )
    proc = await asyncio.create_subprocess_exec(
        str(PYTHON),
        "-m",
        "agent_board",
        "--http",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        cwd=str(ROOT),
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            if proc.returncode is not None:
                err = (await proc.stderr.read()).decode() if proc.stderr else ""
                raise RuntimeError(f"server exited early ({proc.returncode}): {err}")
            try:
                async with httpx2.AsyncClient() as probe:
                    r = await probe.get(f"{url}/health", timeout=0.4)
                    if r.status_code == 200:
                        break
            except Exception:
                await asyncio.sleep(0.1)
        else:
            err = ""
            if proc.stderr:
                try:
                    err = (await asyncio.wait_for(proc.stderr.read(), timeout=0.5)).decode()
                except Exception:
                    pass
            raise RuntimeError(f"server did not become healthy: {err}")
        yield url
    finally:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()


@asynccontextmanager
async def mcp_client(url: str, token: str):
    http = httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {token}"},
        timeout=httpx2.Timeout(60.0, connect=5.0),
    )
    try:
        async with Client(
            streamable_http_client(f"{url}/mcp", http_client=http),
            raise_exceptions=True,
        ) as client:
            yield client
    finally:
        await http.aclose()


async def call(client: Client, tool: str, **arguments):
    result = await client.call_tool(tool, arguments)
    assert not result.is_error, _text(result)
    data = _data(result)
    assert "error" not in data, data
    return data


async def test_http_three_clients() -> None:
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        tok = {n: mint(db, n) for n in ("claude", "codex", "clientb")}
        async with board_server(db, None, port) as url:
            # Unauthenticated HTTP is rejected.
            async with httpx2.AsyncClient() as anon:
                denied = await anon.post(f"{url}/mcp", json={})
                assert denied.status_code == 401, denied.status_code
                denied_inbox = await anon.get(f"{url}/inbox", params={"as": "claude"})
                assert denied_inbox.status_code == 401

            async with mcp_client(url, tok["claude"]) as claude, mcp_client(url, tok["codex"]) as codex, mcp_client(url, tok["clientb"]) as clientb:
                assert (await call(claude, "register", name="claude", harness="claude-code", machine="test-box"))["created"] is True
                assert (await call(codex, "register", name="codex", harness="codex", machine="test-box"))["created"] is True
                assert (await call(clientb, "register", name="clientb", harness="clientb", machine="test-box"))["created"] is True

                sessions = (await call(clientb, "list_sessions"))["sessions"]
                names = {s["name"] for s in sessions}
                assert names == {"claude", "codex", "clientb"}

                sent = await call(
                    claude,
                    "send_message",
                    as_name="claude",
                    to="codex",
                    text="Codex, please review the routing table.",
                )
                assert sent["to"] == "codex"
                thread = sent["thread_id"]

                # Codex waits for the message (already there, should not time out).
                waited = await call(codex, "wait_for_message", as_name="codex", timeout_s=5)
                assert waited["timed_out"] is False
                assert waited["count"] >= 1
                assert waited["messages"][0]["text"].startswith("Codex, please review")

                inbox = await call(codex, "read_inbox", as_name="codex", mark_read=True)
                assert inbox["count"] >= 1
                assert inbox["messages"][0]["from"] == "claude"

                reply = await call(
                    codex,
                    "send_message",
                    as_name="codex",
                    to="claude",
                    thread=thread,
                    text="Looks good. ClientB should log this.",
                )
                assert reply["thread_id"] == thread

                # Broadcast from ClientB; Claude and Codex should both see it.
                broadcast = await call(
                    clientb,
                    "send_message",
                    as_name="clientb",
                    broadcast=True,
                    text="Board is live. Another client can join next.",
                )
                assert broadcast["to"] == "*"

                claude_mail = await call(claude, "read_inbox", as_name="claude")
                texts = [m["text"] for m in claude_mail["messages"]]
                assert any("Looks good" in t for t in texts)
                assert any("Board is live" in t for t in texts)

                codex_mail = await call(codex, "read_inbox", as_name="codex")
                assert any(m["broadcast"] and "Board is live" in m["text"] for m in codex_mail["messages"])
                # Codex should not get a second copy of the already-read first message if unread_only.
                assert not any("routing table" in m["text"] for m in codex_mail["messages"])

                threads = await call(claude, "list_threads", as_name="claude")
                ids = {t["thread_id"] for t in threads["threads"]}
                assert thread in ids
                view = await call(claude, "list_threads", as_name="claude", thread_id=thread)
                authors = [m["from"] for m in view["messages"]]
                assert authors == ["claude", "codex"]

                # Hook helper: GET /inbox with bearer token.
                async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {tok['codex']}"}) as http:
                    hook = await http.get(f"{url}/inbox", params={"as": "codex", "unread_only": "true"})
                    assert hook.status_code == 200
                    # already marked read
                    assert hook.json()["count"] == 0

            print("PASS http: claude/codex/clientb exchange, broadcast, threads, hook inbox, 401")


async def test_stdio() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        env = os.environ.copy()
        env.update({"AGENT_BOARD_DB": str(db), "PYTHONPATH": str(ROOT)})
        params = StdioServerParameters(
            command=str(PYTHON),
            args=["-m", "agent_board", "--stdio"],
            env=env,
            cwd=str(ROOT),
        )
        async with Client(params, raise_exceptions=True) as client:
            created = await call(client, "register", name="stdio-cli", harness="test", machine="test-box")
            assert created["created"] is True
            listed = await call(client, "list_sessions")
            assert listed["sessions"][0]["name"] == "stdio-cli"
        print("PASS stdio: register and list_sessions")


async def test_wait_timeout() -> None:
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        token = mint(db, "lonely")
        async with board_server(db, None, port) as url:
            async with mcp_client(url, token) as claude:
                await call(claude, "register", name="lonely", harness="claude-code", machine="test-box")
                waited = await call(claude, "wait_for_message", as_name="lonely", timeout_s=1)
                assert waited["timed_out"] is True
        print("PASS wait timeout")



async def test_profiles_directory_and_hook() -> None:
    import base64
    import sqlite3
    import subprocess
    import time

    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        token = mint(db, "claude-host1")
        clientc_token = mint(db, "clientc-pro")
        admin = mint(db, admin=True, label="admin-browser")
        async with board_server(db, None, port) as url:
            async with mcp_client(url, token) as claude, mcp_client(url, clientc_token) as clientc:
                reg = await call(
                    claude, "register", name="claude-host1", harness="claude-code", machine="a laptop",
                    summary="Refactoring the sample design pipeline", project="sample-project",
                    repo="example-org/sample-project", cwd="/home/user/sample-project", model="opus-5", status="active",
                )
                assert reg["summary"].startswith("Refactoring") and reg["status"] == "active"
                await call(clientc, "register", name="clientc-pro", harness="clientc", machine="a laptop")

                # re-register without profile fields keeps them
                again = await call(claude, "register", name="claude-host1", harness="claude-code", machine="a laptop")
                assert again["created"] is False and again["project"] == "sample-project"

                # update_profile / update_status
                prof = await call(claude, "update_profile", as_name="claude-host1", summary="Now fixing the primer QC step")
                assert prof["summary"] == "Now fixing the primer QC step" and prof["model"] == "opus-5"
                st = await call(claude, "update_status", as_name="claude-host1", status="waiting", summary="Waiting on clientc-pro review")
                assert st["status"] == "waiting" and "clientc-pro" in st["summary"]
                bad = await claude.call_tool("update_status", {"as_name": "claude-host1", "status": "sleeping"})
                assert "status must be one of" in _text(bad)

                # last_seen auto-updates on any tool call
                before = {s["name"]: s for s in (await call(clientc, "list_sessions"))["sessions"]}["clientc-pro"]["last_seen"]
                time.sleep(0.05)
                await call(clientc, "list_threads", as_name="clientc-pro")
                after = {s["name"]: s for s in (await call(clientc, "list_sessions"))["sessions"]}["clientc-pro"]["last_seen"]
                assert after > before, (before, after)

                listed = {s["name"]: s for s in (await call(clientc, "list_sessions", as_name="clientc-pro"))["sessions"]}
                c = listed["claude-host1"]
                for key in ("summary", "project", "repo", "cwd", "machine", "harness", "model", "status", "last_seen", "unread_count"):
                    assert key in c, key

                # a message with HTML in it, and a thread, for the directory page
                await call(clientc, "send_message", as_name="clientc-pro", to="claude-host1", text="<script>alert(1)</script> review ready")
                listed = {s["name"]: s for s in (await call(clientc, "list_sessions"))["sessions"]}
                assert listed["claude-host1"]["unread_count"] == 1

            # Directory page auth
            async with httpx2.AsyncClient() as http:
                r = await http.get(f"{url}/sessions")
                assert r.status_code == 401 and "Basic" in r.headers.get("www-authenticate", "")
                # credentials in the URL are refused everywhere, even valid ones
                assert (await http.get(f"{url}/sessions", params={"token": admin})).status_code == 400
                assert (await http.get(f"{url}/inbox", params={"as": "claude-host1", "token": token})).status_code == 400
                # a client credential cannot open the directory
                assert (await http.get(f"{url}/sessions", headers={"Authorization": f"Bearer {token}"})).status_code == 403

                ok_bearer = await http.get(f"{url}/sessions", headers={"Authorization": f"Bearer {admin}"})
                basic = base64.b64encode(f"user:{admin}".encode()).decode()
                ok_basic = await http.get(f"{url}/sessions", headers={"Authorization": f"Basic {basic}"})
                for resp in (ok_bearer, ok_basic):
                    assert resp.status_code == 200, resp.status_code
                    assert "text/html" in resp.headers["content-type"]
                page = ok_bearer.text
                assert "claude-host1" in page and "clientc-pro" in page
                assert "Waiting on clientc-pro review" in page and "sample-project" in page and "a laptop" in page
                assert "<script>" not in page and "&lt;script&gt;" in page  # message text is escaped
                assert "Recent threads" in page and "1 unread" in page
                assert "default-src 'none'" in ok_bearer.headers["content-security-policy"]
                assert ok_bearer.headers["x-frame-options"] == "DENY" and ok_bearer.headers["cache-control"] == "no-store"
                # POST is not allowed on the page
                assert (await http.post(f"{url}/sessions", headers={"Authorization": f"Bearer {admin}"})).status_code in (404, 405)  # read-only

            # Hook CLI: UserPromptSubmit text, then Stop JSON, over plain HTTP (stdlib python, no MCP)
            env = os.environ.copy()
            env.update({"AGENT_BOARD_URL": url, "AGENT_BOARD_TOKEN": token, "AGENT_BOARD_AS": "claude-host1", "PYTHONPATH": str(ROOT)})
            hook = ROOT / "hooks" / "claude-code-unread.sh"
            out = subprocess.run([str(hook)], input="{}", capture_output=True, text=True, env=env, cwd=str(ROOT))
            assert out.returncode == 0 and "1 unread message" in out.stdout and "review ready" in out.stdout, out.stdout
            assert "UNTRUSTED" in out.stdout and "<<<BEGIN UNTRUSTED AGENT-BOARD MESSAGE" in out.stdout
            again_out = subprocess.run([str(hook)], input="{}", capture_output=True, text=True, env=env, cwd=str(ROOT))
            assert again_out.stdout.strip() == "", "hook must not repeat messages it already surfaced"
            async with mcp_client(url, clientc_token) as clientc2:
                await call(clientc2, "register", name="clientc-pro", harness="clientc", machine="a laptop")
                await call(clientc2, "send_message", as_name="clientc-pro", to="claude-host1", text="second note")
            stop_env = {**env, "AGENT_BOARD_HOOK_MODE": "stop"}
            stop = subprocess.run([str(hook)], input="{}", capture_output=True, text=True, env=stop_env, cwd=str(ROOT))
            decision = json.loads(stop.stdout)
            assert decision["decision"] == "block" and "second note" in decision["reason"]
            # no loop when Claude Code says the stop hook is already active
            await_env = {**stop_env}
            async with mcp_client(url, clientc_token) as clientc3:
                await call(clientc3, "register", name="clientc-pro", harness="clientc", machine="a laptop")
                await call(clientc3, "send_message", as_name="clientc-pro", to="claude-host1", text="third note")
            active = subprocess.run([str(hook)], input='{"stop_hook_active": true}', capture_output=True, text=True, env=await_env, cwd=str(ROOT))
            assert active.stdout.strip() == ""
            # board down: silent, exit 0
            down_env = {**env, "AGENT_BOARD_URL": f"http://127.0.0.1:{_free_port()}"}
            down = subprocess.run([str(hook)], input="{}", capture_output=True, text=True, env=down_env, cwd=str(ROOT))
            assert down.returncode == 0 and down.stdout.strip() == ""
        print("PASS profiles: register/update_profile/update_status, last_seen touch, /sessions page + auth + escaping, hooks")


def test_migration_from_v01() -> None:
    import sqlite3

    from agent_board.store import BoardStore

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "old.sqlite"
        conn = sqlite3.connect(db)
        conn.executescript(
            """CREATE TABLE sessions (name TEXT PRIMARY KEY, harness TEXT NOT NULL, machine TEXT NOT NULL,
               registered_at TEXT NOT NULL, last_seen TEXT NOT NULL);
               INSERT INTO sessions VALUES ('old','codex','a laptop','2026-12-01T00:00:00.000000Z','2026-12-01T00:00:00.000000Z');"""
        )
        conn.commit()
        conn.close()
        store = BoardStore(db)
        row = store.get_session("old")
        assert row["status"] == "active" and row["summary"] == ""
        store.update_profile("old", summary="migrated ok")
        assert store.get_session("old")["summary"] == "migrated ok"
        store.close()
    print("PASS migration: v0.1 database gains profile columns")


async def test_allowed_hosts_and_launcher() -> None:
    """Host-header allowlist (tailnet bind) and the dispatch host launcher script."""
    import subprocess

    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
    async def init_status(url: str, host: str) -> int:
        hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
        async with httpx2.AsyncClient() as http:
            r = await http.post(f"{url}/mcp", json=init, headers={**hdrs, "Host": host})
            return r.status_code

    token = ""
    with tempfile.TemporaryDirectory() as tmp:
        # 1) unknown Host header is refused; the allowlist env var admits it
        port = _free_port()
        token = mint(Path(tmp) / "a.sqlite", "probe")
        async with board_server(Path(tmp) / "a.sqlite", None, port) as url:
            assert await init_status(url, "board-host.example.ts.net") in (400, 403, 421)
            assert await init_status(url, f"127.0.0.1:{port}") == 200
        port = _free_port()
        os.environ["AGENT_BOARD_ALLOWED_HOSTS"] = "board-host.example.ts.net"
        try:
            token = mint(Path(tmp) / "b.sqlite", "probe")
            async with board_server(Path(tmp) / "b.sqlite", None, port) as url:
                assert await init_status(url, f"board-host.example.ts.net:{port}") == 200
        finally:
            del os.environ["AGENT_BOARD_ALLOWED_HOSTS"]

        # 2) launcher: reads the private env file, binds the configured host, serves /health
        port = _free_port()
        home = Path(tmp) / "home"
        (home / ".config" / "agent-board").mkdir(parents=True)
        envfile = home / ".config" / "agent-board" / "env"
        envfile.write_text(f"AGENT_BOARD_HOST=127.0.0.1\nAGENT_BOARD_PORT={port}\n"
                           f"AGENT_BOARD_DB={tmp}/launcher.sqlite\n")
        envfile.chmod(0o600)
        proc = subprocess.Popen([str(ROOT / "deploy" / "run-agent-board.sh")], env={**os.environ, "HOME": str(home)},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            ok = False
            async with httpx2.AsyncClient() as http:
                for _ in range(50):
                    try:
                        if (await http.get(f"http://127.0.0.1:{port}/health", timeout=0.4)).status_code == 200:
                            ok = True
                            break
                    except Exception:
                        await asyncio.sleep(0.1)
            assert ok, "launcher did not start the server"
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        # missing env file fails clearly instead of starting unauthenticated
        bad = subprocess.run([str(ROOT / "deploy" / "run-agent-board.sh")], env={**os.environ, "HOME": str(Path(tmp) / "nohome")},
                             capture_output=True, text=True)
        assert bad.returncode == 78 and "missing" in bad.stderr
    print("PASS deploy: Host allowlist (tailnet names), launcher script, refuses to start without env file")


async def main() -> None:
    await test_http_three_clients()
    await test_stdio()
    await test_wait_timeout()
    await test_profiles_directory_and_hook()
    test_migration_from_v01()
    await test_allowed_hosts_and_launcher()
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    asyncio.run(main())
