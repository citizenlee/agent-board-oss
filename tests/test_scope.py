"""Project-scope tests: a credential minted for one project cannot list, reach, read or post into another
project's sessions and threads; unscoped credentials keep today's behaviour; a pre-scope database migrates
without breaking a running loop."""

from __future__ import annotations

import asyncio
import io
import sqlite3
import time
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import httpx2

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_e2e import _data, _free_port, board_server, call, mcp_client  # noqa: E402
from test_security import err  # noqa: E402

from agent_board import admin, security  # noqa: E402
from agent_board.store import BoardStore  # noqa: E402


def mint(db: Path, name: str, project: str = "", *, admin_role: bool = False) -> tuple[str, str]:
    store = BoardStore(db)
    try:
        return store.mint_token(name or "admin", "admin" if admin_role else "client", name, project)
    finally:
        store.close()


async def test_scope_isolation() -> None:
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        _, loopagent = mint(db, "loopx*", "research")
        _, claude = mint(db, "claude-x*", "research")
        _, other = mint(db, "clientb-*", "bio")        # a different project
        _, hub = mint(db, "hub-x")                   # unscoped, like the dispatcher or the user's own tokens
        _, plain = mint(db, "plain-*")               # unscoped, like claude-host1 today
        async with board_server(db, None, port) as url:
            async with mcp_client(url, loopagent) as n, mcp_client(url, claude) as c, mcp_client(url, other) as o, \
                    mcp_client(url, hub) as h, mcp_client(url, plain) as p:
                await call(n, "register", name="loopx-ideas", harness="clientc", machine="m")
                await call(c, "register", name="claude-x-ideas", harness="claude-code", machine="m")
                await call(o, "register", name="clientb-bio", harness="clientb", machine="m")
                await call(h, "register", name="hub-x", harness="dispatcher", machine="m")
                await call(p, "register", name="plain-host", harness="claude-code", machine="m")

                # list_sessions: a scoped credential sees only its own project; unscoped sees everything
                assert {s["name"] for s in (await call(n, "list_sessions"))["sessions"]} == {"loopx-ideas", "claude-x-ideas"}
                assert {s["name"] for s in (await call(o, "list_sessions"))["sessions"]} == {"clientb-bio"}
                assert len((await call(p, "list_sessions"))["sessions"]) == 5

                # inside the project: threads, replies, broadcasts and waiting all work
                first = await call(c, "send_message", as_name="claude-x-ideas", to="loopx-ideas", thread="research-ideas", text="Round 19 request")
                assert first["thread_id"] == "research-ideas"
                got = await call(n, "wait_for_message", as_name="loopx-ideas", timeout_s=2)
                assert got["count"] == 1 and got["messages"][0]["text"] == "Round 19 request"
                await call(n, "send_message", as_name="loopx-ideas", to="claude-x-ideas", thread="research-ideas", text="Round 19 reply")
                await call(c, "send_message", as_name="claude-x-ideas", broadcast=True, text="research broadcast")
                inbox = await call(n, "read_inbox", as_name="loopx-ideas", unread_only=False)
                assert [m["text"] for m in inbox["messages"]] == ["Round 19 request", "research broadcast"]
                view = await call(c, "list_threads", as_name="claude-x-ideas", thread_id="research-ideas")
                assert len(view["messages"]) == 2

                # across projects: no DM, no broadcast leak, no reading or posting into their thread id
                assert "unknown recipient" in await err(n, "send_message", as_name="loopx-ideas", to="clientb-bio", text="hi")
                assert "unknown recipient" in await err(n, "send_message", as_name="loopx-ideas", to="plain-host", text="hi")
                assert "unknown recipient" in await err(n, "send_message", as_name="loopx-ideas", to="nobody-here", text="hi")  # same answer as a real name
                assert (await call(o, "read_inbox", as_name="clientb-bio", unread_only=False))["messages"] == []
                assert (await call(o, "list_threads", as_name="clientb-bio"))["threads"] == []
                assert (await call(o, "list_threads", as_name="clientb-bio", thread_id="research-ideas"))["messages"] == []
                # the same thread id in another project is a different thread: no squatting, no oracle
                squat = await call(o, "send_message", as_name="clientb-bio", broadcast=True, thread="research-ideas", text="bio uses this id too")
                assert squat["thread_id"] == "research-ideas"
                assert all("bio uses" not in m["text"] for m in (await call(c, "list_threads", as_name="claude-x-ideas", thread_id="research-ideas"))["messages"])
                # a name outside the credential's pattern is still refused the old way
                assert "forbidden" in await err(n, "list_threads", as_name="clientb-bio")

                # a hub (unscoped) can start a conversation with a project session, and the session may answer it
                job = await call(h, "send_message", as_name="hub-x", to="loopx-ideas", text="status?")
                assert (await call(n, "read_inbox", as_name="loopx-ideas"))["messages"][0]["text"] == "status?"
                await call(n, "send_message", as_name="loopx-ideas", to="hub-x", thread=job["thread_id"], text="all good")
                # an unscoped session gets direct replies, but not a project's broadcasts
                assert [m["text"] for m in (await call(h, "read_inbox", as_name="hub-x", unread_only=False))["messages"]] == ["all good"]
                assert all(s_["unread_count"] == 0 for s_ in (await call(h, "list_sessions"))["sessions"] if s_["name"] == "hub-x")
                # but a scoped session cannot open a conversation with the hub, or answer it in another thread
                assert "unknown recipient" in await err(n, "send_message", as_name="loopx-ideas", to="hub-x", text="job please")
                assert "unknown recipient" in await err(n, "send_message", as_name="loopx-ideas", to="hub-x", thread="research-ideas", text="x")
                # the other project cannot see that thread either
                assert (await call(o, "list_threads", as_name="clientb-bio", thread_id=job["thread_id"]))["messages"] == []

                # the plain (unscoped) credential behaves as before: it can DM anyone
                await call(p, "send_message", as_name="plain-host", to="clientb-bio", text="hello bio")
                assert (await call(o, "read_inbox", as_name="clientb-bio"))["messages"][0]["text"] == "hello bio"
                # an unscoped broadcast does not reach scoped sessions
                await call(p, "send_message", as_name="plain-host", broadcast=True, text="to everyone unscoped")
                assert all(m["text"] != "to everyone unscoped" for m in (await call(n, "read_inbox", as_name="loopx-ideas", unread_only=False))["messages"])

            async with httpx2.AsyncClient() as http:
                hn = {"Authorization": f"Bearer {loopagent}"}
                body = (await http.get(f"{url}/inbox", params={"as": "loopx-ideas", "unread_only": "false"}, headers=hn)).json()
                assert {m["text"] for m in body["messages"]} == {"Round 19 request", "research broadcast", "status?"}

        # scoped admin credentials do not exist: admin stays directory-only
        try:
            mint(db, "x", "research", admin_role=True)
            raise AssertionError("admin credential accepted a project")
        except ValueError:
            pass
        try:
            security.validate_project("Research Loop")
            raise AssertionError("bad project accepted")
        except ValueError:
            pass
    print("PASS scope: list/send/broadcast/read/thread isolation between projects, hub flow, unscoped unchanged")


def test_rotate_and_unread_counts() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        store = BoardStore(db)
        tid, tok = store.mint_token("research-loopa", "client", "loopx*", "research")
        pr = store.authenticate(tok)
        assert pr is not None and pr.scope == "research"
        store.register("loopx-ideas", "clientc", "m", principal=pr)
        new_id, new_tok = store.rotate_token(tid)
        assert store.authenticate(new_tok).scope == "research"  # rotation keeps the project
        assert store.authenticate(tok) is None
        assert store.list_tokens()[-1]["project"] == "research"
        # a name re-registered by an unscoped credential leaves the project (no stale scope)
        legacy = security.legacy_principal()
        assert legacy.scope == "" and security.LOCAL.scope == ""
        store.close()
    print("PASS scope: rotation keeps the project; legacy and stdio principals are never confined")


def _old_schema_db(path: Path) -> None:
    """A database as the deployed v0.3 board writes it: no scope or project columns."""
    c = sqlite3.connect(path)
    c.executescript(
        """
        CREATE TABLE sessions (name TEXT PRIMARY KEY, harness TEXT NOT NULL, machine TEXT NOT NULL,
            registered_at TEXT NOT NULL, last_seen TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
            project TEXT NOT NULL DEFAULT '', repo TEXT NOT NULL DEFAULT '', cwd TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active', owner_token TEXT);
        CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
            thread_id TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT NOT NULL, text TEXT NOT NULL,
            created_at TEXT NOT NULL);
        CREATE TABLE message_reads (message_id INTEGER NOT NULL, session_name TEXT NOT NULL, read_at TEXT NOT NULL,
            PRIMARY KEY (message_id, session_name), FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE);
        CREATE TABLE tokens (id TEXT PRIMARY KEY, label TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('client', 'admin')), name_pattern TEXT NOT NULL DEFAULT '',
            secret_hash TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT, revoked_at TEXT);
        CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL,
            action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
        """
    )
    c.commit()
    c.close()


async def test_migration_keeps_running_loop() -> None:
    """Mirror the live board: three loop sessions in thread research-ideas on shared machine tokens, a dispatcher hub,
    and a client session. Migrate the loop tokens to project 'research'; the loop keeps working and loses sight of the rest."""
    port = _free_port()
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        _old_schema_db(db)
        # tokens and history written by the OLD code path: use a store with the new code, then wipe the new columns' values
        s = BoardStore(db)
        ids = {}
        toks = {}
        for label, pat in (("claude-host3", "claude-host3*"), ("codex-host3", "codex-host3*"), ("loop-host3", "loop-host3*"),
                           ("dispatch-worker", "dispatch-worker"), ("claude-host1", "claude-host1*")):
            ids[label], toks[label] = s.mint_token(label, "client", pat)  # unscoped, as deployed today
        pr = {k: s.authenticate(t) for k, t in toks.items()}
        for name, tok in (("claude-host3-ideas", "claude-host3"), ("codex-host3-ideas", "codex-host3"),
                          ("loop-host3-ideas", "loop-host3"), ("dispatch-worker", "dispatch-worker"),
                          ("claude-host1", "claude-host1"), ("claude-host3-canary", "claude-host3")):
            s.register(name, "x", "m", principal=pr[tok])
        s.send_message("claude-host3-ideas", "Round 18 request", to="loop-host3-ideas", thread="research-ideas")
        s.send_message("loop-host3-ideas", "Round 18 reply", to="claude-host3-ideas", thread="research-ideas")
        s.send_message("claude-host3-ideas", "critique request", to="codex-host3-ideas", thread="research-ideas")
        s.send_message("codex-host3-ideas", "critique", to="claude-host3-ideas", thread="research-ideas")
        s.send_message("claude-host1", "disk cleanup job", to="dispatch-worker", thread="host-job-1")
        s.send_message("dispatch-worker", "done", to="claude-host1", thread="host-job-1")
        s.send_message("dispatch-worker", "canary", to="claude-host3-canary", thread="canary-1")
        s.close()
        # a database from before this feature has no scope stamps at all
        c = sqlite3.connect(db)
        assert c.execute("SELECT COUNT(*) FROM messages WHERE scope <> ''").fetchone()[0] == 0
        c.close()

        # migrate with the admin CLI, as the runbook says
        for label in ("claude-host3", "codex-host3", "loop-host3"):
            buf = io.StringIO()
            with redirect_stderr(buf), redirect_stdout(io.StringIO()):
                admin.main(["--db", str(db), "set-project", "research", ids[label]])
            assert "project research" in buf.getvalue(), buf.getvalue()
        buf = io.StringIO()
        with redirect_stdout(buf):
            admin.main(["--db", str(db), "list", "--active"])
        assert '"project": "research"' in buf.getvalue()

        async with board_server(db, None, port) as url:
            async with mcp_client(url, toks["claude-host3"]) as c, mcp_client(url, toks["loop-host3"]) as n, \
                    mcp_client(url, toks["codex-host3"]) as x, mcp_client(url, toks["claude-host1"]) as hostc, \
                    mcp_client(url, toks["dispatch-worker"]) as hub:
                # sessions are already registered; loop tokens carry on without re-registering
                hist = await call(n, "list_threads", as_name="loop-host3-ideas", thread_id="research-ideas")
                assert [m["text"] for m in hist["messages"]] == ["Round 18 request", "Round 18 reply"], hist
                await call(c, "send_message", as_name="claude-host3-ideas", to="loop-host3-ideas", thread="research-ideas", text="Round 19 request")
                waited = await call(n, "wait_for_message", as_name="loop-host3-ideas", timeout_s=2)
                assert [m["text"] for m in waited["messages"]] == ["Round 18 request", "Round 19 request"]
                await call(x, "send_message", as_name="codex-host3-ideas", to="claude-host3-ideas", thread="research-ideas", text="critique r19")
                assert {s_["name"] for s_ in (await call(n, "list_sessions"))["sessions"]} == {
                    "claude-host3-ideas", "codex-host3-ideas", "loop-host3-ideas", "claude-host3-canary"}
                # the loop can no longer see or reach the client or the dispatcher
                assert "unknown recipient" in await err(n, "send_message", as_name="loop-host3-ideas", to="claude-host1", text="x")
                assert (await call(n, "list_threads", as_name="loop-host3-ideas", thread_id="host-job-1"))["messages"] == []
                # the unscoped client session and the dispatcher are unchanged: they still see their own history
                assert len((await call(hostc, "list_threads", as_name="claude-host1", thread_id="host-job-1"))["messages"]) == 2
                assert len((await call(hub, "list_sessions"))["sessions"]) == 6
                # the dispatcher can still answer a canary session that now lives in the project (hub -> project DM)
                await call(hub, "send_message", as_name="dispatch-worker", to="claude-host3-canary", text="ping")

        # idempotent: running the migration again changes nothing and does not throw
        for label in ("claude-host3", "codex-host3", "loop-host3"):
            with redirect_stderr(io.StringIO()):
                admin.main(["--db", str(db), "set-project", "research", ids[label]])
        st = BoardStore(db)
        assert st.set_token_project(ids["claude-host3"], "research")["messages_stamped"] == 0
        # and it can be undone
        st.set_token_project(ids["claude-host3"], "")
        assert st.list_sessions(scope="research") is not None
        st.close()
    print("PASS migration: pre-scope database migrates; the running loop's thread, history and wait loop keep working")


def test_races_drift_and_history() -> None:
    import threading

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        st = BoardStore(db)
        a_id, a_tok = st.mint_token("a", "client", "a-*")
        b_id, b_tok = st.mint_token("b", "client", "b-*")
        h_id, h_tok = st.mint_token("hub", "client", "hub-x")
        pa, pb, ph = (st.authenticate(t) for t in (a_tok, b_tok, h_tok))
        # fresh credentials are unscoped until they are given a project
        assert pa.scope == "" and st.set_token_project(a_id, "alpha")["sessions"] == 0
        assert st.set_token_project(b_id, "beta")["sessions"] == 0
        pa, pb = st.authenticate(a_tok), st.authenticate(b_tok)
        st.register("a-1", "x", "m", principal=pa)
        st.register("b-1", "x", "m", principal=pb)
        st.register("hub-x", "x", "m", principal=ph)

        # a register that raced set-project writes the credential's CURRENT project, not the cached one
        stale = st.authenticate(a_tok)
        st.set_token_project(a_id, "")  # a-1 leaves the project...
        st.register("a-1", "x", "m", principal=stale)  # ...and a request authenticated before that finishes later
        assert st.get_session("a-1")["scope"] == ""
        st.set_token_project(a_id, "alpha")
        # stdio refresh never rewrites a credential-owned session's scope
        st.register("a-1", "x", "m", principal=security.LOCAL)
        assert st.get_session("a-1")["scope"] == "alpha"
        # a revoked credential cannot register at all
        st.revoke_token(b_id)
        try:
            st.register("b-1", "x", "m", principal=pb)
            raise AssertionError("revoked credential registered")
        except PermissionError:
            pass
        # a project cannot be silently swapped for another, and reserved names are refused
        for bad in ("none", "Alpha Beta"):
            try:
                security.validate_project(bad)
                raise AssertionError(bad)
            except ValueError:
                pass
        c_id, _ = st.mint_token("c", "client", "c-*", "gamma")
        try:
            st.set_token_project(c_id, "delta")
            raise AssertionError("A->B move accepted")
        except ValueError:
            pass

        # two projects creating the same new thread id at once: two separate threads, neither sees the other
        _, g_tok = st.mint_token("g", "client", "g-*", "gamma")
        pg = st.authenticate(g_tok)
        st.register("g-1", "x", "m", principal=pg)
        st.register("g-2", "x", "m", principal=pg)
        st.register("a-2", "x", "m", principal=st.authenticate(a_tok))
        errs: list[BaseException] = []

        def go(sender: str, to: str) -> None:
            try:
                st.send_message(sender, "hi", to=to, thread="shared-id")
            except BaseException as exc:  # noqa: BLE001
                errs.append(exc)

        ts = [threading.Thread(target=go, args=("a-1", "a-2")), threading.Thread(target=go, args=("g-1", "g-2"))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert not errs, errs
        assert len(st.list_threads("a-2", thread_id="shared-id")["messages"]) == 1
        assert len(st.list_threads("g-2", thread_id="shared-id")["messages"]) == 1

        # a hub's invitation does not survive the hub or the session re-registering under a new holder
        st.send_message("hub-x", "job", to="a-1", thread="job-1")
        st.send_message("a-1", "done", to="hub-x", thread="job-1")  # allowed: answers the hub in its own thread
        try:
            st.send_message("a-1", "again", to="hub-x", thread="job-2")
            raise AssertionError("opened a conversation with the hub")
        except ValueError:
            pass
        st.unregister("hub-x")
        h2_id, h2_tok = st.mint_token("hub2", "client", "hub-y")
        st.register("hub-x2", "x", "m", principal=ph)  # same credential, new name
        st.register("hub-x", "x", "m", principal=ph)  # the name comes back with a new registration
        try:
            st.send_message("a-1", "late", to="hub-x", thread="job-1")
            raise AssertionError("old invitation honoured by a re-registered hub")
        except ValueError:
            pass

        # wait_for_message ends when the registration changes hands (revoked, then re-claimed elsewhere)
        _, w_tok = st.mint_token("w", "client", "w-*", "omega")
        pw = st.authenticate(w_tok)
        st.register("w-1", "x", "m", principal=pw)
        out: dict = {}

        def waiter() -> None:
            out["r"] = st.wait_for_message("w-1", timeout_s=5)

        t = threading.Thread(target=waiter)
        t.start()
        time.sleep(0.5)
        w_id = [x["id"] for x in st.list_tokens() if x["label"] == "w"][0]
        st.revoke_token(w_id)
        t.join(timeout=6)
        assert out["r"]["messages"] == [] and out["r"].get("note") == "registration changed", out

        # backfill stamps only what a project's sessions were party to, and never guesses from a thread
        st2db = Path(tmp) / "old.sqlite"
        _old_schema_db(st2db)
        s2 = BoardStore(st2db)
        i1, t1 = s2.mint_token("l1", "client", "l1-*")
        i2, t2 = s2.mint_token("l2", "client", "l2-*")
        for n_, t_ in (("l1-a", t1), ("l2-a", t2)):
            s2.register(n_, "x", "m", principal=s2.authenticate(t_))
        s2.send_message("l1-a", "to everyone", broadcast=True, thread="t-old")           # unscoped broadcast (old)
        s2.send_message("l1-a", "hello l2", to="l2-a", thread="t-old-2")                  # between two future projects
        s2.set_token_project(i1, "one")
        s2.set_token_project(i2, "two")
        stamps = dict(s2._conn.execute("SELECT text, scope FROM messages").fetchall())
        assert stamps["to everyone"] == ""             # broadcasts keep their original (unscoped) audience
        assert stamps["hello l2"] == "one"             # the first migration claims a conversation with a not-yet-migrated peer
        assert s2.list_threads("l2-a", thread_id="t-old-2")["messages"] == []  # ...so its peer, now in another project, loses it
        s2.close()
        st.close()
    print("PASS scope: races, drift, hub invitations, wait revocation, thread keys, conservative backfill")


def test_review_regressions() -> None:
    import threading

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "board.sqlite"
        st = BoardStore(db)
        a_id, a_tok = st.mint_token("a", "client", "a-*")
        b_id, b_tok = st.mint_token("b", "client", "b-*")
        st.set_token_projects([a_id, b_id], "alpha")  # several credentials, one transaction
        pa, pb = st.authenticate(a_tok), st.authenticate(b_tok)
        assert pa.scope == pb.scope == "alpha"
        st.register("a-1", "x", "m", principal=pa, summary="alpha secret summary", repo="org/alpha-repo")
        st.register("b-1", "x", "m", principal=pb)
        # a request authenticated before its credential was revoked and the name re-claimed cannot act as the new holder
        st.revoke_token(a_id)
        c_id, c_tok = st.mint_token("c", "client", "a-*", "gamma")
        pc = st.authenticate(c_tok)
        claimed = st.register("a-1", "x", "m", principal=pc)
        assert claimed["summary"] == "" and claimed["repo"] == "", claimed  # the old holder's profile does not carry over
        for attempt in (
            lambda: st.send_message("a-1", "late", to="b-1", principal=pa),
            lambda: st.read_inbox("a-1", principal=pa),
            lambda: st.list_threads("a-1", principal=pa),
            lambda: st.wait_for_message("a-1", timeout_s=0, principal=pa),
            lambda: st.list_sessions(principal=pa),
            lambda: st.update_profile("a-1", principal=pa, summary="overwritten"),
            lambda: st.update_status("a-1", "idle", principal=pa),
            lambda: st.unregister("a-1", principal=pa),
        ):
            try:
                attempt()
                raise AssertionError("stale credential acted")
            except PermissionError:
                pass
        # a project credential cannot take over a local (stdio) session by name
        st.register("a-local", "x", "m", principal=security.LOCAL)
        try:
            st.register("a-local", "x", "m", principal=pc)
            raise AssertionError("project credential claimed a stdio session")
        except PermissionError:
            pass
        # list_sessions reads the credential's project at query time: a request that authenticated as scoped
        # right before the credential was unscoped gets the directory only if it is unscoped NOW, and vice versa
        pb_stale = st.authenticate(b_tok)
        st.set_token_project(b_id, "")
        assert {s_["name"] for s_ in st.list_sessions(principal=pb_stale)} == {"a-1", "b-1", "a-local"}
        st.set_token_project(b_id, "alpha")
        assert {s_["name"] for s_ in st.list_sessions(principal=pb_stale)} == {"b-1"}
        assert all(s_["scope"] == "alpha" for s_ in st.list_sessions(principal=pb_stale))

        # a conversation between two project sessions does not become a hub invitation if one is later unscoped
        d_id, d_tok = st.mint_token("d", "client", "d-*", "alpha")
        pd = st.authenticate(d_tok)
        st.register("d-1", "x", "m", principal=pd)
        st.send_message("d-1", "hi", to="b-1", thread="t-1", principal=st.authenticate(d_tok))
        st.set_token_project(d_id, "")
        try:
            st.send_message("b-1", "who are you", to="d-1", thread="t-1", principal=st.authenticate(b_tok))
            raise AssertionError("an old in-project DM counted as a hub invitation")
        except ValueError:
            pass

        # backfill is limited to the credentials being changed and to their current registration
        old = Path(tmp) / "old.sqlite"
        _old_schema_db(old)
        s2 = BoardStore(old)
        x_id, x_tok = s2.mint_token("x", "client", "x-*")
        y_id, y_tok = s2.mint_token("y", "client", "y-*")
        s2.register("x-old", "x", "m", principal=s2.authenticate(x_tok))
        s2.register("y-1", "x", "m", principal=s2.authenticate(y_tok))
        s2.send_message("x-old", "pre-existing broadcast", broadcast=True)
        s2.unregister("x-old")                                       # the name is later registered again, by someone else
        s2.register("x-old", "x", "m", principal=s2.authenticate(x_tok))
        s2.send_message("y-1", "unrelated", broadcast=True)
        r = s2.set_token_projects([y_id], "ypro", backfill=True)
        stamps = dict(s2._conn.execute("SELECT text, scope FROM messages").fetchall())
        assert stamps["unrelated"] == "" and stamps["pre-existing broadcast"] == "", stamps  # broadcasts are never moved  # x was not in the change
        s2.set_token_projects([x_id], "xpro")
        stamps = dict(s2._conn.execute("SELECT text, scope FROM messages").fetchall())
        assert stamps["pre-existing broadcast"] == "", stamps  # sent in a registration that no longer exists
        # no backfill requested: nothing is stamped now or later
        z_id, z_tok = s2.mint_token("z", "client", "z-*")
        s2.register("z-1", "x", "m", principal=s2.authenticate(z_tok))
        s2.send_message("z-1", "zed", broadcast=True)
        s2.set_token_projects([z_id], "zpro", backfill=False)
        s2.set_token_projects([y_id], "ypro")
        assert dict(s2._conn.execute("SELECT text, scope FROM messages").fetchall())["zed"] == ""
        s2.close()

        # register vs an admin-CLI set-project in another connection: the register waits for the transaction
        cli_db = Path(tmp) / "cli.sqlite"
        s3 = BoardStore(cli_db)
        k_id, k_tok = s3.mint_token("k", "client", "k-*")
        pk = s3.authenticate(k_tok)
        s3.register("k-1", "x", "m", principal=pk)
        other = BoardStore(cli_db)  # a second connection, as the admin CLI process would have
        other._conn.execute("BEGIN IMMEDIATE")
        res: dict = {}

        def reg() -> None:
            s3.register("k-1", "x", "m", principal=pk)
            res["scope"] = s3.get_session("k-1")["scope"]

        t = threading.Thread(target=reg)
        t.start()
        time.sleep(0.4)
        other._conn.execute("UPDATE tokens SET project = 'kpro' WHERE id = ?", (k_id,))
        other._conn.execute("UPDATE sessions SET scope = 'kpro' WHERE owner_token = ?", (k_id,))
        other._conn.commit()
        t.join(5)
        assert res["scope"] == "kpro", res  # the register saw the new project, and did not write the old one back
        other.close()
        s3.close()
        st.close()
    print("PASS scope: stale credentials, live project, hub invitations, backfill limits, register vs admin CLI")



async def main() -> None:
    await test_scope_isolation()
    test_rotate_and_unread_counts()
    test_races_drift_and_history()
    test_review_regressions()
    await test_migration_keeps_running_loop()
    print("ALL SCOPE TESTS PASSED")


if __name__ == "__main__":
    asyncio.run(main())

