"""SQLite store for named sessions, messages, threads, credentials, and the audit log."""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent_board import security
from agent_board.security import Principal

ISO = "%Y-%m-%dT%H:%M:%S.%fZ"
audit_log = logging.getLogger("agent-board.audit")

THREAD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
# C0/C1 control characters other than tab and newline (no ANSI escapes or terminal tricks in stored text)
_CONTROL_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\U000e0000-\U000e007f]"
)
_AUDIT_UNSAFE = re.compile(r"[^\x21-\x7e]")  # audit fields: printable ASCII only, no spaces/newlines/escapes


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime(ISO)


def iso_days_ago(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime(ISO)


def new_id() -> str:
    return str(uuid.uuid4())


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


@dataclass(frozen=True)
class Limits:
    max_message_chars: int = 8000
    max_sessions_per_token: int = 20
    max_wait_s: float = 60.0
    max_page: int = 200
    max_threads: int = 100
    retention_days: int = 30
    audit_retention_days: int = 90

    @classmethod
    def from_env(cls) -> "Limits":
        return cls(
            max_message_chars=_env_int("AGENT_BOARD_MAX_MESSAGE_CHARS", cls.max_message_chars),
            max_sessions_per_token=_env_int("AGENT_BOARD_MAX_SESSIONS_PER_TOKEN", cls.max_sessions_per_token),
            retention_days=_env_int("AGENT_BOARD_RETENTION_DAYS", cls.retention_days),
            audit_retention_days=_env_int("AGENT_BOARD_AUDIT_RETENTION_DAYS", cls.audit_retention_days),
        )


class BoardStore:
    def __init__(self, path: str | Path, limits: Limits | None = None):
        self.path = Path(path)
        self.limits = limits or Limits()
        old_umask = os.umask(0o077)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=10)
        finally:
            os.umask(old_umask)
        self._lock = threading.RLock()  # reentrant: send_message checks and inserts in one transaction
        self._cv = threading.Condition(self._lock)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute("PRAGMA secure_delete=ON")  # purged messages are overwritten, not left in free pages
        self._init()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                name TEXT PRIMARY KEY,
                harness TEXT NOT NULL,
                machine TEXT NOT NULL,
                registered_at TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                project TEXT NOT NULL DEFAULT '',
                repo TEXT NOT NULL DEFAULT '',
                cwd TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active'
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                public_id TEXT NOT NULL UNIQUE,
                thread_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                text TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id, id);
            CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient, id);
            CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at);
            CREATE TABLE IF NOT EXISTS message_reads (
                message_id INTEGER NOT NULL,
                session_name TEXT NOT NULL,
                read_at TEXT NOT NULL,
                PRIMARY KEY (message_id, session_name),
                FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS tokens (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('client', 'admin')),
                name_pattern TEXT NOT NULL DEFAULT '',
                project TEXT NOT NULL DEFAULT '',
                secret_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                revoked_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                outcome TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
            """
        )
        self._migrate_sessions()
        self._conn.commit()

    def _migrate_sessions(self) -> None:
        """Add columns that newer versions need to databases created by older ones."""
        have = {r["name"] for r in self._conn.execute("PRAGMA table_info(sessions)")}
        for col in PROFILE_COLUMNS:
            if col not in have:
                default = "'active'" if col == "status" else "''"
                # col comes from the fixed PROFILE_COLUMNS tuple, never from input
                self._conn.execute(f"ALTER TABLE sessions ADD COLUMN {col} TEXT NOT NULL DEFAULT {default}")  # nosec B608
        if "scope" not in have:
            # '' = unscoped (registered by an unscoped credential, or before project scoping existed)
            self._conn.execute("ALTER TABLE sessions ADD COLUMN scope TEXT NOT NULL DEFAULT ''")
        mhave = {r["name"] for r in self._conn.execute("PRAGMA table_info(messages)")}
        if "scope" not in mhave:
            self._conn.execute("ALTER TABLE messages ADD COLUMN scope TEXT NOT NULL DEFAULT ''")
        if "invite" not in mhave:
            # 1 = an unscoped session (a hub) wrote this straight to a project session: it may answer in the thread
            self._conn.execute("ALTER TABLE messages ADD COLUMN invite INTEGER NOT NULL DEFAULT 0")
        thave = {r["name"] for r in self._conn.execute("PRAGMA table_info(tokens)")}
        if "project" not in thave:
            self._conn.execute("ALTER TABLE tokens ADD COLUMN project TEXT NOT NULL DEFAULT ''")
        if "owner_token" not in have:
            # NULL owner: registered before per-session credentials; the first credential allowed
            # to use the name claims it by calling register.
            self._conn.execute("ALTER TABLE sessions ADD COLUMN owner_token TEXT")

    @contextmanager
    def _write(self):
        """One write transaction (BEGIN IMMEDIATE) under the process lock. Everything that decides and then
        writes (register, rotate, set-project, send) runs in it, so the admin CLI (another process) and other
        threads cannot change a credential, session or project between the check and the write."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.rollback()
                raise
            self._conn.commit()

    def _live_scope(self, principal: Principal | None) -> str:
        """The project a credential is confined to RIGHT NOW (not what the request cached when it authenticated)."""
        if principal is None or principal.superuser or principal.legacy:
            return ""
        with self._lock:
            tok = self._conn.execute("SELECT project, revoked_at FROM tokens WHERE id = ?", (principal.token_id,)).fetchone()
        if tok is None or tok["revoked_at"]:
            raise PermissionError("this credential is no longer active")
        return tok["project"] or ""

    def _authorize(self, principal: Principal | None, name: str) -> None:
        """Inside the operation's own lock hold: the caller's credential is still active and still owns this
        session, and the session's project is its credential's current project."""
        if principal is None or principal.superuser:
            return
        with self._lock:
            row = self.get_session(name)
            if row is None:
                return  # the operation raises its own 'unknown session'
            if row.get("owner_token") != principal.token_id:
                raise PermissionError(f"session {name!r} is not registered to this credential; call register to claim it")
            if not principal.legacy and (row.get("scope") or "") != self._live_scope(principal):
                raise PermissionError(f"session {name!r} is out of date with its credential's project; call register")

    # ------------------------------------------------------------ audit

    def audit(self, actor: str, action: str, target: str = "", outcome: str = "ok", detail: str = "") -> None:
        """Record who did what. Never pass message bodies, profile text, or credentials here."""
        ts = now_iso()
        actor = _AUDIT_UNSAFE.sub("?", actor)[:120]
        action = _AUDIT_UNSAFE.sub("?", action)[:40]
        target = _AUDIT_UNSAFE.sub("?", target)[:128]
        outcome = _AUDIT_UNSAFE.sub("?", outcome)[:20]
        detail = re.sub(r"[^\x20-\x7e]", "?", detail)[:200]
        audit_log.info("actor=%s action=%s target=%s outcome=%s %s", actor, action, target, outcome, detail)
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit (ts, actor, action, target, outcome, detail) VALUES (?,?,?,?,?,?)",
                (ts, actor, action, target, outcome, detail),
            )
            self._conn.commit()

    def recent_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, actor, action, target, outcome, detail FROM audit ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 1000)),),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------ credentials

    def mint_token(self, label: str, role: str, name_pattern: str = "", project: str = "") -> tuple[str, str]:
        """Create a credential. Returns (token_id, full_token); the full token is shown once and never stored."""
        label = (label or "").strip()
        if not label or len(label) > 80 or _CONTROL_RE.search(label):
            raise ValueError("label is required (max 80 characters)")
        if role not in (security.ROLE_CLIENT, security.ROLE_ADMIN):
            raise ValueError("role must be client or admin")
        if role == security.ROLE_CLIENT:
            name_pattern = security.validate_pattern(name_pattern)
            project = security.validate_project(project)
        else:
            name_pattern = ""
            if (project or "").strip():
                raise ValueError("admin credentials are not project-scoped (they only open the directory)")
            project = ""
        token_id, token, digest = security.new_token()
        with self._write():  # overlap check and insert together: two concurrent mints cannot both pass
            if role == security.ROLE_CLIENT:
                for other in self.list_tokens(include_revoked=False):
                    if other["role"] == security.ROLE_CLIENT and security.patterns_overlap(other["name_pattern"], name_pattern):
                        raise ValueError(
                            f"pattern {name_pattern!r} overlaps active token {other['id']} ({other['name_pattern']!r}); "
                            "revoke or rotate that one instead"
                        )
            self._conn.execute(
                "INSERT INTO tokens (id, label, role, name_pattern, project, secret_hash, created_at) VALUES (?,?,?,?,?,?,?)",
                (token_id, label, role, name_pattern, project, digest, now_iso()),
            )
        self.audit("admin-cli", "mint", token_id, detail=f"role={role} pattern={name_pattern} project={project or '-'} label={label}")
        return token_id, token

    def rotate_token(self, token_id: str) -> tuple[str, str]:
        """Issue a replacement with the same label, role and pattern; revoke the old one; move session ownership."""
        new_id_, token, digest = security.new_token()
        ts = now_iso()
        with self._write():
            old = self._token_row(token_id)
            if old is None or old["revoked_at"]:
                raise ValueError(f"no active token {token_id!r}")
            self._conn.execute(
                "INSERT INTO tokens (id, label, role, name_pattern, project, secret_hash, created_at) VALUES (?,?,?,?,?,?,?)",
                (new_id_, old["label"], old["role"], old["name_pattern"], old["project"], digest, ts),
            )
            self._conn.execute("UPDATE tokens SET revoked_at = ? WHERE id = ?", (ts, token_id))
            self._conn.execute("UPDATE sessions SET owner_token = ? WHERE owner_token = ?", (new_id_, token_id))
        self.audit("admin-cli", "rotate", token_id, detail=f"new={new_id_}")
        return new_id_, token

    def revoke_token(self, token_id: str) -> None:
        row = self._token_row(token_id)
        if row is None:
            raise ValueError(f"no token {token_id!r}")
        with self._lock:
            self._conn.execute("UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (now_iso(), token_id))
            # release the names it held so a re-issued per-session credential (not the legacy token) can claim them
            self._conn.execute("UPDATE sessions SET owner_token = 'released' WHERE owner_token = ?", (token_id,))
            self._conn.commit()
        self.audit("admin-cli", "revoke", token_id)

    def set_token_project(self, token_id: str, project: str, *, backfill: bool = True) -> dict[str, int]:
        return self.set_token_projects([token_id], project, backfill=backfill)

    def set_token_projects(self, token_ids: list[str], project: str, *, backfill: bool = True) -> dict[str, int]:
        """Confine existing client credentials to a project (or '' to unscope them), all in ONE transaction so a
        loop whose sessions use several credentials never sees half of a migration.

        The sessions they own move into the project. With backfill, the existing messages those sessions sent
        or received in their current registration get the project's stamp (only empty stamps are filled, and
        nothing is guessed from thread ids or from other credentials' sessions). Idempotent.
        """
        project = security.validate_project(project)
        ids = list(dict.fromkeys(token_ids))
        if not ids:
            raise ValueError("no credentials given")
        with self._write():
            for tid in ids:
                row = self._token_row(tid)
                if row is None or row["revoked_at"]:
                    raise ValueError(f"no active token {tid!r}")
                if row["role"] != security.ROLE_CLIENT:
                    raise ValueError("only client credentials can be project-scoped")
                if row["project"] and project and row["project"] != project:
                    raise ValueError(
                        f"token {tid!r} is already in project {row['project']!r}; its history stays there. "
                        "Run set-project - <id> first if you really mean to start over in another project"
                    )
            marks = ",".join("?" * len(ids))
            self._conn.execute(f"UPDATE tokens SET project = ? WHERE id IN ({marks})", (project, *ids))  # nosec B608
            n = self._conn.execute(f"UPDATE sessions SET scope = ? WHERE owner_token IN ({marks})", (project, *ids)).rowcount  # nosec B608
            stamped = 0
            if backfill and project:
                stamped = self._backfill(project, ids)
        self.audit("admin-cli", "set-project", ",".join(ids)[:200], detail=f"project={project or '-'} sessions={n} messages={stamped}")
        return {"sessions": n, "messages_stamped": stamped}

    def _backfill(self, project: str, ids: list[str]) -> int:
        """Stamp scope-less messages that the given credentials' sessions sent or received. Never fills a stamp
        that exists, never looks at threads, and never claims a message that involves a different project.
        Runs inside set_token_projects' transaction (the sessions already carry the new project).

        Broadcasts are never stamped (they keep their original audience). A direct message
        is stamped when either party is one of these sessions and the message falls inside that party's current
        registration (so only the two people who could already read it are affected); a direct message from an
        unscoped session (a hub) is marked as an invitation to answer."""
        marks = ",".join("?" * len(ids))
        mine = f"(SELECT name FROM sessions WHERE owner_token IN ({marks}))"

        def current(col: str) -> str:
            return f"created_at >= COALESCE((SELECT registered_at FROM sessions WHERE name = messages.{col}), '9')"

        total = 0
        # Broadcasts are NOT stamped: they were delivered to the unscoped audience, and moving them
        # into a project would show them to project members who were never in that audience.
        total += self._conn.execute(
            f"""UPDATE messages SET scope = ?,
                  invite = CASE WHEN COALESCE((SELECT s.scope FROM sessions s WHERE s.name = messages.sender), '') = ''
                                 AND recipient IN {mine} THEN 1 ELSE invite END
                WHERE scope = '' AND recipient <> '*'
                  AND ((sender IN {mine} AND {current("sender")}) OR (recipient IN {mine} AND {current("recipient")}))
                  AND COALESCE((SELECT s.scope FROM sessions s WHERE s.name = messages.sender), '') IN ('', ?)
                  AND COALESCE((SELECT r.scope FROM sessions r WHERE r.name = messages.recipient), '') IN ('', ?)""",  # nosec B608
            (project, *ids, *ids, *ids, project, project),
        ).rowcount
        return total

    def list_tokens(self, include_revoked: bool = True) -> list[dict[str, Any]]:
        sql = "SELECT id, label, role, name_pattern, project, created_at, last_used_at, revoked_at FROM tokens"
        if not include_revoked:
            sql += " WHERE revoked_at IS NULL"
        with self._lock:
            rows = self._conn.execute(sql + " ORDER BY created_at").fetchall()
        return [dict(r) for r in rows]

    def _token_row(self, token_id: str) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute("SELECT * FROM tokens WHERE id = ?", (token_id,)).fetchone()

    def authenticate(self, raw: str) -> Principal | None:
        """Resolve a presented credential. Constant-time on the secret; revocation takes effect immediately."""
        parsed = security.parse_token(raw)
        digest = security.hash_secret(parsed[1] if parsed else (raw or "x"))
        row = self._token_row(parsed[0]) if parsed else None
        stored = row["secret_hash"] if row is not None else "0" * 64
        ok = security.same(digest, stored)
        if not ok or row is None or row["revoked_at"]:
            return None
        ts = now_iso()
        if not row["last_used_at"] or row["last_used_at"][:16] != ts[:16]:  # at most one write per minute
            with self._lock:
                self._conn.execute("UPDATE tokens SET last_used_at = ? WHERE id = ?", (ts, row["id"]))
                self._conn.commit()
        return Principal(token_id=row["id"], label=row["label"], role=row["role"], pattern=row["name_pattern"],
                         project=row["project"] or "")

    def has_tokens(self) -> bool:
        with self._lock:
            return self._conn.execute("SELECT 1 FROM tokens WHERE revoked_at IS NULL LIMIT 1").fetchone() is not None

    # ------------------------------------------------------------ ownership

    def check_owner(self, name: str, principal: Principal) -> None:
        """The caller must hold the credential that registered this session (stdio is exempt)."""
        if principal.superuser:
            return
        row = self.get_session(name)
        if row is None:
            raise ValueError(f"unknown session {name!r}; call register first")
        if row.get("owner_token") != principal.token_id:
            raise PermissionError(f"session {name!r} is not registered to this credential; call register to claim it")

    def _owner_conflict(self, row: dict[str, Any], principal: Principal, live_scope: str | None = None) -> bool:
        if principal.superuser:
            return False
        owner = row.get("owner_token")
        # live_scope is the credential's project read inside the registration transaction; the cached
        # principal.scope can be stale if set-project ran after the request authenticated
        scoped = principal.scope if live_scope is None else live_scope
        if owner is None and scoped:
            return True  # a local (stdio) session is never taken over by a project-scoped credential
        if owner in (None, principal.token_id):
            return False
        if owner in ("legacy", "released") and not principal.legacy:
            # migration: a per-session credential may take over a name the shared token used, or one
            # whose credential was revoked; the legacy token can never take over a released name
            return False
        return True

    # ------------------------------------------------------------ retention

    def purge(self, days: float | None = None, audit_days: float | None = None) -> dict[str, int]:
        """Delete messages and sessions older than the retention window, and old audit entries."""
        days = self.limits.retention_days if days is None else days
        audit_days = self.limits.audit_retention_days if audit_days is None else audit_days
        if days <= 0:
            return {"messages": 0, "sessions": 0, "audit": 0}
        cutoff, audit_cutoff = iso_days_ago(days), iso_days_ago(max(audit_days, days))
        with self._lock:
            m = self._conn.execute("DELETE FROM messages WHERE created_at < ?", (cutoff,)).rowcount
            s = self._conn.execute("DELETE FROM sessions WHERE last_seen < ?", (cutoff,)).rowcount
            a = self._conn.execute("DELETE FROM audit WHERE ts < ?", (audit_cutoff,)).rowcount
            self._conn.commit()
        with self._lock:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # secure_delete does not reach the WAL
        if m or s or a:
            self.audit("system", "purge", detail=f"messages={m} sessions={s} audit={a} days={days}")
        return {"messages": m, "sessions": s, "audit": a}

    # ------------------------------------------------------------ sessions

    def register(self, name: str, harness: str, machine: str, *, principal: Principal = security.LOCAL,
                 **profile: str | None) -> dict[str, Any]:
        """Create or refresh a session. Profile fields left as None keep their old value."""
        name = _require_name(name, "name")
        ident = _clean_profile({"harness": harness, "machine": machine}, allow_identity=True)
        if "harness" not in ident or "machine" not in ident:
            raise ValueError("harness and machine are required")
        fields = _clean_profile(profile)
        owner = None if principal.superuser else principal.token_id
        with self._write():
            ts = now_iso()  # taken after the writer lock, so registration order follows commit order
            scope: str | None = None  # None: keep whatever scope the row already has (stdio)
            if not (principal.superuser or principal.legacy):
                scope = self._live_scope(principal)  # the credential's CURRENT project, inside this transaction
            elif principal.legacy:
                scope = ""
            row = self._conn.execute("SELECT * FROM sessions WHERE name = ?", (name,)).fetchone()
            if row:
                if self._owner_conflict(dict(row), principal, scope):
                    raise PermissionError(f"session {name!r} is registered to another credential")
                sets = {**ident, "last_seen": ts, **fields}
                if scope is not None:
                    sets["scope"] = scope
                if owner is not None:
                    sets["owner_token"] = owner
                    if row["owner_token"] != owner:
                        sets["registered_at"] = ts  # a new holder does not inherit the old holder's mail...
                        # ...or its profile (summary, repo, cwd): reset every field the caller did not set
                        sets = {**{c: ("active" if c == "status" else "") for c in PROFILE_COLUMNS}, **sets}
                # keys come from fixed column names validated by _clean_profile, never from input
                self._conn.execute(
                    "UPDATE sessions SET " + ", ".join(f"{k} = ?" for k in sets) + " WHERE name = ?",  # nosec B608
                    (*sets.values(), name),
                )
                created = False
            else:
                if owner is not None:
                    held = self._conn.execute(
                        "SELECT COUNT(*) FROM sessions WHERE owner_token = ?", (owner,)
                    ).fetchone()[0]
                    if held >= self.limits.max_sessions_per_token:
                        raise PermissionError(
                            f"this credential already holds {held} sessions (max {self.limits.max_sessions_per_token})"
                        )
                values = {
                    "name": name,
                    **ident,
                    "registered_at": ts,
                    "last_seen": ts,
                    **{c: ("active" if c == "status" else "") for c in PROFILE_COLUMNS},
                    **fields,
                    "owner_token": owner,
                    "scope": scope or "",
                }
                self._conn.execute(
                    f"INSERT INTO sessions ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})",  # nosec B608
                    tuple(values.values()),
                )
                created = True
            result = {**self._public_session(name), "created": created}
        return result

    def unregister(self, name: str, principal: Principal | None = None) -> dict[str, Any]:
        """Remove a session from the board (its messages stay until retention purges them)."""
        name = _require_name(name, "as_name")
        with self._write():
            self._authorize(principal, name)
            n = self._conn.execute("DELETE FROM sessions WHERE name = ?", (name,)).rowcount
        if not n:
            raise ValueError(f"unknown session {name!r}")
        return {"name": name, "removed": True}

    def token_active(self, token_id: str) -> bool:
        row = self._token_row(token_id)
        return row is not None and not row["revoked_at"]

    def update_profile(self, name: str, principal: Principal | None = None, **profile: str | None) -> dict[str, Any]:
        """Change any subset of the human-readable fields (summary, project, repo, cwd, model, status, harness, machine)."""
        name = _require_name(name, "as_name")
        fields = _clean_profile(profile, allow_identity=True)
        ts = now_iso()
        sets = {"last_seen": ts, **fields}
        with self._write():
            if self.get_session(name) is None:
                raise ValueError(f"unknown session {name!r}; call register first")
            self._authorize(principal, name)
            self._conn.execute(
                "UPDATE sessions SET " + ", ".join(f"{k} = ?" for k in sets) + " WHERE name = ?",  # nosec B608
                (*sets.values(), name),
            )
            result = self._public_session(name)
        return result

    def update_status(self, name: str, status: str, summary: str | None = None,
                      principal: Principal | None = None) -> dict[str, Any]:
        return self.update_profile(name, principal=principal, status=status, summary=summary)

    def _touch_in_txn(self, name: str) -> None:
        self._conn.execute("UPDATE sessions SET last_seen = ? WHERE name = ?", (now_iso(), name.strip()))

    def touch(self, name: str | None) -> None:
        """Bump last_seen. Silent for unknown or empty names so any tool call can use it."""
        if not name or not name.strip():
            return
        ts = now_iso()
        with self._lock:
            self._conn.execute("UPDATE sessions SET last_seen = ? WHERE name = ?", (ts, name.strip()))
            self._conn.commit()

    def get_session(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM sessions WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else None

    def _public_session(self, name: str) -> dict[str, Any]:
        row = self.get_session(name)
        if row is None:
            raise ValueError(f"unknown session {name!r}")
        row.pop("owner_token", None)
        return row

    def list_sessions(self, limit: int = 500, scope: str = "", principal: Principal | None = None) -> list[dict[str, Any]]:
        """Sessions with profile and unread count, most recently seen first. A non-empty scope (a
        project-scoped credential) returns only that project's sessions; '' returns everything. With a
        principal, the credential's project is read in the same lock hold as the query."""
        with self._write():
            if principal is not None:
                scope = self._live_scope(principal)
            rows = self._conn.execute(
                f"""SELECT s.name, s.harness, s.machine, {", ".join("s." + c for c in PROFILE_COLUMNS)}, s.scope,
                           s.registered_at, s.last_seen,
                           (SELECT COUNT(*) FROM messages m
                            LEFT JOIN message_reads r ON r.message_id = m.id AND r.session_name = s.name
                            WHERE (m.recipient = s.name OR m.recipient = '*')
                              AND m.created_at >= s.registered_at
                              AND (m.scope = s.scope OR (s.scope = '' AND m.recipient <> '*'))
                              AND m.sender != s.name AND r.session_name IS NULL) AS unread_count
                    FROM sessions s WHERE (? = '' OR s.scope = ?)
                    ORDER BY s.last_seen DESC, s.name LIMIT ?""",  # nosec B608
                (scope, scope, max(1, min(int(limit), 500))),
            ).fetchall()
        return [dict(r) for r in rows]

    def recent_threads(self, limit: int = 15, messages_per_thread: int = 3) -> list[dict[str, Any]]:
        """Board-wide view for the human directory page (not scoped to one session)."""
        with self._lock:
            heads = self._conn.execute(
                """SELECT thread_id, MIN(created_at) AS started_at, MAX(created_at) AS last_at,
                          COUNT(*) AS message_count, MAX(id) AS last_id
                   FROM messages GROUP BY thread_id ORDER BY last_id DESC LIMIT ?""",
                (max(1, min(limit, 100)),),
            ).fetchall()
            out = []
            for h in heads:
                msgs = self._conn.execute(
                    "SELECT sender, recipient, text, created_at FROM messages WHERE thread_id = ? ORDER BY id DESC LIMIT ?",
                    (h["thread_id"], max(1, min(messages_per_thread, 20))),
                ).fetchall()
                people = self._conn.execute(
                    "SELECT DISTINCT sender, recipient FROM messages WHERE thread_id = ? LIMIT 200", (h["thread_id"],)
                ).fetchall()
                names: set[str] = set()
                for p in people:
                    names.add(p["sender"])
                    names.add("everyone" if p["recipient"] == "*" else p["recipient"])
                out.append(
                    {
                        "thread_id": h["thread_id"],
                        "started_at": h["started_at"],
                        "last_at": h["last_at"],
                        "message_count": h["message_count"],
                        "participants": sorted(names),
                        "latest": [dict(m) for m in reversed(msgs)],
                    }
                )
        return out

    # ------------------------------------------------------------ messages

    def send_message(
        self,
        sender: str,
        text: str,
        *,
        to: str | None = None,
        broadcast: bool = False,
        thread: str | None = None,
        principal: Principal | None = None,
    ) -> dict[str, Any]:
        sender = _require_name(sender, "as_name")
        text = clean_text(text or "")
        if not text:
            raise ValueError("text is required")
        if len(text) > self.limits.max_message_chars:
            raise ValueError(f"text is too long (max {self.limits.max_message_chars} characters)")
        if broadcast or to in (None, "", "*", "broadcast"):
            recipient = "*"
        else:
            recipient = _require_name(to, "to")
            if recipient == sender:
                raise ValueError("cannot send a message to yourself; use a thread or another session")
        thread_id = ""
        if thread is not None and thread.strip():
            thread_id = thread.strip()
            if not THREAD_RE.match(thread_id):
                raise ValueError("thread must be an existing thread id (letters, digits, '.', '_', ':', '-'; max 64)")
        public_id = new_id()
        # Authorization and insert are one write transaction: a concurrent set-project, unregister or send in
        # another thread (or the admin CLI process) cannot change the answer between the check and the insert.
        with self._write():
            ts = now_iso()  # after the writer lock
            sender_row = self.get_session(sender)
            if sender_row is None:
                raise ValueError(f"unknown session {sender!r}; call register first")
            self._authorize(principal, sender)
            sender_scope = sender_row.get("scope") or ""
            recipient_row = self.get_session(recipient) if recipient != "*" else None
            if recipient != "*" and recipient_row is None:
                raise ValueError(f"unknown recipient {recipient!r}; they must register first")
            recipient_scope = (recipient_row.get("scope") or "") if recipient_row else ""
            if sender_scope:
                # a project session talks only inside its project. It may answer an unscoped session (a hub
                # such as the dispatcher) only in a thread where that session wrote to it, in this registration.
                reply_ok = (
                    recipient_row is not None and not recipient_scope and bool(thread_id)
                    and self._invited_by(thread_id, sender_scope, hub=recipient, me=sender)
                )
                if recipient != "*" and recipient_scope != sender_scope and not reply_ok:
                    raise ValueError(f"unknown recipient {recipient!r}; they must register first")  # same as a missing name
                msg_scope = sender_scope
            else:
                msg_scope = recipient_scope  # '' for broadcasts and for unscoped recipients
            if not thread_id:
                thread_id = new_id()
            elif self._thread_exists_in(thread_id, msg_scope) and not self._can_see_thread(sender, thread_id, msg_scope):
                raise PermissionError("you are not a participant in that thread")
            invite = 1 if (not sender_scope and recipient_scope) else 0
            cur = self._conn.execute(
                """INSERT INTO messages (public_id, thread_id, sender, recipient, text, created_at, scope, invite)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (public_id, thread_id, sender, recipient, text, ts, msg_scope, invite),
            )
            row_id = cur.lastrowid
            self._conn.execute("UPDATE sessions SET last_seen = ? WHERE name = ?", (ts, sender))
        with self._lock:
            self._cv.notify_all()
        return {
            "id": public_id,
            "seq": row_id,
            "thread_id": thread_id,
            "from": sender,
            "to": recipient,
            "broadcast": recipient == "*",
            "text": text,
            "created_at": ts,
        }

    def _thread_exists_in(self, thread_id: str, scope: str) -> bool:
        """Threads are keyed by (project, id): the same id in another project is a different, invisible thread."""
        with self._lock:
            return self._conn.execute(
                "SELECT 1 FROM messages WHERE thread_id = ? AND scope = ? LIMIT 1", (thread_id, scope)
            ).fetchone() is not None

    def _invited_by(self, thread_id: str, scope: str, *, hub: str, me: str) -> bool:
        """The unscoped session 'hub' wrote to 'me' in this project's thread, after both registered."""
        with self._lock:
            row = self._conn.execute(
                """SELECT 1 FROM messages m WHERE m.thread_id = ? AND m.scope = ? AND m.sender = ? AND m.recipient = ? AND m.invite = 1
                     AND m.created_at >= COALESCE((SELECT registered_at FROM sessions WHERE name = ?), '9')
                     AND m.created_at >= COALESCE((SELECT registered_at FROM sessions WHERE name = ?), '9')
                   LIMIT 1""",
                (thread_id, scope, hub, me, hub, me),
            ).fetchone()
        return row is not None

    def _can_see_thread(self, name: str, thread_id: str, scope: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                f"SELECT 1 FROM messages m WHERE m.thread_id = :t AND m.scope = :ms AND {self._visible_sql()} LIMIT 1",  # nosec B608
                {"t": thread_id, "me": name, "ms": scope},
            ).fetchone()
        return row is not None

    def _visible_sql(self) -> str:
        # only mail from the current registration: a name that was unregistered and registered again
        # (possibly by someone else) does not inherit the previous holder's history.
        # Project scope: a project session sees only its own project's messages. An unscoped session sees
        # the direct mail it sent or received in any project, but broadcasts only from the unscoped pool.
        return """
            ((m.recipient = :me OR (m.recipient = '*' AND m.sender != :me) OR m.sender = :me)
             AND m.created_at >= COALESCE((SELECT registered_at FROM sessions WHERE name = :me), '')
             AND (m.scope = COALESCE((SELECT scope FROM sessions WHERE name = :me), '')
                  OR (COALESCE((SELECT scope FROM sessions WHERE name = :me), '') = '' AND m.recipient <> '*')))
        """

    def read_inbox(
        self,
        name: str,
        *,
        since: str | None = None,
        mark_read: bool = True,
        unread_only: bool = True,
        limit: int = 50,
        until: int | None = None,
        principal: Principal | None = None,
    ) -> dict[str, Any]:
        name = _require_name(name, "as_name")
        with self._write():
            return self._read_inbox_locked(name, since, mark_read, unread_only, limit, until, principal)

    def _read_inbox_locked(self, name, since, mark_read, unread_only, limit, until, principal):
        if self.get_session(name) is None:
            raise ValueError(f"unknown session {name!r}; call register first")
        self._authorize(principal, name)
        limit = max(1, min(int(limit), self.limits.max_page))
        self._touch_in_txn(name)
        params: dict[str, Any] = {"me": name, "limit": limit}
        since_clause = ""
        if since:
            since = since.strip()[:32]
            if since.isdigit() and len(since) <= 18:
                since_clause = "AND m.id > :since"
                params["since"] = int(since)
            else:
                since_clause = "AND m.created_at > :since"
                params["since"] = since
        if until is not None:
            since_clause += " AND m.id <= :until"
            params["until"] = int(until)
        unread_clause = ""
        if unread_only:
            unread_clause = "AND r.session_name IS NULL AND m.sender != :me"
        # only fixed SQL fragments are interpolated; every value is a bound parameter
        sql = f"""
            SELECT m.id, m.public_id, m.thread_id, m.sender, m.recipient, m.text, m.created_at, m.scope,
                   r.session_name IS NOT NULL AS is_read
            FROM messages m
            LEFT JOIN message_reads r ON r.message_id = m.id AND r.session_name = :me
            WHERE {self._visible_sql()}
              AND (m.recipient = :me OR m.recipient = '*')
              {since_clause}
              {unread_clause}
            ORDER BY m.id ASC
            LIMIT :limit
        """  # nosec B608
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
            items = [_message_dict(r) for r in rows]
            if mark_read and items:
                ts = now_iso()
                self._conn.executemany(
                    "INSERT OR IGNORE INTO message_reads (message_id, session_name, read_at) VALUES (?,?,?)",
                    [(r["id"], name, ts) for r in rows],
                )
                self._conn.execute("UPDATE sessions SET last_seen = ? WHERE name = ?", (ts, name))
                for item in items:
                    item["is_read"] = True
        return {"as": name, "count": len(items), "messages": items}

    def wait_for_message(self, name: str, timeout_s: float = 30.0, principal: Principal | None = None) -> dict[str, Any]:
        name = _require_name(name, "as_name")
        with self._lock:
            if self.get_session(name) is None:
                raise ValueError(f"unknown session {name!r}; call register first")
            self._authorize(principal, name)  # and capture the identity in the same lock hold
            ident = self._identity(name)
        self.touch(name)
        try:
            timeout_s = float(timeout_s)
        except (TypeError, ValueError):
            timeout_s = 30.0
        if timeout_s != timeout_s:  # NaN
            timeout_s = 0.0
        timeout_s = max(0.0, min(timeout_s, self.limits.max_wait_s))
        deadline = time.monotonic() + timeout_s
        while True:
            with self._lock:  # check and read together: a revoked or replaced registration never reads the new holder's mail
                if self._identity(name) != ident:
                    return {"timed_out": True, "as": name, "count": 0, "messages": [], "note": "registration changed"}
                inbox = self.read_inbox(name, mark_read=False, unread_only=True, limit=20, principal=principal)
            if inbox["messages"]:
                return {"timed_out": False, **inbox}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"timed_out": True, "as": name, "count": 0, "messages": []}
            with self._cv:
                self._cv.wait(timeout=min(0.25, remaining))

    def _identity(self, name: str) -> tuple[Any, Any, Any] | None:
        row = self.get_session(name)
        return None if row is None else (row.get("owner_token"), row.get("registered_at"), row.get("scope"))

    def list_threads(self, name: str, thread_id: str | None = None, limit: int = 50,
                     principal: Principal | None = None) -> dict[str, Any]:
        name = _require_name(name, "as_name")
        with self._write():
            return self._list_threads_locked(name, thread_id, limit, principal)

    def _list_threads_locked(self, name, thread_id, limit, principal):
        if self.get_session(name) is None:
            raise ValueError(f"unknown session {name!r}; call register first")
        self._authorize(principal, name)
        self._touch_in_txn(name)
        params: dict[str, Any] = {"me": name}
        if thread_id:
            params["thread_id"] = thread_id.strip()[:64]
            params["limit"] = max(1, min(int(limit), self.limits.max_page))
            sql = f"""
                SELECT * FROM (
                    SELECT m.id, m.public_id, m.thread_id, m.sender, m.recipient, m.text, m.created_at, m.scope,
                           r.session_name IS NOT NULL AS is_read
                    FROM messages m
                    LEFT JOIN message_reads r ON r.message_id = m.id AND r.session_name = :me
                    WHERE {self._visible_sql()} AND m.thread_id = :thread_id
                    ORDER BY m.id DESC LIMIT :limit
                ) ORDER BY id ASC
            """  # nosec B608
            with self._lock:
                rows = self._conn.execute(sql, params).fetchall()
            return {
                "as": name,
                "thread_id": params["thread_id"],
                "messages": [_message_dict(r) for r in rows],
            }
        params["limit"] = max(1, min(int(limit), self.limits.max_threads))
        sql = f"""
            SELECT m.thread_id,
                   MIN(m.created_at) AS started_at,
                   MAX(m.created_at) AS last_at,
                   MAX(m.id) AS last_id,
                   COUNT(*) AS message_count,
                   m.scope AS scope
            FROM messages m
            WHERE {self._visible_sql()}
            GROUP BY m.thread_id, m.scope
            ORDER BY last_id DESC
            LIMIT :limit
        """  # nosec B608
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        threads = []
        for r in rows:
            parts: set[str] = set()
            with self._lock:
                # previews and participants only from messages this session can see
                vis = {"me": name, "t": r["thread_id"], "ps": r["scope"]}
                last = self._conn.execute(
                    f"SELECT sender, text FROM messages m WHERE m.thread_id = :t AND m.scope = :ps AND {self._visible_sql()} "  # nosec B608
                    "ORDER BY m.id DESC LIMIT 1",
                    vis,
                ).fetchone()
                pr = self._conn.execute(
                    f"SELECT DISTINCT sender, recipient FROM messages m WHERE m.thread_id = :t AND m.scope = :ps AND {self._visible_sql()} "  # nosec B608
                    "LIMIT 200",
                    vis,
                ).fetchall()
            for p in pr:
                parts.add(p["sender"])
                parts.add("*" if p["recipient"] == "*" else p["recipient"])
            threads.append(
                {
                    "thread_id": r["thread_id"],
                    "project": r["scope"],
                    "started_at": r["started_at"],
                    "last_at": r["last_at"],
                    "message_count": r["message_count"],
                    "last_from": last["sender"] if last else "",
                    "last_text": last["text"] if last else "",
                    "participants": sorted(parts),
                }
            )
        return {"as": name, "threads": threads}


PROFILE_COLUMNS = ("summary", "project", "repo", "cwd", "model", "status")
STATUSES = ("active", "idle", "waiting")
_MAX_LEN = {"summary": 500, "project": 120, "repo": 300, "cwd": 300, "model": 120, "harness": 64, "machine": 120}


def clean_text(value: str) -> str:
    """Strip and drop control characters (keeps tab and newline)."""
    return _CONTROL_RE.sub("", value).strip()


def _clean_profile(profile: dict[str, str | None], allow_identity: bool = False) -> dict[str, str]:
    """Validate and trim the optional human-readable fields; None means 'leave unchanged'."""
    allowed = set(PROFILE_COLUMNS) | ({"harness", "machine"} if allow_identity else set())
    out: dict[str, str] = {}
    for key, value in profile.items():
        if key not in allowed:
            raise ValueError(f"unknown profile field {key!r}")
        if value is None:
            continue
        if not isinstance(value, str):
            raise ValueError(f"{key} must be a string")
        value = clean_text(value)
        if key == "status":
            value = value.lower()
            if value not in STATUSES:
                raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        elif key in {"harness", "machine"} and not value:
            raise ValueError(f"{key} cannot be empty")
        elif len(value) > _MAX_LEN[key]:
            raise ValueError(f"{key} is too long (max {_MAX_LEN[key]} characters)")
        out[key] = value
    return out


def _require_name(value: str | None, field: str) -> str:
    name = (value or "").strip() if isinstance(value, str) or value is None else ""
    if not security.NAME_RE.match(name):
        raise ValueError(
            f"{field} must be a 1–64 character name: letters, digits, '.', '_', '-' (starting with a letter or digit)"
        )
    if name in {"broadcast"}:
        raise ValueError(f"{field} cannot be {name!r}")
    return name


def _message_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["public_id"],
        "seq": row["id"],
        "thread_id": row["thread_id"],
        "from": row["sender"],
        "to": row["recipient"],
        "broadcast": row["recipient"] == "*",
        "text": row["text"],
        "created_at": row["created_at"],
        **({"project": row["scope"]} if "scope" in row.keys() and row["scope"] else {}),
        "is_read": bool(row["is_read"]),
    }


def dump_json(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)
