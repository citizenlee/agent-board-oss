"""Credentials, rate limits, log redaction, and file-permission checks.

Token format: ``ab_<id>.<secret>``. ``id`` is 12 hex characters and is safe to show and log;
``secret`` is 256 bits from :func:`secrets.token_urlsafe` and is never stored or logged. The board
stores only ``sha256(secret)``: the secret is random and high-entropy, so a slow password hash adds
nothing, and a fast hash keeps per-request auth cheap. Comparison is constant time.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger("agent-board")

TOKEN_PREFIX = "ab_"  # nosec B105 - public prefix, not a secret
_TOKEN_RE = re.compile(r"^ab_([0-9a-f]{12})\.([A-Za-z0-9_-]{32,128})$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# a name pattern is an exact name, or a prefix ending in '*' (e.g. 'claude-host1*'), or '*' (legacy only)
_PATTERN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}\*?$")

# a project is the scope a client credential is confined to (e.g. 'research'); '' means unscoped (legacy behaviour)
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")

RESERVED_PROJECTS = {"none", "all", "any", "unscoped"}

ROLE_CLIENT = "client"
ROLE_ADMIN = "admin"


def new_token() -> tuple[str, str, str]:
    """Return (token_id, full_token, secret_hash). Only the hash is stored."""
    token_id = secrets.token_hex(6)
    secret = secrets.token_urlsafe(32)
    return token_id, f"{TOKEN_PREFIX}{token_id}.{secret}", hash_secret(secret)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def parse_token(raw: str) -> tuple[str, str] | None:
    m = _TOKEN_RE.match(raw or "")
    if not m:
        return None
    return m.group(1), m.group(2)


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def validate_pattern(pattern: str) -> str:
    pattern = (pattern or "").strip()
    if not _PATTERN_RE.match(pattern) or pattern == "*":
        raise ValueError(
            "name pattern must be an exact session name (e.g. 'claude-host1') or a prefix ending in '*' "
            "(e.g. 'claude-host1*'); letters, digits, '.', '_', '-' only"
        )
    return pattern


def validate_project(project: str | None) -> str:
    """'' (or None) is unscoped; otherwise a short lowercase project id."""
    project = (project or "").strip()
    if project in RESERVED_PROJECTS:
        raise ValueError(f"{project!r} is reserved; pick another project name")
    if project and not PROJECT_RE.match(project):
        raise ValueError("project must be 1-32 characters: lowercase letters, digits, '.', '_', '-' (start with a letter or digit)")
    return project


def pattern_matches(pattern: str, name: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return name == pattern


def patterns_overlap(p: str, q: str) -> bool:
    """True if some session name matches both patterns."""
    if p == "*" or q == "*":
        return True
    pp, qp = p.endswith("*"), q.endswith("*")
    if not pp and not qp:
        return p == q
    if pp and qp:
        a, b = p[:-1], q[:-1]
        return a.startswith(b) or b.startswith(a)
    exact, prefix = (q, p[:-1]) if pp else (p, q[:-1])
    return exact.startswith(prefix)


@dataclass(frozen=True)
class Principal:
    """Who is calling. ``token_id`` is what the audit log and session ownership record."""

    token_id: str
    label: str
    role: str
    pattern: str = ""
    legacy: bool = False
    superuser: bool = False  # stdio only: the local user, no network credential
    project: str = ""  # client scope: sees and reaches only sessions and threads of this project; '' = unscoped

    @property
    def scope(self) -> str:
        """The project this principal is confined to ('' = not confined). Legacy and stdio are never confined."""
        return "" if (self.legacy or self.superuser) else self.project

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN or self.legacy or self.superuser

    @property
    def is_client(self) -> bool:
        return self.role == ROLE_CLIENT or self.legacy or self.superuser

    def allows(self, name: str) -> bool:
        if self.superuser:
            return True
        return bool(self.pattern) and pattern_matches(self.pattern, name)

    @property
    def actor(self) -> str:
        return f"{self.token_id}({self.label})"


LOCAL = Principal(token_id="local",  # nosec B106 - an identifier, not a secret
                   label="stdio", role=ROLE_CLIENT, pattern="*", superuser=True)


def legacy_principal() -> Principal:
    return Principal(token_id="legacy", label="shared-token", role=ROLE_CLIENT,  # nosec B106 - identifier
                     pattern="*", legacy=True)


# ---------------------------------------------------------------- rate limiting


@dataclass
class _Bucket:
    tokens: float
    updated: float


@dataclass
class RateLimiter:
    """Token bucket per key. ``rate_per_min`` refills continuously; ``burst`` is the bucket size."""

    rate_per_min: float
    burst: int
    _buckets: dict[str, _Bucket] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def allow(self, key: str, cost: float = 1.0) -> bool:
        if self.rate_per_min <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            b = self._buckets.get(key)
            if b is None:
                b = self._buckets[key] = _Bucket(tokens=float(self.burst), updated=now)
            b.tokens = min(float(self.burst), b.tokens + (now - b.updated) * self.rate_per_min / 60.0)
            b.updated = now
            if len(self._buckets) > 10_000:  # bound memory under a flood of distinct keys
                self._buckets = {k: v for k, v in self._buckets.items() if now - v.updated < 300}
            if b.tokens >= max(cost, 1.0):  # cost 0 = check without spending
                b.tokens -= cost
                return True
            return False


class ConcurrencyCap:
    """At most ``per_key`` concurrent holders per key and ``total`` overall."""

    def __init__(self, per_key: int, total: int):
        self.per_key, self.total = per_key, total
        self._lock = threading.Lock()
        self._held: dict[str, int] = {}
        self._sum = 0

    def acquire(self, key: str) -> bool:
        with self._lock:
            if self._sum >= self.total or self._held.get(key, 0) >= self.per_key:
                return False
            self._held[key] = self._held.get(key, 0) + 1
            self._sum += 1
            return True

    def release(self, key: str) -> None:
        with self._lock:
            n = self._held.get(key, 0)
            if n <= 1:
                self._held.pop(key, None)
            else:
                self._held[key] = n - 1
            self._sum = max(0, self._sum - 1)


# ---------------------------------------------------------------- log redaction

_REDACTIONS = [
    (re.compile(r"ab_([0-9a-f]{12})\.[A-Za-z0-9_-]+"), r"ab_\1.[REDACTED]"),
    (re.compile(r"(?i)(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(token=)[^&\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(ab_session=)[^;\s\"']+"), r"\1[REDACTED]"),
]


class RedactingFilter(logging.Filter):
    """Scrub credentials from every log record that reaches a handler."""

    def __init__(self, literals: list[str] | None = None):
        super().__init__()
        self.literals = [s for s in (literals or []) if s and len(s) >= 8]

    def redact(self, text: str) -> str:
        for lit in self.literals:
            text = text.replace(lit, "[REDACTED]")
        for rx, repl in _REDACTIONS:
            text = rx.sub(repl, text)
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        clean = self.redact(msg)
        if clean != msg:
            record.msg, record.args = clean, None
        return True


def install_redaction(literals: list[str] | None = None) -> RedactingFilter:
    flt = RedactingFilter(literals)
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for h in root.handlers:
        h.addFilter(flt)
    return flt


# ---------------------------------------------------------------- file permissions


class InsecurePermissions(RuntimeError):
    pass


def _check_one(path: Path, want: int, *, strict: bool, problems: list[str]) -> None:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        problems.append(f"{path} is a symlink; refusing")
        raise InsecurePermissions(problems[-1])
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        problems.append(f"{path} is owned by uid {st.st_uid}, not the board user; refusing")
        raise InsecurePermissions(problems[-1])
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        msg = f"{path} has mode {mode:o}; expected {want:o}"
        if strict:
            problems.append(msg)
            raise InsecurePermissions(msg + " (AGENT_BOARD_STRICT_PERMS=1)")
        os.chmod(path, want)
        log.warning("%s; tightened to %o", msg, want)
        problems.append(msg + " (fixed)")


def check_private_paths(db: Path, env_file: Path | None, *, strict: bool = False) -> list[str]:
    """Database directory 700, database (+WAL/SHM) and env file 600, all owned by us.

    Loose modes are tightened with a warning (or refused if ``strict``). Wrong owner or a symlink is
    always refused. Returns the list of problems found, for tests and the admin ``check`` command.
    """
    if os.name != "posix":
        return []
    problems: list[str] = []

    def _dir(path: Path) -> None:
        # only tighten the board's own directory (…/agent-board or the repo's data/); never chmod $HOME,
        # ~/Documents or any other shared parent, just warn
        if path.name not in {"agent-board", "data"}:
            try:
                if stat.S_IMODE(path.stat().st_mode) & 0o022:
                    problems.append(f"{path} is group/world writable; use a dedicated directory")
            except FileNotFoundError:
                pass
            return
        _check_one(path, 0o700, strict=strict, problems=problems)

    _dir(db.parent)
    for suffix in ("", "-wal", "-shm", "-journal"):
        _check_one(Path(str(db) + suffix), 0o600, strict=strict, problems=problems)
    if env_file is not None:
        _check_one(env_file, 0o600, strict=strict, problems=problems)
        _dir(env_file.parent)
    return problems


# ---------------------------------------------------------------- network


_TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
_TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def check_bind_host(host: str, *, allow_all: bool) -> list[str]:
    """Refuse wildcard binds unless explicitly allowed; warn about non-tailnet, non-loopback addresses."""
    warnings: list[str] = []
    h = (host or "").strip().strip("[]")
    wildcard = h in {"", "*", "0"}
    try:
        ip = ipaddress.ip_address(h)
        wildcard = wildcard or ip.is_unspecified or (
            isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None and ip.ipv4_mapped.is_unspecified
        )
    except ValueError:
        ip = None
    if wildcard:
        if not allow_all:
            raise ValueError(
                f"refusing to bind {host!r} (all interfaces). Bind the Tailscale IP, or pass "
                "--allow-all-interfaces / AGENT_BOARD_ALLOW_ALL_INTERFACES=1 if you really mean it."
            )
        warnings.append(f"binding all interfaces ({host}); the board is reachable from every network this host is on")
        return warnings
    if h == "localhost":
        return warnings
    if ip is None:
        raise ValueError(f"bind host {host!r} is not an IP address; use the Tailscale IP (or 127.0.0.1 / localhost)")
    if not (ip.is_loopback or ip in _TAILNET_V4 or ip in _TAILNET_V6):
        warnings.append(f"bind address {host} is neither loopback nor a Tailscale address")
    return warnings
