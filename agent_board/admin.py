"""Board administration on the board host: credentials, retention, audit, and permission checks.

Runs against the SQLite file directly (no network), so only someone with shell access as the board
user can mint credentials. Examples (from the repo directory; deploy/admin.sh sets AGENT_BOARD_DB):

  python -m agent_board.admin mint --label claude-host1 --name 'claude-host1*' --out ~/claude-host1.token
  python -m agent_board.admin mint --admin --label admin-browser --out ~/board-admin.token
  python -m agent_board.admin mint --label research-loop --name 'research-loop-*' --project research --out ~/research-loop.token
  python -m agent_board.admin set-project research <id> [<id> ...] [--no-backfill]   # confine existing credentials, atomically
  python -m agent_board.admin set-project - <id> [<id> ...]                         # make them unscoped again
  python -m agent_board.admin list
  python -m agent_board.admin rotate <id> --out ~/new.token
  python -m agent_board.admin revoke <id>
  python -m agent_board.admin purge [--days 30]
  python -m agent_board.admin audit [--limit 50]
  python -m agent_board.admin check-perms
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from agent_board import security
from agent_board.server import env_db
from agent_board.store import BoardStore, Limits


class _SecretSink:
    """Open the --out file (new, mode 600) BEFORE touching the database, so a bad path cannot leave an
    orphaned credential or lose a rotated secret. '-' means stdout."""

    def __init__(self, out: str):
        self.out, self.fd, self.path = out, None, None
        if out != "-":
            self.path = Path(out).expanduser()
            self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)

    def write(self, token: str) -> None:
        if self.fd is None:
            sys.stdout.write(token + "\n")
            return
        with os.fdopen(self.fd, "w") as fh:
            fh.write(token + "\n")
        self.fd = None

    def abort(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
            if self.path is not None:
                self.path.unlink(missing_ok=True)


def _open_sink(parser: argparse.ArgumentParser, out: str) -> _SecretSink:
    try:
        return _SecretSink(out)
    except FileExistsError:
        parser.error(f"{out} already exists; refusing to overwrite")
    except OSError as exc:
        parser.error(f"cannot create {out}: {exc.strerror}")
    raise AssertionError("unreachable")


def main(argv: list[str] | None = None) -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="agent-board-admin", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default=None, help="SQLite path (default AGENT_BOARD_DB)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("mint", help="create a credential")
    m.add_argument("--label", required=True, help="who/what holds it, e.g. claude-host1 (shown in audit logs)")
    m.add_argument("--name", default="", help="session name, or prefix ending in '*', this client may act as")
    m.add_argument("--project", default="",
                   help="confine this client credential to a project (e.g. research): it then sees and reaches only that "
                        "project's sessions and threads. Default: unscoped (old behaviour)")
    m.add_argument("--admin", action="store_true", help="admin credential: opens /sessions only, cannot post")
    m.add_argument("--out", required=True,
                   help="new file to write the credential to (mode 600), or '-' for stdout (for piping)")

    r = sub.add_parser("rotate", help="replace a credential (same label/pattern); old one stops working")
    r.add_argument("token_id")
    r.add_argument("--out", required=True)

    sp = sub.add_parser("set-project", help="confine existing client credentials to a project ('-' = unscoped), all at once")
    sp.add_argument("project")
    sp.add_argument("token_ids", nargs="+", metavar="token_id")
    sp.add_argument("--no-backfill", action="store_true",
                    help="do not stamp existing messages with the project (new threads only)")

    v = sub.add_parser("revoke", help="disable a credential immediately")
    v.add_argument("token_id")

    ls = sub.add_parser("list", help="list credentials (never shows secrets)")
    ls.add_argument("--active", action="store_true")

    pg = sub.add_parser("purge", help="delete messages/sessions older than the retention window")
    pg.add_argument("--days", type=float, default=None, help="default AGENT_BOARD_RETENTION_DAYS or 30")

    au = sub.add_parser("audit", help="recent audit entries (no message bodies or secrets)")
    au.add_argument("--limit", type=int, default=50)

    sub.add_parser("check-perms", help="check database and env file permissions (tightens loose modes)")
    args = parser.parse_args(argv)

    db = Path(args.db) if args.db else env_db()
    if args.cmd == "check-perms":
        env_file = os.environ.get("AGENT_BOARD_ENV_FILE", "").strip()
        try:
            problems = security.check_private_paths(db, Path(env_file) if env_file else None)
        except security.InsecurePermissions as exc:
            print(f"REFUSED: {exc}")
            raise SystemExit(1)
        print("\n".join(problems) if problems else "ok: permissions are private")
        return

    store = BoardStore(db, Limits.from_env())
    security.check_private_paths(db, None)
    try:
        if args.cmd == "mint":
            role = security.ROLE_ADMIN if args.admin else security.ROLE_CLIENT
            if role == security.ROLE_CLIENT and not args.name:
                parser.error("client credentials need --name (exact name or prefix ending in '*')")
            sink = _open_sink(parser, args.out)
            try:
                token_id, token = store.mint_token(args.label, role, args.name, args.project)
            except BaseException:
                sink.abort()
                raise
            sink.write(token)
            where = "stdout" if args.out == "-" else args.out
            proj = f" in project {args.project}" if args.project else ""
            print(f"minted {role} credential {token_id} for {args.name or '(directory)'}{proj}; secret written to {where}",
                  file=sys.stderr)
        elif args.cmd == "rotate":
            sink = _open_sink(parser, args.out)
            try:
                new_id, token = store.rotate_token(args.token_id)
            except BaseException:
                sink.abort()
                raise
            sink.write(token)
            print(f"rotated {args.token_id} -> {new_id}; old credential revoked", file=sys.stderr)
        elif args.cmd == "set-project":
            project = "" if args.project == "-" else args.project
            res = store.set_token_projects(args.token_ids, project, backfill=not args.no_backfill)
            print(f"{','.join(args.token_ids)} -> project {project or '(unscoped)'}: {res['sessions']} sessions moved, "
                  f"{res['messages_stamped']} messages stamped", file=sys.stderr)
        elif args.cmd == "revoke":
            store.revoke_token(args.token_id)
            print(f"revoked {args.token_id}", file=sys.stderr)
        elif args.cmd == "list":
            print(json.dumps(store.list_tokens(include_revoked=not args.active), indent=2))
        elif args.cmd == "purge":
            print(json.dumps(store.purge(days=args.days)))
        elif args.cmd == "audit":
            for row in reversed(store.recent_audit(args.limit)):
                print(f"{row['ts']} {row['actor']} {row['action']} {row['target']} {row['outcome']} {row['detail']}".rstrip())
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
    finally:
        store.close()


if __name__ == "__main__":
    main()
