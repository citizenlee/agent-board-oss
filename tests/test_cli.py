"""Focused tests for agent_board/cli.py HTTP hygiene: host allowlist, no redirects, no proxies, token-file mode."""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_board.cli import env_token, host_ok, request  # noqa: E402

TOKEN = "ab_0123456789ab.SECRETSECRETSECRETSECRET1234"


class Srv:
    def __init__(self, handler):
        self.requests: list[dict] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.requests.append({"path": self.path, "auth": self.headers.get("Authorization", "")})
                handler(self)

        class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        self.httpd = S(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def json_ok(req):
    body = json.dumps({"ok": True, "messages": []}).encode()
    req.send_response(200)
    req.send_header("Content-Type", "application/json")
    req.send_header("Content-Length", str(len(body)))
    req.end_headers()
    req.wfile.write(body)


def test_host_ok_allowlist() -> None:
    assert host_ok("http://127.0.0.1:8765")
    assert host_ok("http://localhost:8765")
    assert host_ok("http://100.64.0.10:8765")
    assert host_ok("https://board-host.example.ts.net:8765")
    for bad in ("http://example.com:8765", "http://8.8.8.8:8765", "http://user:pw@127.0.0.1:1",
                "ftp://127.0.0.1", "http://100.128.0.1:8765", "http://evil.ts.net.example.com",
                "file:///etc/passwd"):
        assert not host_ok(bad), bad


def test_token_file_mode_and_env_override() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "client.token"
        p.write_text(TOKEN + "\n")
        p.chmod(0o644)
        old = {k: os.environ.get(k) for k in ("AGENT_BOARD_TOKEN", "AGENT_BOARD_TOKEN_FILE")}
        try:
            os.environ.pop("AGENT_BOARD_TOKEN", None)
            os.environ["AGENT_BOARD_TOKEN_FILE"] = str(p)
            assert env_token() == ""
            p.chmod(0o600)
            assert env_token() == TOKEN
            os.environ["AGENT_BOARD_TOKEN"] = "from-env"
            assert env_token() == "from-env"
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


def test_request_refuses_non_allowlisted_host() -> None:
    old = os.environ.get("AGENT_BOARD_URL")
    try:
        os.environ["AGENT_BOARD_URL"] = "http://example.com:8765"
        try:
            request("/health")
        except SystemExit as exc:
            assert "Tailscale" in str(exc)
        else:
            raise AssertionError("expected SystemExit for public host")
    finally:
        if old is None:
            os.environ.pop("AGENT_BOARD_URL", None)
        else:
            os.environ["AGENT_BOARD_URL"] = old


def test_no_redirect_and_proxy_ignored() -> None:
    sink = Srv(json_ok)
    def bounce(req):
        req.send_response(302)
        req.send_header("Location", sink.url + "/steal")
        req.end_headers()
    srv = Srv(bounce)
    old = {k: os.environ.get(k) for k in ("AGENT_BOARD_URL", "AGENT_BOARD_TOKEN", "http_proxy", "HTTP_PROXY", "ALL_PROXY")}
    try:
        os.environ["AGENT_BOARD_URL"] = srv.url
        os.environ["AGENT_BOARD_TOKEN"] = TOKEN
        os.environ["HTTP_PROXY"] = sink.url
        os.environ["http_proxy"] = sink.url
        os.environ["ALL_PROXY"] = sink.url
        try:
            request("/inbox")
        except Exception:
            pass
        assert sink.requests == [], sink.requests
        assert srv.requests and srv.requests[0]["auth"] == f"Bearer {TOKEN}"
    finally:
        srv.close()
        sink.close()
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_claude_code_sh_does_not_put_token_on_argv() -> None:
    src = (ROOT / "configs" / "claude-code.sh").read_text()
    live = "\n".join(ln for ln in src.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
    assert "mcp add" not in live and "--header" not in live
    assert "export AGENT_BOARD_TOKEN" not in live
    assert "${AGENT_BOARD_TOKEN}" in src
    assert "Never:" in src and "mcp add --header" in src


def main() -> None:
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        fn()
        print(f"ok {name}")
    print(f"cli: {len(tests)} tests passed")


if __name__ == "__main__":
    main()
