# Sourced by hook wrappers. Picks a CPython 3.10+ and sets _ab_python, else returns 1.
# Never evals env, never prints, never writes. Bash 3.2 compatible (macOS /bin/bash).
# Uses only bash builtins to resolve paths so a stripped PATH (or missing dirname) cannot leak errors.
# Order: $AGENT_BOARD_PYTHON if set to an absolute path; repo venv/bin/python; python3.14..3.10 and
# python3 on PATH (only if command -v resolves under /opt/homebrew/bin, /usr/local/bin, or /usr/bin);
# then /opt/homebrew/bin/python3. First candidate whose version probe prints exactly "ok" wins.
# PATH is untrusted: a random ~/bin/python3.12 that fakes the probe is not executed.

_ab_python=
_ab_pick_t0=0
_ab_root=

_ab_trusted_path() {
  local bin="$1"
  case "$bin" in
    "$_ab_root"/venv/bin/python|"$_ab_root"/venv/bin/python3|"$_ab_root"/venv/bin/python3.*) return 0 ;;
    /opt/homebrew/bin/python3|/opt/homebrew/bin/python3.*) return 0 ;;
    /usr/local/bin/python3|/usr/local/bin/python3.*) return 0 ;;
    /usr/bin/python3|/usr/bin/python3.*) return 0 ;;
    *) return 1 ;;
  esac
}

_ab_probe() {
  # $1 = interpreter. SIGKILL after 0.25 s so a hanging binary cannot blow the 2 s hook budget.
  # Command substitutions wait for leftover background jobs, so the watchdog is killed after wait.
  local bin="$1" out
  [[ $((SECONDS - _ab_pick_t0)) -ge 1 ]] && return 1
  out="$(
    "$bin" -I -c 'import sys; sys.stdout.write("ok") if sys.version_info >= (3, 10) else None' 2>/dev/null &
    py=$!
    (/bin/sleep 0.25; kill -9 "$py" 2>/dev/null) &
    wd=$!
    wait "$py"
    st=$?
    kill -9 "$wd" 2>/dev/null
    wait "$wd" 2>/dev/null
    exit "$st"
  )" || return 1
  [[ "$out" = "ok" ]] || return 1
  return 0
}

_ab_ok_python() {
  # $1 = absolute path or PATH command name. $2 = "any" to skip the prefix allowlist (explicit
  # AGENT_BOARD_PYTHON only). Relative paths are refused (cwd is the Claude Code project).
  local cand bin trust
  cand="$1"
  trust="${2:-allowlist}"
  case "$cand" in
    ""|-*|*$'\n'*|*$'\r'*|*$'\t'*) return 1 ;;
  esac
  if [[ "$cand" == /* ]]; then
    [[ -f "$cand" && -x "$cand" ]] || return 1
    bin="$cand"
  elif [[ "$cand" == */* ]]; then
    return 1
  else
    [[ "$cand" =~ ^[A-Za-z0-9._+-]+$ ]] || return 1
    bin="$(command -v "$cand" 2>/dev/null)" || return 1
    [[ -n "$bin" && "$bin" == /* && -f "$bin" && -x "$bin" ]] || return 1
  fi
  if [[ "$trust" != "any" ]]; then
    _ab_trusted_path "$bin" || return 1
  fi
  _ab_probe "$bin" || return 1
  _ab_python="$bin"
  return 0
}

_ab_pick_python() {
  _ab_python=
  _ab_pick_t0=$SECONDS
  local src hooks name
  src="${BASH_SOURCE[0]}"
  hooks="${src%/*}"
  [[ "$hooks" == "$src" ]] && hooks="."
  _ab_root="$(cd "$hooks/.." && pwd)" || return 1
  if [[ "$AGENT_BOARD_PYTHON" == /* ]]; then
    _ab_ok_python "$AGENT_BOARD_PYTHON" any && return 0
  fi
  _ab_ok_python "$_ab_root/venv/bin/python" && return 0
  for name in python3.14 python3.13 python3.12 python3.11 python3.10 python3; do
    _ab_ok_python "$name" && return 0
  done
  _ab_ok_python "/opt/homebrew/bin/python3" && return 0
  return 1
}
