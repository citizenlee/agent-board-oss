#!/bin/bash
# Claude Code hook wrapper (opt-in, not installed anywhere): one-line notice when a dispatcher job has reported back.
# Read-only, silent on any failure, exit 0 always. See hooks/README.md and hooks/job_notice.py.
# Chooses a Python 3.10+ itself: Apple's /usr/bin/python3 (3.9.6) cannot run job_notice.py.
trap 'exit 0' TERM INT HUP PIPE
HERE="${0%/*}"
[[ "$HERE" == "$0" ]] && HERE="."
HERE="$(cd "$HERE" && pwd)" || exit 0
# shellcheck source=pick-python.sh
. "$HERE/pick-python.sh" 2>/dev/null || exit 0
_ab_pick_python || exit 0
exec "$_ab_python" -I "$HERE/job_notice.py" 2>/dev/null || exit 0
