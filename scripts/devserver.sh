#!/usr/bin/env bash
# Start / stop / restart the SCAMX backend for local development.
#
# Uses a pidfile rather than pkill-by-pattern: a pattern broad enough to match
# uvicorn also matches the shell command that contains it, which kills the
# caller instead of the server.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIDFILE="${SCAMX_PIDFILE:-$ROOT/.devserver.pid}"
LOGFILE="${SCAMX_LOGFILE:-$ROOT/.devserver.log}"
HOST="${SCAMX_HOST:-127.0.0.1}"
PORT="${SCAMX_PORT:-8000}"
PY="$ROOT/.venv/bin/python"

stop() {
  if [[ -f "$PIDFILE" ]]; then
    local pid; pid="$(cat "$PIDFILE")"
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
      kill -9 "$pid" 2>/dev/null || true
      echo "stopped pid $pid"
    fi
    rm -f "$PIDFILE"
  else
    echo "not running (no pidfile)"
  fi
}

start() {
  if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "already running (pid $(cat "$PIDFILE")) on $HOST:$PORT"; return 0
  fi
  PYTHONPATH="$ROOT/backend" nohup "$PY" -m uvicorn app.main:app \
    --host "$HOST" --port "$PORT" --log-level "${SCAMX_LOG_LEVEL:-info}" \
    > "$LOGFILE" 2>&1 &
  echo $! > "$PIDFILE"
  for _ in $(seq 1 60); do
    if curl -sf "http://$HOST:$PORT/api/v1/health" >/dev/null 2>&1; then
      echo "started pid $(cat "$PIDFILE") on http://$HOST:$PORT (docs: /docs)"; return 0
    fi
    sleep 0.25
  done
  echo "FAILED to become healthy; last log lines:"; tail -25 "$LOGFILE"; return 1
}

case "${1:-start}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status)
    if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
      then echo "running (pid $(cat "$PIDFILE")) on $HOST:$PORT"
      else echo "not running"; fi ;;
  logs) tail -f "$LOGFILE" ;;
  *) echo "usage: $0 {start|stop|restart|status|logs}" >&2; exit 2 ;;
esac
