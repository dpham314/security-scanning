#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage:
  ./run_local.sh                         # uses SCAN_TARGETS from .env.local
  ./run_local.sh <target> [target ...]
  ./run_local.sh <targets-file>
  SCAN_TARGETS="example.com" ./run_local.sh

Environment variables (optional):
  SCANNER_TOKEN         Secret token sent as X-Scanner-Token header
  DEEP_SCAN             true|false (default: false)
  MAX_HOSTS             Max discovered hosts to scan, 0 = unlimited (default: 0)
  EXTRA_PORTS           Extra ports for nmap (default: 6697,7547)
  SKIP_NONHTTP          true|false (default: true)
  SCAN_PUBLIC_ONLY      true|false (default: false)
  OUT_DIR               Output directory (default: ./out)
  NUCLEI_TEMPLATES_DIR  Cached templates directory (default: ~/nuclei-templates)
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ -f "$SCRIPT_DIR/.env.local" ]]; then
  # Explicit environment variables take precedence over the local file.
  targets_was_set="${SCAN_TARGETS+x}"
  token_was_set="${SCANNER_TOKEN+x}"
  saved_targets="${SCAN_TARGETS-}"
  saved_token="${SCANNER_TOKEN-}"
  set -a
  source "$SCRIPT_DIR/.env.local"
  set +a
  if [[ -n "$targets_was_set" ]]; then
    export SCAN_TARGETS="$saved_targets"
  fi
  if [[ -n "$token_was_set" ]]; then
    export SCANNER_TOKEN="$saved_token"
  fi
  unset saved_targets saved_token targets_was_set token_was_set
fi

if [[ $# -gt 0 ]]; then
  targets=""
  for arg in "$@"; do
    if [[ -f "$arg" ]]; then
      targets+="$(cat "$arg")"$'\n'
    else
      targets+="$arg"$'\n'
    fi
  done
  export SCAN_TARGETS="$targets"
fi

if [[ -z "${SCAN_TARGETS:-}" ]]; then
  printf 'Set SCAN_TARGETS in .env.local or provide targets on the command line.\n\n' >&2
  usage >&2
  exit 1
fi

OUT_DIR="${OUT_DIR:-$SCRIPT_DIR/out}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
export OUT_DIR

NUCLEI_TEMPLATES_DIR="${NUCLEI_TEMPLATES_DIR:-$HOME/nuclei-templates}"
mkdir -p "$NUCLEI_TEMPLATES_DIR"
NUCLEI_TEMPLATES_DIR="$(cd "$NUCLEI_TEMPLATES_DIR" && pwd)"
export NUCLEI_TEMPLATES_DIR

export HOST_WORKSPACE="$SCRIPT_DIR"
export SCAN_PUBLIC_ONLY="${SCAN_PUBLIC_ONLY:-false}"
# A distinct project lets cancellation target only this run's containers.
export COMPOSE_PROJECT_NAME="scan-local-$(date +%s)-$$"
scanner_container="${COMPOSE_PROJECT_NAME}-scanner"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

cancel_scan() {
  local exit_code="$1" containers
  trap '' INT TERM
  printf '\nStopping this scan and its tool containers...\n' >&2
  # Stop the runner first so it cannot start more tools during cleanup.
  docker stop --timeout 3 "$scanner_container" >/dev/null 2>&1 || true
  kill -TERM "$compose_pid" 2>/dev/null || true
  containers="$(docker ps -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME")" || containers=""
  if [[ -n "$containers" ]]; then
    # Docker IDs are whitespace-separated by docker ps.
    # shellcheck disable=SC2086
    docker stop --timeout 3 $containers >/dev/null || true
  fi
  printf 'Scan cancelled. Partial results remain in %s\n' "$OUT_DIR" >&2
  exit "$exit_code"
}

# The nested Docker CLI runs under timeout; a terminal on stdin can cause it
# to be stopped by SIGTTIN when timeout places it in a separate process group.
docker compose -f "$SCRIPT_DIR/compose.local.yaml" run --rm --build -T --interactive=false \
  --name "$scanner_container" scanner < /dev/null &
compose_pid=$!
trap 'cancel_scan 130' INT
trap 'cancel_scan 143' TERM
wait "$compose_pid"
trap - INT TERM

printf '\nResults written to %s\n' "$OUT_DIR"
if [[ -f "$OUT_DIR/summary.md" ]]; then
  printf 'Summary: %s\n' "$OUT_DIR/summary.md"
fi
