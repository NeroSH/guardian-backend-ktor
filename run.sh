#!/usr/bin/env bash
#
# Run the Guardian Ktor backend locally (Ktor + Exposed + H2).
#
#   ./run.sh                 # start on :8080 with dev defaults
#   PORT=9090 ./run.sh       # override port
#
# Optional env (all have safe dev defaults — override for anything real):
#   GUARDIAN_JWT_SECRET        signing secret for access tokens (HS384)
#   GUARDIAN_SIGNING_SEED      seed for the policy-signing keypair
#   GUARDIAN_FCM_CREDENTIALS   path to a Firebase service-account JSON (empty = pokes only logged)
#   GUARDIAN_DB_PATH           H2 file path (default: ./data/guardian_db)
#
# Unlike the Spring backend's in-memory H2, this persists to a file-backed H2 database, so data survives restarts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

export PORT="${PORT:-8080}"

if ! command -v java >/dev/null 2>&1; then
  echo "ERROR: 'java' not found on PATH. Install JDK 17+ and retry." >&2
  exit 1
fi

if lsof -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "ERROR: port $PORT is already in use. Stop the other process or set PORT=<other>." >&2
  exit 1
fi

LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"
echo "Starting Guardian (Ktor) on http://localhost:$PORT  — H2 at ${GUARDIAN_DB_PATH:-./data/guardian_db}"
if [ -n "$LAN_IP" ]; then
  echo "LAN: http://$LAN_IP:$PORT  (use this from other devices on the same wifi)"
fi
echo "Stop with Ctrl-C."

exec ./gradlew run --no-daemon
