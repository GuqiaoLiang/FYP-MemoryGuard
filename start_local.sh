#!/usr/bin/env bash
#
# start_local.sh — one-command local dev launcher for Vigil.
#
# Brings up the full local stack the way this machine runs it:
#   - infra containers (postgres, redis, bifrost) via Docker
#   - backend via local uvicorn (NOT docker), with .env loaded
#   - frontend via Vite dev server
#
# Backend + frontend run in the background; Ctrl+C stops everything cleanly.
# This differs from start_web.sh in that it also starts Elasticsearch
# It routes the backend at the locally-reachable Bifrost
# (http://localhost:8080), which is what local uvicorn needs.

set -euo pipefail

# Resolve repo root from this script's location so it works from anywhere.
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_DIR"

# --- docker compose command (v2 plugin vs v1 standalone) -------------------
if docker compose version >/dev/null 2>&1; then
  DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  DC="docker-compose"
else
  echo "❌ docker compose not found. Install Docker Desktop / the compose plugin."
  exit 1
fi

echo "▶ 1/4  Starting infrastructure containers (postgres, redis, bifrost)..."
$DC -f docker/docker-compose.yml up -d postgres redis bifrost

# --- python venv -----------------------------------------------------------
if [ ! -d venv ]; then
  echo "❌ venv/ not found. Run ./setup_dev.sh first."
  exit 1
fi
# shellcheck disable=SC1091
source venv/bin/activate

# --- environment -----------------------------------------------------------
if [ -f .env ]; then
  echo "▶ 2/4  Loading .env"
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
else
  echo "⚠  .env not found — backend may fail to start (DEV_MODE / keys unset)."
fi
# Local uvicorn must reach Bifrost on localhost, not the docker-internal name.
export BIFROST_URL="${BIFROST_URL:-http://localhost:8080}"

# --- cleanup: stop backend + frontend on exit ------------------------------
BACKEND_PID=""
FRONTEND_PID=""
cleanup() {
  echo ""
  echo "▶ Shutting down backend + frontend (containers keep running)..."
  [ -n "$FRONTEND_PID" ] && kill "$FRONTEND_PID" 2>/dev/null || true
  [ -n "$BACKEND_PID" ]  && kill "$BACKEND_PID"  2>/dev/null || true
  pkill -f "uvicorn backend.main:app" 2>/dev/null || true
  echo "Done. (To stop containers too: cd docker && $DC stop)"
}
trap cleanup INT TERM EXIT

# --- backend ---------------------------------------------------------------
echo "▶ 3/4  Starting backend (uvicorn :6987)..."
uvicorn backend.main:app --host 0.0.0.0 --port 6987 --reload &
BACKEND_PID=$!

# --- frontend --------------------------------------------------------------
echo "▶ 4/4  Starting frontend (Vite :6988)..."
( cd frontend && npm run dev ) &
FRONTEND_PID=$!

echo ""
echo "✅ Vigil is starting up:"
echo "     Backend  API : http://localhost:6987  (docs: /docs)"
echo "     Frontend UI  : http://localhost:6988"
echo ""
echo "Press Ctrl+C to stop backend + frontend."

# Wait on the background jobs so the script stays in the foreground and the
# trap fires on Ctrl+C.
wait
