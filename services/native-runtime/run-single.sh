#!/bin/sh
set -eu
cd /app
exec /app/.venv/bin/python -m one_worker
