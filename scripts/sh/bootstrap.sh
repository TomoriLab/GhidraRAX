#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
uv sync --locked --no-build
exec uv run --no-sync python -B -m scripts.python.bootstrap "$@"
