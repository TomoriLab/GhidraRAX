#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
exec uv run --locked --no-build python -B -m scripts.python "$@"
