#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
exec ./scripts/sh/verify.sh license-check "$@"
