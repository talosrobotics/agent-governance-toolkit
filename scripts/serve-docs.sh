#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DOCS_DEV_ADDR="${DOCS_DEV_ADDR:-127.0.0.1:8000}"
CACHE_ROOT="${XDG_CACHE_HOME:-${HOME:?HOME must be set}/.cache}"
DOCS_VENV="${DOCS_VENV:-$CACHE_ROOT/agent-governance-toolkit/docs-venv}"

if ! command -v uv >/dev/null 2>&1; then
  echo "error: uv is required to create the Python 3.12 docs environment" >&2
  exit 1
fi

if [[ ! -x "$DOCS_VENV/bin/python" ]]; then
  uv venv --python 3.12 --seed "$DOCS_VENV"
fi

if ! "$DOCS_VENV/bin/python" -c 'import sys; raise SystemExit(sys.version_info[:2] != (3, 12))'; then
  echo "error: $DOCS_VENV must use Python 3.12; choose another path with DOCS_VENV" >&2
  exit 1
fi

cd "$REPO_ROOT"

"$DOCS_VENV/bin/python" -m pip install \
  --disable-pip-version-check \
  --require-hashes \
  --no-deps \
  -r agent-governance-python/requirements/ci-docs.txt

"$DOCS_VENV/bin/python" -m pip install \
  --disable-pip-version-check \
  'mkdocs-material==9.7.6' \
  'mkdocs-minify-plugin==0.8.0'

echo "Serving documentation at http://$DOCS_DEV_ADDR/agent-governance-toolkit/"
exec "$DOCS_VENV/bin/mkdocs" serve \
  --config-file mkdocs.yml \
  --dev-addr "$DOCS_DEV_ADDR" \
  "$@"