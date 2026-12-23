#!/usr/bin/env bash
# Install the packed tarball as a consumer would, and use it. Run after a build:
# it packs the existing dist/, so an older Node can test what a newer one built.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
consumer="$(mktemp -d)"
trap 'rm -rf "$consumer"' EXIT

cd "$root"
npm pack --ignore-scripts --silent --pack-destination "$consumer" >/dev/null
cp scripts/ci/smoke-consumer.mjs "$consumer"
cd "$consumer"
echo '{ "private": true }' >package.json
npm install --silent --no-audit --no-fund ./*.tgz
node smoke-consumer.mjs
echo "packed package works on Node $(node --version)"
