#!/bin/sh
# Builds the images, starts the servers of e2e/compose.yaml, runs the request
# tests against them and stops them. Extra arguments go to go test.
set -eu
cd "$(dirname "$0")/.."

docker build -q -t betterleaks-server:local . >/dev/null
docker build -q -t betterleaks-pii:local presidio >/dev/null

compose="docker compose -f e2e/compose.yaml"
trap '$compose down >/dev/null 2>&1' EXIT
$compose up -d --wait --no-build

go test -tags e2e -count=1 "$@" ./e2e/
