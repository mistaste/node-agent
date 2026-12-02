#!/usr/bin/env bash
set -euo pipefail

: "${SOURCE_COMMIT:?Set the exact revision being qualified}"
[[ "$SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]]
test "$(git rev-parse HEAD)" = "$SOURCE_COMMIT"
test -z "$(git status --porcelain --untracked-files=all)"
test "$(go env GOVERSION)" = go1.26.8

go test -json ./...
go vet ./internal/topology ./cmd/topology-agent
artifact="${TMPDIR:-/tmp}/guardex-relay-ci-topology-agent"
go build -trimpath -o "$artifact" ./cmd/topology-agent
printf 'QUALIFIED_SOURCE=%s\n' "$SOURCE_COMMIT"
sha256sum "$artifact"
