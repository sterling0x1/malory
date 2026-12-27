#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
: "${GO:=go}"
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$GO" in /*) ;; *) GO=$(command -v "$GO");; esac
case "$(GOTOOLCHAIN=local "$GO" version)" in "go version go1.25.4 "*) ;; *) echo 'Use the pinned Go 1.25.4 distribution (see BUILD.md).' >&2; exit 1;; esac
out=${1:-"$root/eden-memscan"}
case "$out" in /*) ;; *) out="$PWD/$out";; esac
export GOCACHE=${GOCACHE:-"$root/.go-cache"}
cd "$root/memscan-source"
GOTOOLCHAIN=local GOENV=off GOPROXY=off GOSUMDB=off GOFLAGS= GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 "$GO" build -mod=vendor -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o "$out" ./cmd/eden-range
sha256sum "$out"
