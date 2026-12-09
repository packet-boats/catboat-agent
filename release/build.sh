#!/bin/sh
# Copyright 2026 Packet Boats
# SPDX-License-Identifier: Apache-2.0
#
# Release archives of the Agent, built so that the same commit gives the same bytes.
#
#   release/build.sh -v VERSION -k KEYS [-o OUT] [-a "amd64 arm64"]
#
# For each architecture (linux/amd64 and linux/arm64 unless -a says
# otherwise) this builds catboat-agent with VERSION and the trusted manifest
# keys KEYS (base64 Ed25519 public keys, comma separated) built in, and writes
# OUT/catboat-agent-VERSION-linux-ARCH.tar.gz holding catboat-agent-VERSION-
# linux-ARCH/ with the binary, LICENSE, NOTICE, THIRD_PARTY_NOTICES and
# packaging/. Each archive's SHA-256
# is added to OUT/SHA256SUMS (OUT is dist/ by default).
#
# What makes it repeatable: the Go toolchain named in go.mod (fetched by the
# go command if this one differs), no cgo, -trimpath, no VCS stamp, symbol
# table or build ID, GOWORK off, and archives with sorted names, owner 0,
# fixed modes and every time set to SOURCE_DATE_EPOCH, which defaults to the
# commit time of HEAD. The same commit, VERSION and KEYS give the same
# archives.
#
# Needs git, GNU tar (gtar on macOS), gzip and sha256sum or shasum.
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
VERSION="" KEYS="" OUT=dist ARCHES="amd64 arm64"
while getopts v:k:o:a: opt; do
	case $opt in
	v) VERSION=$OPTARG ;;
	k) KEYS=$OPTARG ;;
	o) OUT=$OPTARG ;;
	a) ARCHES=$OPTARG ;;
	*) exit 2 ;;
	esac
done
die() { echo "build.sh: $*" >&2; exit 1; }
[ -n "$VERSION" ] || die "-v VERSION is required, for example -v 1.0.0-alpha.1"
case $VERSION in v*) die "give the version without the v: ${VERSION#v}" ;; esac
[ -n "$KEYS" ] || die "-k KEYS is required: the trusted manifest keys, base64, comma separated"

TAR=tar
command -v gtar >/dev/null 2>&1 && TAR=gtar
$TAR --version 2>/dev/null | grep -q 'GNU tar' || die "GNU tar is required (gtar on macOS)"
if command -v sha256sum >/dev/null 2>&1; then SHA="sha256sum"; else SHA="shasum -a 256"; fi

: "${SOURCE_DATE_EPOCH:=$(git -C "$HERE" log -1 --format=%ct)}"
TOOLCHAIN=$(sed -n 's/^toolchain //p' "$HERE/go.mod")
[ -n "$TOOLCHAIN" ] || die "go.mod names no toolchain"
export GOTOOLCHAIN=$TOOLCHAIN GOWORK=off CGO_ENABLED=0 GOFLAGS=-mod=readonly GOAMD64=v1 GOARM64=v8.0 SOURCE_DATE_EPOCH

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
umask 022

for arch in $ARCHES; do
	name=catboat-agent-$VERSION-linux-$arch
	d=$W/$name
	mkdir -p "$d/packaging/systemd" "$d/packaging/openrc"
	(cd "$HERE" && GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -buildid= -X main.version=$VERSION -X main.trustedManifestKeys=$KEYS" \
		-o "$d/catboat-agent" ./cmd/catboat-agent)
	cp "$HERE/LICENSE" "$HERE/NOTICE" "$HERE/THIRD_PARTY_NOTICES" "$d/"
	cp "$HERE/packaging/systemd/catboat-agent.service" "$d/packaging/systemd/"
	cp "$HERE/packaging/openrc/catboat-agent" "$HERE/packaging/openrc/catboat-agent.logrotate" "$d/packaging/openrc/"
	chmod 755 "$d/catboat-agent" "$d/packaging/openrc/catboat-agent"
	$TAR -C "$W" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
		--mode=u+rw,go+r,go-w --format=gnu -cf - "$name" | gzip -n >"$OUT/$name.tar.gz"
	(cd "$OUT" && { grep -v " $name.tar.gz\$" SHA256SUMS 2>/dev/null || true; } && $SHA "$name.tar.gz") >"$OUT/SHA256SUMS.new"
	mv "$OUT/SHA256SUMS.new" "$OUT/SHA256SUMS"
	echo "$OUT/$name.tar.gz"
done
