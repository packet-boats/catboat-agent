#!/usr/bin/env bash
# Copyright 2026 Packet Boats
# SPDX-License-Identifier: Apache-2.0
#
# Runs the engine driver tests and the OpenRC install steps of the README on
# Alpine Linux, in a container. Alpine is best effort: this is a smoke test,
# not the systemd matrix of run.sh.
#
#   CHANTEY=/path/to/chantey test/distros/alpine.sh [image]
#
# Needs docker; the image defaults to alpine:3.24. The container installs
# OpenRC with apk, through the proxy in https_proxy when one is set.
set -euo pipefail

IMAGE=${1:-alpine:3.24}
WORK=${WORK:-/tmp/catboat-alpine}
CHANTEY=${CHANTEY:?set CHANTEY to a Chantey binary}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

rm -rf "${WORK:?}/bin" && mkdir -p "$WORK/bin"
echo "building the Agent and the driver tests"
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/bin/catboat-agent" ./cmd/catboat-agent &&
	CGO_ENABLED=0 go test -c -o "$WORK/bin/singbox.test" ./internal/engine/singbox)
cp "$CHANTEY" "$WORK/bin/chantey"
cp "$ROOT/packaging/openrc/catboat-agent" "$WORK/bin/catboat-agent.openrc"
cp "$ROOT/packaging/openrc/catboat-agent.logrotate" "$WORK/bin/"
cp "$(dirname "$0")/alpine-inside.sh" "$WORK/bin/"

ca=/etc/ssl/certs/ca-certificates.crt
proxy=()
if [ -n "${https_proxy:-}" ]; then
	# apk's repositories are plain HTTP; HTTPS also works through a proxy
	# that carries only HTTPS, with the host's CA bundle for it.
	proxy=(-e "https_proxy=$https_proxy" -v "$ca:/host-ca.crt:ro")
fi
docker run --rm --init --network host "${proxy[@]}" -v "$WORK/bin:/opt/cb:ro" "$IMAGE" sh -ec '
	if [ -e /host-ca.crt ]; then
		cp /host-ca.crt /etc/ssl/certs/ca-certificates.crt
		sed -i "s#http://#https://#" /etc/apk/repositories
	fi
	exec /opt/cb/alpine-inside.sh'
