#!/usr/bin/env bash
# Copyright 2026 Packet Boats
# SPDX-License-Identifier: Apache-2.0
#
# Runs the engine driver tests and the install steps of the README on several
# Linux distributions, each booted with its own systemd in a container.
#
#   sudo CHANTEY=/path/to/chantey test/distros/run.sh [distro ...]
#
# Needs root, docker (to fetch the images) and systemd-nspawn. Distros are
# named by their image, e.g. debian:12 or almalinux:9; with none given, all
# of DISTROS run. WORK (default /tmp/catboat-distros) keeps the prepared root
# file systems between runs.
set -euo pipefail

DISTROS=${DISTROS:-"debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 almalinux:9 almalinux:10 almalinux:8"}
WORK=${WORK:-/tmp/catboat-distros}
CHANTEY=${CHANTEY:?set CHANTEY to a Chantey binary}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
[ $# -gt 0 ] && DISTROS="$*"

# systemd 258 and later (Ubuntu 26.04 has 259) refuse to boot with cgroup v1.
# On a host that still mounts it, as some container sandboxes do, give the
# machines cgroup v2. GitHub's runners use cgroup v2, where this changes nothing.
[ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ] || export SYSTEMD_NSPAWN_UNIFIED_HIERARCHY=1

mkdir -p "$WORK/bin"
echo "building the Agent and the driver tests"
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/bin/catboat-agent" ./cmd/catboat-agent &&
	CGO_ENABLED=0 go test -c -o "$WORK/bin/singbox.test" ./internal/engine/singbox)
cp "$CHANTEY" "$WORK/bin/chantey"
cp "$ROOT/packaging/systemd/catboat-agent.service" "$WORK/bin/"
cp "$(dirname "$0")/inside.sh" "$WORK/bin/"

# prepare <image> <dir>: the image's files plus systemd and the user tools,
# installed in a container on the host's network so that a proxy in
# https_proxy works.
prepare() {
	local image=$1 dir=$2
	[ -e "$dir/.prepared" ] && return 0
	rm -rf "$dir" && mkdir -p "$dir" || return 1
	local ca=/etc/ssl/certs/ca-certificates.crt
	[ -e "$ca" ] || ca=/etc/pki/tls/certs/ca-bundle.crt
	local script
	case "$image" in
	debian:* | ubuntu:*)
		# The images list plain-HTTP mirrors; HTTPS also works through a
		# proxy that carries only HTTPS.
		script='find /etc/apt -name "*.list" -o -name "*.sources" | xargs -r sed -i "s#http://#https://#g"
			o="-o Acquire::https::CAInfo=/host-ca.crt"
			export DEBIAN_FRONTEND=noninteractive
			apt-get -q $o update && apt-get -q -y $o install --no-install-recommends \
				systemd systemd-sysv dbus passwd procps ca-certificates'
		;;
	almalinux:* | rockylinux:*)
		script='dnf -q -y --setopt=sslcacert=/host-ca.crt --setopt=install_weak_deps=False \
			install systemd shadow-utils procps-ng'
		;;
	*)
		echo "no recipe for $image" >&2
		return 1
		;;
	esac
	local c=cb-prepare-${image//[:.]/-}
	docker rm -f "$c" >/dev/null 2>&1 || true
	# Called from an if, so errexit is off here: check every step.
	docker run --name "$c" --network host -e https_proxy="${https_proxy:-}" \
		-v "$ca:/host-ca.crt:ro" "$image" sh -ec "$script" || return 1
	docker export "$c" | tar -x -C "$dir" || return 1
	docker rm -f "$c" >/dev/null
	[ -x "$dir/lib/systemd/systemd" ] || [ -x "$dir/usr/lib/systemd/systemd" ] || return 1
	rm -f "$dir/etc/resolv.conf" && cp -L /etc/resolv.conf "$dir/etc/resolv.conf"
	touch "$dir/.prepared"
}

declare -A RESULT
for image in $DISTROS; do
	name=${image//[:.]/-}
	dir=$WORK/rootfs/$name
	echo "== $image"
	if ! prepare "$image" "$dir" >"$WORK/$name.prepare.log" 2>&1; then
		RESULT[$image]="could not prepare (see $WORK/$name.prepare.log)"
		continue
	fi
	rm -rf "$dir/opt/cb" && mkdir -p "$dir/opt/cb" && cp "$WORK"/bin/* "$dir/opt/cb/"
	# A fresh copy of the prepared tree for every run, so runs do not see
	# each other's users and state.
	run=$WORK/run/$name
	rm -rf "$run" && mkdir -p "$WORK/run" && cp -a "$dir" "$run"
	systemd-nspawn --quiet --keep-unit --register=no -D "$run" -M "cb-$name" -b \
		--console=passive systemd.firstboot=off >"$WORK/$name.boot.log" 2>&1 &
	nspawn=$!
	pid=
	for _ in $(seq 1 60); do
		pid=$(pgrep -P "$nspawn" | head -1 || true)
		if [ -n "$pid" ] && nsenter -t "$pid" -a systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; then
			break
		fi
		sleep 1
	done
	if [ -z "$pid" ]; then
		RESULT[$image]="did not boot (see $WORK/$name.boot.log)"
	elif nsenter -t "$pid" -a /bin/sh /opt/cb/inside.sh >"$WORK/$name.log" 2>&1; then
		RESULT[$image]="passed ($(grep -m1 '^systemd ' "$WORK/$name.log" || echo 'systemd ?'))"
	else
		RESULT[$image]="FAILED (see $WORK/$name.log)"
	fi
	# Killing the container's init ends it; nspawn then exits.
	[ -n "$pid" ] && kill -KILL "$pid" 2>/dev/null || true
	for _ in $(seq 1 10); do
		kill -0 "$nspawn" 2>/dev/null || break
		sleep 1
	done
	pkill -KILL -P "$nspawn" 2>/dev/null || true
	kill -KILL "$nspawn" 2>/dev/null || true
	wait "$nspawn" 2>/dev/null || true
done

echo
fail=0
for image in $DISTROS; do
	printf '%-14s %s\n' "$image" "${RESULT[$image]}"
	case "${RESULT[$image]}" in passed*) ;; *) fail=1 ;; esac
done
exit $fail
