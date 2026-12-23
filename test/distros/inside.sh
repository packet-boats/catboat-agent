#!/bin/sh
# Copyright 2026 Packet Boats
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside a booted distribution; see run.sh.
set -eu
cd /opt/cb
systemctl --version | head -1
. /etc/os-release && echo "$PRETTY_NAME"

step() { echo "--- $*"; }

step "the engine as a unit, as root"
CATBOAT_TEST_SINGBOX=/opt/cb/chantey ./singbox.test -test.count=1 -test.v \
	-test.run 'TestDriverEngineUnit|TestDriverEngineOutlivesAgent'

step "a take-over of a service holding a port"
CATBOAT_TEST_SINGBOX=/opt/cb/chantey CATBOAT_TEST_TAKEOVER_UNIT=1 ./singbox.test -test.count=1 -test.v \
	-test.run 'TestTakeoverSystemd'

step "enroll creates the engine user"
if id chantey 2>/dev/null; then echo "chantey exists before enroll"; exit 1; fi
./catboat-agent enroll --state-dir /var/lib/cb-enroll --server 127.0.0.1:1 --token x \
	--ca-sha256 0000000000000000000000000000000000000000000000000000000000000000 2>&1 |
	grep "created the engine's system user"
id chantey

step "the engine as a unit, as chantey"
CATBOAT_TEST_SINGBOX=/opt/cb/chantey CATBOAT_TEST_ENGINE_USER=chantey ./singbox.test \
	-test.count=1 -test.v -test.run 'TestDriverEngineUnit'

step "the Agent's unit"
install -m 755 catboat-agent /usr/local/bin/
install -m 644 catboat-agent.service /etc/systemd/system/
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/catboat-agent.service
echo PASS
