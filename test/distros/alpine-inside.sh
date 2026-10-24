#!/bin/sh
# Copyright 2026 Packet Boats
# SPDX-License-Identifier: Apache-2.0
#
# Runs inside an Alpine container; see alpine.sh.
set -eu
cd /opt/cb
echo "Alpine Linux $(cat /etc/alpine-release)"

step() { echo "--- $*"; }

step "OpenRC"
apk add -q openrc
openrc --version
mkdir -p /run/openrc && touch /run/openrc/softlevel

step "the engine as a child process, as root"
CATBOAT_TEST_SINGBOX=/opt/cb/chantey ./singbox.test -test.count=1 -test.v \
	-test.run 'TestDriverEngineOutlivesAgent|TestDriverInvalidConfigKeepsRunning|TestDriverActivateFailureRestoresLKG|TestDriverRollbackAfterActivate'

step "enroll says Alpine is best effort and creates the engine user with adduser"
if id chantey 2>/dev/null; then echo "chantey exists before enroll"; exit 1; fi
./catboat-agent enroll --state-dir /var/lib/cb-enroll --server 127.0.0.1:1 --token x \
	--ca-sha256 0000000000000000000000000000000000000000000000000000000000000000 >/tmp/enroll.out 2>&1 || true
cat /tmp/enroll.out
grep -q "Alpine Linux is supported as best effort" /tmp/enroll.out
grep -q "created the engine's system user" /tmp/enroll.out
id chantey

step "the engine as a child process, as chantey"
CATBOAT_TEST_SINGBOX=/opt/cb/chantey CATBOAT_TEST_ENGINE_USER=chantey ./singbox.test \
	-test.count=1 -test.v -test.run 'TestDriverChildAsUser'

step "the Agent's OpenRC service"
install -m 755 catboat-agent /usr/local/bin/
install -m 755 catboat-agent.openrc /etc/init.d/catboat-agent
rc-service catboat-agent describe
rc-service catboat-agent start
# Not enrolled, so the Agent exits and supervise-daemon starts it again:
# its log shows it ran under the service.
for _ in $(seq 1 20); do
	grep -q "agent stopped" /var/log/catboat-agent.log 2>/dev/null && break
	sleep 0.5
done
grep -m1 "agent stopped" /var/log/catboat-agent.log
rc-service catboat-agent stop

step "log rotation"
apk add -q logrotate
install -m 644 catboat-agent.logrotate /etc/logrotate.d/catboat-agent
logrotate -f /etc/logrotate.d/catboat-agent
ls -l /var/log/catboat-agent.log*
[ -s /var/log/catboat-agent.log.1 ] && [ ! -s /var/log/catboat-agent.log ]
echo PASS
