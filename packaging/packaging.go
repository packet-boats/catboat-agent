// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

// Package packaging holds the service files that install the Agent on a
// Host: the systemd unit, and the OpenRC service and its log rotation for
// systems without systemd, such as Alpine Linux. The control plane's install
// script writes these same files.
package packaging

import _ "embed"

// SystemdUnit is installed as /etc/systemd/system/catboat-agent.service.
//
//go:embed systemd/catboat-agent.service
var SystemdUnit string

// OpenRCService is installed as /etc/init.d/catboat-agent, mode 0755.
//
//go:embed openrc/catboat-agent
var OpenRCService string

// OpenRCLogrotate is installed as /etc/logrotate.d/catboat-agent.
//
//go:embed openrc/catboat-agent.logrotate
var OpenRCLogrotate string
