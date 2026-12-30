# Changelog

What changed in `catboat-agent`, newest first. Pre-releases before 1.0.0 (`-alpha.N`, `-beta.N`, `-rc.N`) were for Packet Boats' own testing and were not published. From 1.1 on, test versions such as 1.1.0-alpha.1 are published as pre-releases.

## Unreleased

### Fixed

- An entry on which the engine fails no longer keeps the Host's other entries from a change to their devices. The Agent stopped at the first entry that failed, so a device that was revoked kept its access on the entries after it, whatever protocol they use. Now every other entry gets its devices, and the answer to the control plane names each entry that failed. After an engine restart, an entry that failed has the devices it had before, without those that were taken off.
- What the Agent decides by itself, such as ending a device's access when it expires or its quota runs out, is applied again every 30 seconds until the engine takes it. When the engine failed just then, the device went on until something else changed.

## 1.1.0-beta.2

The third test version of 1.1, published as a pre-release. It replaces 1.1.0-beta.1, which was tagged but never published. `catboat-server` 1.1.0-beta.2 offers it to each Host (`catboatctl hosts upgrade`), and works with Hosts still on 1.1.0-alpha.2. A Host that goes back to an earlier control plane keeps it and its routes and usage go on, while the control plane reports `agent_newer` until `catboatctl hosts rollback-agent` puts back the Agent it ships.

### Fixed

- After a routine key rotation, a device's old key works on each of the device's entries at a Host until the grace ends, 24 hours at most. When its credentials there differ, as on Hysteria2 and VLESS entries or on Shadowsocks 2022 and Hysteria2 ones, the old key stopped at once on all but one entry, and the device's open connections were closed on all of them, again with each user set the control plane sent during the grace. Shared listeners were not affected. After the update, an old key that stopped too early works again for the rest of its grace.
- A clock set back just as the Agent plans its next usage reading no longer delays that reading by the size of the step.

## 1.1.0-alpha.2

The second test version of 1.1, published as a pre-release. `catboat-server` 1.1.0-alpha.2 offers it to each Host (`catboatctl hosts upgrade`). A Host that goes back to a 1.1.0-alpha.1 or 1.0.x control plane keeps it and its routes and usage go on, while the control plane reports `agent_newer` until `catboatctl hosts rollback-agent` puts back the Agent it ships.

### Added

- The heartbeat says more about a Host's load, for alerts in the control plane: how long tasks waited for the CPU, memory and I/O (`psi_cpu_some_avg10`, `psi_memory_some_avg10`, `psi_io_some_avg10`, from `/proc/pressure`), the connections the kernel tracks and its limit (`conntrack_count`, `conntrack_max`), and the engine's open files and sockets and its limit (`engine_open_fds`, `engine_fd_limit`). They are read from `/proc`, without external commands, and what can't be read is left out, never 0: the kernel may have no pressure information (Rocky Linux and AlmaLinux 9 have it turned off unless the kernel starts with `psi=1`), `nf_conntrack` may not be loaded, and the engine may not be running. Capability `host_load`.

### Changed

- The commands the Agent suggests name it by its full path, `/usr/local/bin/catboat-agent`: `uninstall` when its Host was removed, `enroll` when it isn't enrolled or the engine's system user is missing. A root shell from `sudo -i` on Rocky Linux and AlmaLinux has no `/usr/local/bin` in its PATH, so the short name wasn't found there.
- A systemd service that was taken over can't start while Catboat listens on one of the ports it held. Something else on the server, such as the job that renews the old server's certificate, could restart it by name, and it could then win its ports back when the engine restarted. The Agent keeps it from starting with a drop-in in `/run/systemd/system/<unit>.d`, and removes that once Catboat has left the ports, when the Host is removed from Catboat, and on `catboat-agent uninstall`. Services taken over with 1.1.0-alpha.1 aren't covered: make sure nothing restarts them.
- The audit event `host.unit.takeover` says whether the service is kept from starting (`kept_stopped`).

### Fixed

- A rollback that comes after a deployment passed verification, but before its commit, starts the service again that the deployment took over. Only last-known-good came back before, and the service stayed stopped and disabled. A second `host.unit.takeover` event records it, with the reason `rolled_back`.

## 1.1.0-alpha.1

The first test version of 1.1, published as a pre-release. `catboat-server` 1.1.0-alpha.1 offers it to each Host (`catboatctl hosts upgrade`). A Host that goes back to a 1.0.x control plane keeps it and its routes and usage go on, while the control plane reports `agent_newer` until `catboatctl hosts rollback-agent` puts back the Agent it ships.

### Added

- Shared listeners: several routes can share one entry listener, and the login picks the route. The control plane sends a listener's routes (`ManagedInbound.listener_routes`) and each device's credential per route (`ListenerUser`, in `ManagedUser`, `PreviousKey` and `CredentialChange`); the Agent adds a user per device and route, named `<device>@<route>`, with the route's tag, and meters, limits and closes per route as before. Each route has a grace of its own for the previous credential (`ListenerUser.until`). Needs Chantey 1.14.10-chantey.2. Capability `listener_routing`.
- Single-key Shadowsocks 2022 listeners (`ManagedInbound.single_key`), for clients that know one key: one device on one route, with no previous key. Capability `ss2022_single_key`.
- Take-over of a systemd service holding ports a deployment needs (`PrepareDeployment.take_over_unit`): the Agent stops and disables it before starting the engine, and starts it again unless the deployment is verified or committed within 60 seconds. Audited as `host.unit.takeover`. Capability `unit_takeover`.
- `port_in_use` names the process, PID and systemd service holding each port, and `catboat-agent diagnose` names the service. A port probe (`ProbeConfig.ports`, capability `port_probes`) tells the control plane before planning whether a port is free and who holds it.
- UDP through SOCKS5 Nodes: the Host that dials a Node checks whether it relays UDP and reports `udp_relay` with the address UDP leaves from, which can differ from TCP's (`NodeProbe.udp_echo_address`, `udp_token`). The end-to-end UDP check of a route can expect that address (`PathProbe.expect_udp_egress_address`). Capability `node_udp`.

### Changed

- The port check before a switch covers UDP for Shadowsocks and direct inbounds that listen on both, and keeps TCP and UDP apart, so a TCP and a UDP listener can share a port number.
- CI and the distribution tests run against Chantey 1.14.10-chantey.3; the distribution tests also take over a real systemd service.
- A SOCKS5 Node is probed from the Host's pinned source address when one is set, as the engine dials it and as an HTTP proxy Node already was.
- Ubuntu 26.04 LTS is tested: `test/distros/run.sh`, and so the `distros` workflow, boots it with its own systemd (259) and runs the engine driver tests and the install steps there, as on the other tested systems. The Agent needed no change. On a machine that still mounts cgroup v1, `run.sh` now gives the distributions cgroup v2, which systemd 258 and later need to boot.

### Fixed

- When a Host has been offline past the tenant's limit and refuses new connections, the connections that are open stay open with Chantey 1.14.10-chantey.2 too. The Agent used to remove the Host's devices from the engine, and this engine closes a removed user's connections. The Agent now keeps them with a route tag (`catboat-hold`) that no rule names, so the engine refuses only what they open, new streams in an open Hysteria2 or multiplexed session included, and counts what the open connections still use. With an older engine it removes them as before.
- A device's old key ends for good when its grace does. A client whose multiplexed session was open when the key changed could go on opening connections in it with the old key, because the engine user it had logged in as lived on with the new key. An engine user now keeps its key for life: the new key is a user of its own, and the user with the old key goes when the grace ends, with its connections and sessions. A key that changes without a grace ends the same way at once, and Hysteria2 clients are no longer disconnected when their key changes with a grace.
- Usage is read every 10 seconds again after a Host's clock is set back, such as by NTP. Until the clock had caught up with where it was, or the next midnight, the Agent read a device's counters only when it blocked or removed the device, so usage reached the control plane late. Limits it already had were still enforced.
- A device removed from a route and added again within two seconds keeps the connections it opens after it is back. The Agent closes a removed device's connections twice, the second time for those that were still logging in, and the second pass closed the new ones too.
- The bytes a route's end-to-end check moved are counted right when it reads and writes at the same time. Now and then a few were missed in the probe traffic.

## 1.0.2

It has the same code as 1.0.1. Catboat 1.0.2 ships it with Chantey 1.14.10-chantey.1.1, the engine CI now tests it with, which fixes a security problem in routes that carry UDP: the engine applied a route's rules only to the first destination of a UDP session, so a subscriber could reach private addresses of the exit Host's network and refused UDP ports in the same session.

## 1.0.1

### Fixed

- When a Host is removed from Catboat, the Agent no longer logs the error "could not stop and disable the Agent's unit; do it by hand" while systemd stops and disables the unit as asked. Stopping the unit also ended the `systemctl` command the Agent had run, and the Agent took that for a failure. It now disables the unit, then asks systemd to stop it, and logs that at INFO. A real failure is still an error, with systemctl's exit status and the command to run by hand.

## 1.0.0

The first public release of `catboat-agent`. It has the same code as 1.0.0-rc.1: nothing has changed since. Catboat 1.0.0 ships it with Chantey 1.14.10-chantey.1, the engine CI tests it with.

The Agent runs on each Host. It enrolls with a one-time token and a pinned CA fingerprint, keeps an outbound mTLS gRPC stream to the control plane, installs the engine, Chantey, from a signed manifest, and applies configurations with an atomic switch and last-known-good rollback. It adds subscriber users to the engine, probes external Nodes and routes from the Host that dials them, times round trips for the latency Route Studio shows, and checks the routes through its Host while they run. It's built for Linux on amd64 and arm64, and runs under systemd, or under OpenRC on Alpine Linux, which is best effort. The Agent protocol (`agent.proto`) has been frozen since 1.0.0-alpha.1: it only gains new messages, fields and oneof branches, and no field is renumbered or removed.

## 1.0.0-rc.1

CI now tests the Agent with Chantey 1.14.10-chantey.1, the engine Catboat 1.0.0-rc.1 ships, in the unit tests and on every supported distribution.

### Changed

- `agent.proto`'s header says the protocol is frozen since 1.0.0-alpha.1: it only gains new messages, fields and oneof branches, and no field is renumbered or removed. Only comments changed; the protocol is the same.

### Fixed

- When the engine serves another certificate than the Host holds, the error says to restart the engine or redeploy the Host so it serves the one the Host holds. It no longer mentions 1.0.0-alpha.1 Agents.

## 1.0.0-beta.1

### Added

- `CATBOAT_AGENT_SOURCE_ADDRESS`, set in `/etc/catboat/agent.env` (systemd) or `/etc/conf.d/catboat-agent` (OpenRC), pins the address the Agent and the engine connect from and listen on, for Hosts with more than one address, as `--source-address` does. The Agent refuses to start if it isn't one of the Host's own addresses; behind NAT, leave it unset.
- External HTTP proxy nodes: a CONNECT probe with Basic authentication that says in words why a proxy failed, and the `http_connect` hop check. The Agent offers `http_nodes`, so the control plane sends these only to Agents that run them.
- Certificate and key files that the control plane no longer names for the Host are removed when it asks. A file that a configuration the Agent may still run names, or one made or installed in the last 10 minutes, is kept, and only directories named by a certificate ID are touched. Each removal is in the local audit as `certificate.remove`.
- `agent.proto` gains, as the freeze allows, a new oneof branch and fields only: the `RemoveCertificates` controller message (answered with `ServedCertificates`), the `http` Node probe kind, and the `http_connect` hop check with `HopCheck.connect_target`.

### Changed

- Built with grpc 1.86.0, golang.org/x/net 0.65.0 and golang.org/x/crypto 0.61.0, which fix the HTTP/2 and IDNA advisories of the versions before, and with quic-go 0.59.1.

### Fixed

- A renewed CA certificate is now served without a restart. Each certificate's directory is now 0750 with the engine's group, so the engine, running as its own user, can watch it and reload a new chain in place; at 0710 it couldn't, and went on presenting the old certificate until it ended. Directories made by an earlier Agent are corrected when the Agent or the engine starts; an engine started before then reloads from its next start.
- After installing a certificate, the Agent checks within 10 seconds, by a TLS handshake from the Host (a QUIC one for Hysteria2), that every entry using it presents the new serial, and checks again for every certificate when it connects. An entry that presents another is named on the certificate's item of `ServedCertificates`, which the control plane records and alerts on (`certificate.serial_mismatch`). The Agent doesn't restart the engine for it; the alert says to restart the engine or redeploy the Host.
- Hosts upgraded from 1.0.0-alpha.1: restart the engine once (or redeploy) so it can see renewed certificates. Upgrading the Host without `--agent-only` does this, as it moves the engine to 1.14.9-chantey.2.
- The probe bytes of end-to-end check rounds the Agent couldn't send, while it wasn't connected, are no longer lost: they're added to the check's next result that is sent, so the control plane counts them once. They're kept in memory, so the bytes of rounds not sent before the Agent restarts are still lost. `RouteCheckResult.probe_bytes` says so.

## 1.0.0-alpha.1

The first pre-release, for internal testing only. The Agent protocol (`agent.proto`) is frozen from this release.
