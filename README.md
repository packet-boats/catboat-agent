# catboat-agent

The Catboat Host Agent. It enrolls with a one-time token and a pinned CA
fingerprint, keeps an outbound mTLS gRPC stream to the control plane, installs
the engine, [Chantey](https://github.com/packet-boats/chantey) (sing-box with
Packet Boats' patches), from a signed manifest, and applies configurations
with an atomic switch and last-known-good rollback. It adds subscriber users
to the engine's `managed` inbounds over the local SSM API, each with the
credential its inbound's protocol takes, and probes external Nodes and routes
from the Host that dials them, and its own Host's UDP and IPv6 reach for
routes that leave from it. It also times round trips to the tenant's other
Hosts and to external Nodes, for the latency Route Studio shows, answers
the other Hosts' checks, and checks the routes through its Host while they
run.

Licensed under Apache-2.0; see `LICENSE` and `NOTICE`. Contributions need a
DCO sign-off (`git commit -s`), which CI checks on every pull request; see
the `packet-boats/.github` repository for the contribution guide.
`THIRD_PARTY_NOTICES` lists the open-source modules built into the binary,
with their licenses; CI fails when it is out of date, or when a module is
under the GPL, LGPL or AGPL.

## Build

The trusted manifest keys are built in; there is no flag to add one at run time.

```sh
go build -ldflags "-X main.version=0.1.0 -X main.trustedManifestKeys=<base64 Ed25519 key>[,<key>]" ./cmd/catboat-agent
```

Release archives, the same bytes on every build of the same commit, version
and keys:

```sh
release/build.sh -v 1.0.0-alpha.1 -k <key>,<key> -o dist
```

It writes `catboat-agent-<version>-linux-{amd64,arm64}.tar.gz`, each with the
binary, `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES` and `packaging/`, and their
`SHA256SUMS`. It uses the Go
toolchain named in `go.mod`, no cgo, `-trimpath` and no VCS stamp, symbol
table or build ID, and packs with GNU tar (sorted names, owner 0, fixed
modes, every time set to `SOURCE_DATE_EPOCH`, by default the commit time) and
`gzip -n`. Catboat releases ship the Agent built this way with Packet Boats'
two manifest keys, a signing key and an offline backup, both trusted.

### Signed manifests and revoked builds

The Agent installs an engine only from a manifest signed by one of its
trusted keys, and only an archive whose SHA-256 the manifest lists. A manifest may also list revoked builds (`revoked`: component,
version, the archives' SHA-256 and a reason). The Agent saves every revoked
build it sees in `revoked.json` in its state directory and from then on
refuses to install it, whichever manifest offers it and under any version
(`build_revoked`); a manifest that offers a build it also revokes is refused
(`manifest_invalid`). An engine that is already running is not stopped, and
older manifests stay valid, so rolling back to the last good version and
installing an older one still work for any build that is not revoked. The
Agent upgrades itself under the same rules, from a manifest of its own
releases (`catboat-agent` as its engine).

## Use

```sh
catboat-agent enroll --server cp.example.com:8444 --ca-sha256 <fingerprint> --token cbe_...
catboat-agent run
```

`catboatctl hosts token --name <host>` prints a one-line install to paste as
root on the new Host. It downloads the Agent from the control plane after
checking the control plane's CA against a SHA-256 that the command carries,
installs it with the service files below (the systemd unit, or on Alpine the
OpenRC service and log rotation), enrolls the Host and starts the service.
It needs `curl` (on Alpine, `apk add curl` first). `catboatctl` also prints
the exact `enroll` command, for installing the Agent by hand as below.

State lives in
`/var/lib/catboat-agent` (`--state-dir`): the key and certificate, the pinned CA,
installed engines, `releases/` with the `current` and `lkg` links,
`certificates/` with the keys and certificates of the engine's TLS inbounds,
and `agent/` with the Agent's own releases (see [Upgrades](#upgrades)).
Those keys are made on the Host and never leave it; only the Agent and the
engine's user can read them.

## Run as a service

```sh
install -m 755 catboat-agent /usr/local/bin/
catboat-agent enroll ...
install -m 644 packaging/systemd/catboat-agent.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now catboat-agent
```

Under systemd the Agent starts the engine as a unit of its own,
`chantey@<first 8 hex digits of the Host ID>.service`, as the `chantey` user
with only `CAP_NET_BIND_SERVICE` and a read-only system. The engine outlives
the Agent: `systemctl restart catboat-agent` keeps every connection, and the new
Agent process takes over the running engine with its counters. Stopping the
engine unit stops the Host from serving until the Agent starts it again.
`catboat-agent enroll`, run as root, creates the `chantey` system user if it
does not exist (the Agent's unit keeps `/etc` read-only, so the service
cannot). If the user is still missing when the Agent starts the engine, it
runs as root, in the same sandbox, with a warning in the Agent's log.
`--engine-systemd no` runs the engine as a child process instead, also as the
`chantey` user, which outlives an Agent that exits but not a stop of the
Agent's unit.

### Under OpenRC (Alpine)

```sh
install -m 755 catboat-agent /usr/local/bin/
catboat-agent enroll ...
install -m 755 packaging/openrc/catboat-agent /etc/init.d/
install -m 644 packaging/openrc/catboat-agent.logrotate /etc/logrotate.d/catboat-agent
apk add logrotate
rc-update add catboat-agent default && rc-service catboat-agent start
```

Without systemd the Agent runs the engine as a child process in a process group
of its own, as the `chantey` user (enroll creates it with BusyBox's `adduser`)
with only `CAP_NET_BIND_SERVICE` and no way to gain other privileges, not even
through a setuid program, as in the engine unit, but without the unit's
read-only system. OpenRC leaves the engine running when it stops the Agent, so
`rc-service catboat-agent restart` keeps every connection and the next Agent
process takes the engine over, as under systemd. Keep `rc_cgroup_cleanup` off
in `/etc/rc.conf`, the default, or stopping the Agent stops the engine too. The
Agent logs to `/var/log/catboat-agent.log`, and the logrotate file rotates
it and the engine's log weekly; under systemd, journald keeps the Agent's.
On a system without systemd, `enroll` says that it is best effort on Alpine
and not supported elsewhere. The Agent reports the distribution, the init
system and how it runs the engine with the Host's other facts. Each heartbeat
also says how busy the Host is, for the console's System card: CPU busy and
stolen time since the last heartbeat, the one-minute load, memory and swap,
the file system that holds the Agent's state, uptime and the engine's
resident memory, all read from `/proc` and `statfs`. A figure it can't read
is left out rather than sent as zero.

## Upgrades

The control plane upgrades the Agent one Host at a time, to the Agent
release it ships (`catboatctl hosts upgrade <host>`, or **Upgrade agent** on
the Host's page in Catboat Console). The engine keeps running throughout,
and so does every connection.

1. **Check.** The release is checked as an engine is: a manifest signed by a
   trusted key, a build that is not revoked, and an archive with the SHA-256
   the manifest pins. The Agent refuses a version that is not newer than its
   own (an older one only comes back by a rollback) or that is newer than the
   control plane, and one it has no room for (128 MiB free in the state
   directory). The new binary must run and print its version.
2. **Stage.** Releases live in `agent/` in the state directory, one directory
   per version, with the links `current` and `previous`. The binary the
   service starts, `/usr/local/bin/catboat-agent`, stays the one installed:
   the unit keeps `/usr` read-only, and SELinux lets systemd start programs
   there but not in the state directory. Before its first upgrade it copies
   itself into `agent/`, so that it can be switched back to, and when it
   starts later it hands over to the current release. When it is newer than
   the current release, it was installed by hand again and becomes the
   current release. With SELinux on, the Agent gives each release the type of
   programs before it runs it, as it does for the engine.
3. **Trial run.** The Agent switches the links and replaces itself with the
   new release in the same process, so systemd and OpenRC see no restart. The
   new release runs on probation, five minutes unless the control plane asks
   for another time: it takes over the engine, checks that the engine and its
   user APIs answer, reconnects and reports. The control plane checks its
   heartbeat and confirms it; the Agent then keeps the new release and the one
   before it and deletes older ones.
4. **Rollback.** The Agent switches the links back and runs the previous
   release again when probation ends without a confirmation, when the engine
   does not answer within a minute, or when the new release stops more than
   three times. The previous release reports why (`probation_failed`). Later,
   the control plane can ask for the release kept on the Host
   (`catboatctl hosts rollback-agent <host>`), unless it was revoked since.

`agent/upgrade.json` records the last upgrade or rollback. An upgrade that
is refused changes nothing; its reason is one of the codes listed in the
protocol's `AgentUpgradeEvent`.

## Remove the Agent

Remove the Host in Catboat first: **Remove host** on its page in the
console, or `catboatctl hosts remove <host>`. Catboat refuses while a route
still uses the Host or it is the last Host that dials an external Node. If
the Agent is connected, Catboat asks it to stop the engine, report the usage
it still holds, and delete what Catboat put on the Host: everything in the
state directory, which is the engines, configurations, certificates and
keys, queues, and the Agent's own key and enrollment. The Agent then
disables its service and stops; one started some other way, such as by
hand, just stops. If it is offline, it does the same when it
next connects and Catboat refuses it as removed; the usage it held is then
lost. The Agent leaves the file `decommissioned` in the state directory and
does not start again.

Then remove the Agent itself, as root:

```sh
catboat-agent uninstall
```

It stops and disables the service, stops the engine if it still runs, and
removes the state directory, the service files, the log under OpenRC, the
`chantey` user it created, and `/usr/local/bin/catboat-agent`. On a Host that
is still in Catboat it refuses; `--force` removes the Agent anyway, and
Catboat sees the Host offline until it is removed there too.

## Supported systems

Linux on amd64 and arm64 with systemd. Debian 12 and 13, Ubuntu 22.04, 24.04
and 26.04, and AlmaLinux 8, 9 and 10 (the same releases as RHEL and Rocky
Linux) are tested: `test/distros/run.sh` boots each one with its own systemd
in a container and runs the driver tests and the install steps above. CI also
builds for arm64 and runs the unit tests there under emulation. A systemd
that does not know some of the engine unit's sandbox settings, such as 239
on RHEL 8, runs the unit without them, and the Agent logs which; before
systemd 236 the engine runs as a child process. With SELinux on, the Agent
gives the engine binary the type of programs, `bin_t`, before each start,
since systemd does not run a program labelled as state; the engine then runs
as `unconfined_service_t`, like other services without a policy of their
own. Other distributions with systemd should work but are not tested. Chantey
is a static build, so it needs no particular C library.

Alpine Linux is best effort for now, on amd64 and arm64: it is not tested
for each release, and `test/distros/alpine.sh` runs the driver tests and the
OpenRC install steps above in an Alpine container as a smoke test. Running
the engine as an OpenRC service of its own, with the same limits as the
engine unit, and testing Alpine for every release are planned.

## Latency checks

The control plane tells the Agent which port to answer latency checks on
(19100 unless the control plane is set otherwise) and which addresses may
check: those of the tenant's other Hosts. The Agent listens on that port,
TCP and UDP, on the source address when one is set and on every address
otherwise. It closes each TCP connection as soon as it is accepted, so the
other Host times only the handshake, and sends back each UDP check from an
allowed address unchanged, never longer, so it can't amplify traffic.
Anything else is ignored. Allow the port, TCP and UDP, between your Hosts in
any firewall in front of them; nothing else needs it.

Every five minutes the control plane asks each Agent to time 10 TCP
handshakes to every other Host and to send 20 UDP checks, and every 30
minutes to time 3 TCP handshakes to every external Node: to a SOCKS5 Node
each with the SOCKS5 greeting, to an HTTP proxy Node the handshake alone.
Only the Host that dials a SOCKS5 Node is given its username and password,
and adds the authentication; the others offer no authentication, and the
Node's refusal still times the greeting. An HTTP proxy Node is sent nothing
on these connections, no credentials either. No CONNECT is sent to a Node.

## External Node probes

When a Node is added, or probed again, each Host that may dial it probes it,
the way the engine dials it, and records:

- `tcp_connect`: the proxy carries a TCP connection. For an HTTP proxy, the
  port accepts TCP from the source address, when one is set, and the proxy
  answers `CONNECT` to the control plane's echo endpoint with an HTTP/1.x
  status other than 407.
- `auth`: the proxy accepts the username and password (SOCKS5 sign-in, or
  Basic authentication with `Proxy-Authorization`) and relays: the echo
  endpoint answers through it.
- `egress_address` and `fixed_egress`: the address the echo endpoint sees,
  and whether a second fetch sees the same one.
- `udp_relay`: whether the proxy carries UDP. For a SOCKS5 Node the Host asks
  for a UDP association and sends one small datagram through it to the
  control plane's UDP echo, twice; the value is the address the echo saw,
  which can differ from `egress_address`. It's false when the proxy refuses
  `UDP ASSOCIATE` or nothing comes back, such as when it names a private
  relay address, and stays unknown when the echo doesn't answer the Host
  directly either. Always false for an HTTP proxy, which carries TCP only.

A failure says why in words, never with the password: for an HTTP proxy,
`the proxy rejected the username or password (407 Proxy Authentication
Required)`, `the proxy needs a username and password (407)` when none was
given, `the proxy refused CONNECT to <echo host>:<port>: 403 Forbidden` for
any other status (followed, when the echo endpoint's port isn't 443, by
`Many proxies only allow CONNECT to port 443: allow port <port> on the
proxy, or serve the control plane's echo endpoint on port 443`), `no answer to CONNECT within 10 s`, or `this doesn't look
like an HTTP proxy` (with `this looks like a SOCKS5 proxy` when it answers
the SOCKS5 greeting instead). The probe uses the Go standard library's HTTP
reader; nothing is sent to anyone but the proxy and, through it, the echo
endpoint.

## Route checks

The control plane tells each Agent which checks to run for the routes
through its Host, and sends a new set when a route is published, removed or
has a Host or Node replaced:

- **Each segment**, from the Host before it, about every 30 seconds. A
  Trojan link gets a TLS handshake that checks the link certificate's pinned
  key, and a Hysteria2 link a QUIC handshake, with salamander obfuscation
  when the link uses it. A Shadowsocks 2022 or VLESS + REALITY link gets a
  TCP connection only, since a REALITY inbound hands handshakes it doesn't
  know to its target site. No link password is sent. An external SOCKS5
  Node gets the greeting and the sign-in from the Host that dials it, and no
  CONNECT. An external HTTP proxy Node gets one `CONNECT` to the control
  plane's echo endpoint with its credentials; the proxy must answer 2xx, and
  the Agent closes the tunnel without sending anything through it. Agents
  that list `http_nodes` run it; the control plane sends it to no other.
- **End to end**, from the entry Host, about every minute: an HTTP request
  through the route's probe inbound, which listens on 127.0.0.1 only, to the
  control plane's echo endpoint, which answers with the address the request
  came from. The Agent compares it with the route's exit address. When the
  request fails and the echo endpoint doesn't answer the Host directly
  either, the result is inconclusive rather than failed.
- **UDP end to end**, only for routes that carry UDP, about every 5
  minutes: one datagram through the route to the control plane's UDP echo,
  with a token the control plane issues. The address the echo saw is compared
  with the route's exit address, or with the address the exit Node sends UDP
  from when that is another one.

Each kind's first round starts at a random point of its interval, so Agents
that start together spread out. The Agent counts failures and successes in
a row and sends the results after each round. It keeps checking while the
control connection is down, and keeps the set of checks in the state
directory, readable by root only, so checking resumes after a restart; the
counts start again. The control plane decides from the results whether a
route is healthy, degraded, down or unknown, and sends the alerts. The Agent
never changes a route on its own. The checks' bytes through the route are
metered as probe traffic, never against a subscriber.

## Device sources

For leak detection, the Agent totals, for each device key and UTC hour, the
addresses its connections on the Host's entries came from: the connections
each opened, the bytes they moved and the minutes they carried traffic. It
records at most 64 addresses per key and hour. The current and the previous
hour are kept in `device-sources.json` in the state directory, readable by
root only, and changes go to the control plane every five minutes, within a
minute of a new address and when the hour ends, on their own stream. While the
control plane can't be reached they wait in the file, up to 50,000 records and
seven days. The Agent never looks the addresses up anywhere; the control plane
does that with its own IP databases.

## Previous keys

When the control plane rotates a device's key routinely, it sends the
device's old key along with the new one and the time the old key stops
working, so a client keeps working until it updates. In the engine each key
is a user of its own. The user with the old key stays as it is, open
connections included, and the Agent adds the new key as a second user named
after the device and the key (`<device>~<digest>`). It counts everything the
two carry as the same device: usage, budgets, the limit on source addresses
and the device sources. When the time comes, by the Host's own clock and
also while the control plane can't be reached, or as soon as the control
plane sends the device without it, the Agent removes the user with the old
key, which ends the connections and multiplexed sessions opened with it. A
key that changes without a grace ends the same way at once. A device that is
blocked or removed at the Host loses both keys.

## Shared listeners

Several routes can share one entry listener, such as the port an existing
proxy server used, so that clients keep their address and credentials when
the server moves to Catboat. The login picks the route: on a shared listener
each device is an engine user per route it may use there, named
`<device>@<route>`, with its credential for that route, and the Agent adds it
with the route's tag. Once it has logged in, the engine routes, reports and
closes its connections under that tag, so usage, budgets, the limit on source
addresses, previous keys and removals work per route as on a listener of the
route's own. When a device's key changes on several routes, each route keeps
its previous credential until its own time (`ListenerUser.until`). A user
whose route is not on the listener is left out. A
single-key Shadowsocks 2022 listener, for clients that know one key, holds
one device on one route and takes no previous key. Shared listeners need
Chantey 1.14.10-chantey.2 or later; Agents list `listener_routing` and
`ss2022_single_key`.

## Ports and take-over

Before a configuration is switched to, the Agent checks every address it
listens on, TCP and UDP apart, so a TCP and a UDP listener can share a port
number. A port held by another process fails the deployment with
`port_in_use`, naming the process, its PID and the systemd service it runs
in, read from `/proc`; `catboat-agent diagnose` names them too. Before a
listener is made or a deployment planned, the control plane can ask whether
a port is free (`port_probes`), and gets the same names back.

The operator can let a deployment take over that service instead
(`unit_takeover`). The Agent then checks that it is a system service holding
one of the ports, stops it, and disables it if it was enabled, before it
starts the engine. If the engine fails to start, verification fails, the
control plane rolls back before the commit, or the deployment is neither
verified nor committed within 60 seconds by the Host's clock, the Agent
restores last-known-good and starts the service again, enabling it again if
it was. The pending take-over is kept in `takeover.json` in the state
directory, so an Agent restart in between still finishes it. The outcome is
audited as `host.unit.takeover`. Services in containers, scopes or a user's
session can't be taken over, nor can Catboat's own.

A stopped service can be started again by something else on the server: the
job that renews the old server's certificate often restarts it by name. It
would then try to get its ports back whenever the engine restarts. So from
verification on, the Agent keeps the service from starting with a drop-in,
`/run/systemd/system/<unit>.d/90-catboat-kept-stopped.conf`, for as long as
the running release or last-known-good listens on one of the ports it held.
`systemctl start` then fails with "Assertion failed", and `systemctl status`
names the file. The Agent puts it back after a reboot and removes it once
Catboat has left the ports, when the Host is removed from Catboat, and on
`catboat-agent uninstall`. To use the service on other ports meanwhile,
change them, delete the file and enable the service. The services kept
stopped are in `kept-stopped.json` in the state directory. Take-overs made
by Agents before 1.1.0-alpha.2 aren't covered.

## IPv6

The Agent tells the control plane the Host's stable global IPv6 address, the
one IPv6 entries listen on, IPv6 links leave from and other Hosts allow:
read from `/proc/net/if_inet6`, without link-local, unique local, temporary
(privacy), deprecated or tentative addresses, a statically configured one
first. It then fetches the control plane's echo endpoint over IPv6 from that
address, checks the endpoint saw the same address (something that rewrites
it, such as NPTv6, would break the next Host's allow list) and fetches a
64 KiB answer, which stalls where ICMPv6 Packet Too Big is filtered. Nothing
uses IPv6 until the operator turns it on for the Host in Catboat.

With a pinned source address, the latency responder listens on the stable
IPv6 address too, and checks to another Host's IPv6 address go out from
it. The limit on a device's source addresses counts IPv6 addresses by the
prefix length the control plane sends (/64 unless it says otherwise), so a
phone's privacy addresses count once. Entries the engine listens on for
both families see IPv4 clients as IPv4-mapped addresses; the Agent counts
and reports them as IPv4.

## Layout

| Path | What |
| --- | --- |
| `api/agent/v1` | the Agent protocol (protobuf; `buf generate`) |
| `manifest` | signed manifests of the engine and the Agent: format, signing, verification, revoked builds |
| `release` | `build.sh`, the reproducible release archives |
| `internal/engine/singbox` | install, check, run, switch, roll back, take over a service's ports; SSM and API Service clients |
| `internal/portowner` | who holds a port, and their systemd service, from `/proc` |
| `internal/control` | the control stream and command handling |
| `internal/selfupdate` | the Agent's own releases: staging, switching, probation and rollback |
| `internal/selinux` | SELinux's type for programs, for the engine and the Agent's releases under the state directory |
| `internal/enroll`, `internal/identity` | enrollment, certificates, CA pinning |
| `internal/uninstall` | `catboat-agent uninstall` |
| `internal/probe` | SOCKS5 and HTTP proxy, path, REALITY site and exit (UDP and IPv6) probes, and the segment checks (TCP, TLS, QUIC, SOCKS5 sign-in, HTTP CONNECT) |
| `internal/latency` | the latency responder and the round trips to Hosts and Nodes |
| `internal/health` | the route checks: rounds, counts and reports |
| `internal/sources` | each device key's source addresses per hour, queued on disk and reported |
| `internal/sysstat` | CPU, load, memory, disk and uptime for the heartbeat |
| `packaging` | the Agent's systemd unit and OpenRC service, also as Go strings for the control plane's install script |
| `test/distros` | the driver tests and install steps on several distributions, and on Alpine |

`CATBOAT_TEST_SINGBOX=/path/to/chantey go test ./internal/engine/singbox/` runs
the driver tests against a real engine: a Chantey binary, or one from an
official sing-box release.
