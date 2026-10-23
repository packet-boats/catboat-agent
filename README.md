# catboat-agent

The Catboat Host Agent. It enrolls with a one-time token and a pinned CA
fingerprint, keeps an outbound mTLS gRPC stream to the control plane, installs
the official sing-box from a signed manifest, and applies configurations with
an atomic switch and last-known-good rollback. It adds subscriber users to
sing-box `managed` inbounds over the local SSM API, and probes external Nodes
and routes from the Host that dials them.

Licensed under Apache-2.0. Contributions need a DCO sign-off; see the
`packet-boats/.github` repository for the contribution guide.

## Build

The trusted manifest keys are built in; there is no flag to add one at run time.

```sh
go build -ldflags "-X main.version=0.1.0 -X main.trustedManifestKeys=<base64 Ed25519 key>[,<key>]" ./cmd/catboat-agent
```

## Use

```sh
catboat-agent enroll --server cp.example.com:8444 --ca-sha256 <fingerprint> --token cbe_...
catboat-agent run
```

`catboatctl hosts token --name <host>` prints the exact command. State lives in
`/var/lib/catboat-agent` (`--state-dir`): the key and certificate, the pinned CA,
installed engines, and `releases/` with the `current` and `lkg` links.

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
runs as root, in the same sandbox, with a warning in the Agent's log. `--engine-systemd no` runs the engine as a child process
instead, which also outlives an Agent that exits but not a stop of the
Agent's unit.

## Layout

| Path | What |
| --- | --- |
| `api/agent/v1` | the Agent protocol (protobuf; `buf generate`) |
| `manifest` | signed engine manifest: format, signing, verification |
| `internal/engine/singbox` | install, check, run, switch, roll back; SSM and API Service clients |
| `internal/control` | the control stream and command handling |
| `internal/enroll`, `internal/identity` | enrollment, certificates, CA pinning |
| `internal/probe` | SOCKS5 and path probes against the echo endpoint |
| `packaging/systemd` | the Agent's systemd unit |

`CATBOAT_TEST_SINGBOX=/path/to/sing-box go test ./internal/engine/singbox/` runs
the driver tests against a real engine.
