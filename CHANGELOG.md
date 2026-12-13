# Changelog

What changed in `catboat-agent`, newest first. Pre-releases before 1.0.0 (`-alpha.N`, `-beta.N`, `-rc.N`) are for Packet Boats' own testing and are not published.

## 1.0.0-beta.1

### Added

- `CATBOAT_AGENT_SOURCE_ADDRESS`, set in `/etc/catboat/agent.env` (systemd) or `/etc/conf.d/catboat-agent` (OpenRC), pins the address the Agent and the engine connect from and listen on, for Hosts with more than one address, as `--source-address` does. The Agent refuses to start if it isn't one of the Host's own addresses; behind NAT, leave it unset.
- External HTTP proxy nodes: a CONNECT probe with Basic authentication that says in words why a proxy failed, and the `http_connect` hop check. The Agent offers `http_nodes`, so the control plane sends these only to Agents that run them.
- Certificate and key files that the control plane no longer names for the Host are removed when it asks. A file that a configuration the Agent may still run names, or one made or installed in the last 10 minutes, is kept, and only directories named by a certificate ID are touched. Each removal is in the local audit as `certificate.remove`.
- `agent.proto` gains, as the freeze allows, a new oneof branch and fields only: the `RemoveCertificates` controller message (answered with `ServedCertificates`), the `http` Node probe kind, and the `http_connect` hop check with `HopCheck.connect_target`.

### Changed

- Built with grpc 1.86.0, golang.org/x/net 0.65.0 and golang.org/x/crypto 0.61.0, which fix the HTTP/2 and IDNA advisories of the versions before, and with quic-go 0.59.1.

## 1.0.0-alpha.1

The first pre-release, for internal testing only. The Agent protocol (`agent.proto`) is frozen from this release.
