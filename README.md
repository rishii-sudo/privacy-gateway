# Privacy Gateway

Many privacy tools assume you are protected. **Privacy Gateway** reports only what it can actually verify, and marks everything else as inconclusive or not implemented.

It is a Go-based, local-first tool for inspecting the privacy posture of a host and its network.

> **Project status:** Early development. The `main` branch contains the M1 foundation. M2 Tor integration is being developed in [`milestone/m2-tor-integration`](https://github.com/rishii-sudo/privacy-gateway/tree/milestone/m2-tor-integration) and tracked in [Draft PR #1](https://github.com/rishii-sudo/privacy-gateway/pull/1). It is not merged into `main` and is not production-ready.

## Features (M1)

- Go application with a command-line interface
- YAML configuration loading and validation
- Host and runtime diagnostics
- Read-only network interface and DNS discovery
- Baseline privacy verification and status aggregation
- Terminal and JSON reporting
- Structured local logging

## Verification states

Missing evidence is never treated as success.

| State | Meaning |
| --- | --- |
| `PASS` | The implemented check satisfied its requirement. |
| `FAIL` | A verified issue or unprotected state was detected. |
| `INCONCLUSIVE` | The check could not reach a reliable conclusion. |
| `NOT_IMPLEMENTED` | The capability is planned but not yet implemented. |

## Requirements

- Go **1.26.5** (as declared in `go.mod`)
- Git

## Quick start

```bash
git clone https://github.com/rishii-sudo/privacy-gateway.git
cd privacy-gateway
go build -o privacy-gateway ./cmd/gateway
./privacy-gateway check
```

On Windows:

```powershell
go build -o privacy-gateway.exe ./cmd/gateway
.\privacy-gateway.exe check
```

## Usage

```bash
./privacy-gateway --help
./privacy-gateway --version
./privacy-gateway --diagnostics
./privacy-gateway --cli

./privacy-gateway status
./privacy-gateway check
./privacy-gateway check --json
./privacy-gateway report
./privacy-gateway report --json
./privacy-gateway diagnostics
```

See [CLI reference](docs/CLI_REFERENCE.md) for details.
See [Threat model](docs/THREAT_MODEL.md) for known risks and gaps.

## Tests

```bash
go test ./...
go vet ./...
```

## Repository layout

```text
cmd/gateway/       Application entry point
configs/           Default configuration
internal/          Application, monitoring, privacy and platform logic
docs/              Architecture and CLI documentation
tests/fixtures/    Test fixtures
Logs/              Local runtime log location
Reports/           Local report location
```

## Roadmap

- **M1, Foundation (on `main`):** configuration, status engine, diagnostics, baseline checks, CLI and reporting
- **M2, Tor integration (in draft PR):** Control Protocol monitoring, SAFECOOKIE authentication, bootstrap and circuit observation
- **M3, Network privacy (planned):** public IP verification, IPv6 leak detection, VPN tunnel monitoring and WebRTC checks

Later milestones cover firewall protection, advanced routing, tracker filtering, a GUI/API and a final security audit. See [Architecture](docs/ARCHITECTURE.md). Planned items are not available yet.

## Security boundaries

- Intended for authorized defensive testing and privacy verification only.
- Discovery is read-only by default.
- No telemetry or remote reporting is intended by default.
- Do not expose local control interfaces to untrusted networks.
- A successful local check does not prove that all system traffic is protected.
- Review the implementation and configuration before using it on a production system.

## Contributing

1. Check the current milestone and open pull requests.
2. Keep read-only defaults and security boundaries explicit.
3. Add tests for behavior changes and failure cases.
4. Never commit credentials, cookie files, private keys, reports, logs or build artifacts.
5. Do not describe planned or unverified functionality as complete.

## License

MIT. See [LICENSE](LICENSE).
