# Privacy Gateway: Threat Model (STRIDE)

Scope: the `main` branch (M1 foundation) at commit `608747c`. Based on reading the source code, not on penetration testing.

## Assets

- Configuration (`configs/default.yaml`)
- Logs (`Logs/`) and reports (`Reports/`)
- Check results, which the user relies on to judge their privacy posture
- Host details: hostname, network interfaces, MAC addresses

## Data flow

`User -> CLI -> YAML config -> host and network checks -> terminal, JSON reports, logs`

Trust boundaries: the local file system (config, logs, reports), the host operating system, and anyone the user shares a report with.

## Threats

| ID | STRIDE | Threat | Current mitigation | Gap / next step | Status |
| --- | --- | --- | --- | --- | --- |
| T1 | Spoofing | A fake `privacy-gateway` binary is run in place of the real one | Users can build from source | Publish checksums with releases | Planned |
| T2 | Tampering | Someone edits the config to weaken checks or turn off redaction | Config values are validated on load | No integrity or file permission check; warn when redaction is off | Partial |
| T3 | Repudiation | It is unclear when a report was generated | Reports carry a UTC ID and time; saving a report is logged | Audit engine is only an interface (M10); logs are not tamper-evident | Partial |
| T4 | Information disclosure | Secrets or MAC addresses end up in logs | Pattern-based redaction before buffering and writing | Pattern matching can miss other formats | Done, with limits |
| T5 | Information disclosure | A shared JSON report reveals the hostname | Report files are created with `0600` permissions | Hostname is not masked; add masking or a `--redact` option | Open |
| T6 | Denial of service | A very large config file, or reports piling up, exhausts resources | Network probe timeout is capped; logs rotate at 10 MB | No config size limit or report retention | Partial |
| T7 | Elevation of privilege | The tool is run with admin rights and a flaw is abused | M1 discovery is read-only; no external commands are executed | No warning when run as admin; authorization engine is only an interface (M9) | Partial |

## Priorities

1. Mask the hostname in reports (T5).
2. Warn when `redact_sensitive` is off (T2).
3. Limit config file size (T6).

## Out of scope

M2 Tor integration and later milestones. A compromised operating system or an attacker who already has admin access.
