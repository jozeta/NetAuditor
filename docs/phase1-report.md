# Phase 1 report: Collector and CLI

Date: 2026-12-22. Development machine: Windows 11 Home 26300 (build 26H2), 32 logical processors.
All validation was **read-only**: the collector ran elevated in console mode against a scratch database. No firewall, audit-policy or WFP setting was read for writing or changed.

## What works

- **Collector** (`NetAuditor.Collector`, a Windows service that can also run in a console):
  - ETW sources: Kernel-Network (TCP/UDP connect, accept, send, receive, disconnect), DNS-Client and Kernel-Process.
  - Socket-table reconciliation every 60 s. This catches connections that were open before the collector started, and gives the listening sockets.
  - Process identity is (PID, start time), so PID reuse is handled. The parent chain is followed up to 5 levels.
  - Services inside shared svchost processes are attributed from the socket owner module.
  - File identity:
    - SHA-256, version, and the Authenticode signature (embedded or catalog). No network access is made; revocation is not checked online, and the result says so.
    - Only files on local drives are opened. The open refuses any symbolic link or junction in the path.
  - Flows are aggregated in memory with hourly totals.
  - Hostnames are correlated from DNS answers, always with their source: answered to the same process, or to another process (weaker).
  - SQLite history in WAL mode, with retention of 30 days of detail and 12 months of hourly data. The data directory is locked to SYSTEM and Administrators; a directory that another user may have pre-created is refused.
  - Read-only named pipe: versioned, size-limited, rejects remote clients, never released between clients so no other process can take the name. A DACL gives the allowed user read/write data only.
  - Coverage data: events, lost events and errors per source, plus the known blind spots.
- **CLI** (`netauditor`): `status`, `connections`, `top --by app|service|remote|host`, `processes`, `coverage` and `sockets [--compare-netstat]`, each with `--json`. Before trusting the pipe, the CLI checks that it is owned by SYSTEM or Administrators and served by the collector executable.

## Test results

`dotnet test --solution NetAuditor.slnx`: **98 passed, 0 failed** (Core 65, Platform 33).
- **Core:**
  - address and port decoding;
  - process registry and PID reuse;
  - flow aggregation;
  - DNS correlation, including the bounds and the rule that a program's self-reported answers never label other programs;
  - pipe framing;
  - the Kernel-Process payload decoder;
  - architecture rules: no firewall, WFP or audit-changing calls outside RuleHelper, and child processes started only by absolute path.
- **Platform (read-only, against the real APIs):**
  - socket tables;
  - service attribution (RpcEptMapper);
  - process inspection;
  - device path conversion;
  - Authenticode: valid, not signed, tampered, expired, open for writing, network path refused, junction refused, replaced binary re-hashed;
  - history store round trip, retention and refusing an incompatible database;
  - pipe end to end, including malformed and oversized requests and the access list.

## Validation against reference tools

| Comparison | Result | Difference |
|---|---|---|
| Socket table vs `netstat -ano` | 188 TCP, 148 UDP in both | none |
| svchost service attribution | 76 of 76 sockets exact | — |
| Known 10,000,000-byte HTTPS download (`curl`) | 10,019,953 bytes received, 698 sent | +0.20 % (TLS and HTTP overhead; payload is counted, not packets) |
| Ports | remote 443 and local 59668 match curl's own report | none (after fix) |
| Hostname | `speed.cloudflare.com`, from the DNS answer to the same process | — |
| Short-lived processes (3 × `curl`, under 1 s) | all recorded with full path, signature Valid (Microsoft) | 0 of 72 processes without a path |
| Resource Monitor | **not done** (GUI tool, not scriptable) | — |

### Resource use (63 min, elevated console run, normal desktop use)

| Measure | Result | Target |
|---|---|---|
| CPU, average | 0.23 % of one core (0.007 % of the machine) | < 2 % |
| CPU, busiest minute | 5.9 % of one core (0.19 % of the machine) | — |
| Working set | 128 MB at the end, 134 MB at peak | < 150 MB |
| Private memory | 74 MB at the midpoint, 77 MB at the end (stable) | — |
| Events lost | 0 | — |

The working set is within target but close to it. Most of it is shared .NET runtime code. If later phases add load, the options are to trim it (server GC off, trimming) or to measure private bytes instead.

## Bugs found by validation (fixed)

1. **Kernel-Network ports arrive in network byte order:** 443 showed as 47873. They are now decoded as such (verified).
2. **Process-start image name was missing.** TraceEvent 4.0.2 stops decoding the version 4 start event at the variable-length `MandatoryLabel` SID. The Phase 0 note was wrong: it saw the bare name from the *stop* event. `KernelProcessLayout` now reads the name from the raw payload, for version 4 only. It cross-checks the PID and refuses anything that isn't a path (verified).

## Security review

The background security reviews raised 23 findings over six rounds. All were addressed in commits `d837c77`, `38931d3`, `fe2ce2d`, `7450ecb` and the final Phase 1 commit. Remaining limits are documented in the code and listed on the Coverage page:
- **Faked events:** a program already running on the computer can write events under the providers read here. Its DNS answers never label other programs. A process-start event is checked against the live process with that PID: an impossible start (the PID is still held by an older process, or a creation time that does not fit the event time) is ignored and flagged on Coverage, and a path known only from an event is stored and shown as "[unverified]" in every view, and its traffic is summarised separately from the verified program. Its network events cannot yet be told apart from real ones. The follow-up is to evaluate the kernel's own trace events (system logger mode) in the VM.
- **Signature binding:** a program's signature is that of the file at its path when it was checked. The record says whether the process still reported that path at the time; this is a path match, not proof of content.

## Not verified

- **Running as an installed service, and its least-privilege account** (virtual account vs LocalSystem): not done. It needs a service installation, which belongs in the VM, and the Phase 2 or installer work.
- **PID reuse on a live system:** covered by unit tests only. Windows doesn't reuse PIDs on demand.
- **Resource Monitor comparison:** not done.
- **DNS answers from the resolver cache at startup:** not implemented. Before the first live lookup, a hostname shows as unknown.
- **Command-line capture:** not implemented. It is off by default as specified, and so has no redaction yet.

## Deviations

- The CLI hand-parses its few options instead of using System.CommandLine (see `docs/DEPENDENCIES.md`).
- Database schema v1 is the unreleased baseline. Incompatible development databases are refused, not migrated.


