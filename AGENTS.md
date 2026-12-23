# AGENTS.md — SigmaOS-logger

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only.
- Single `main` branch; tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  `logger` tool where applicable.

## Component notes

- Faithful port of the `logger` syslog client: local `/dev/log` unix
  socket and remote UDP/TCP transports.
- `src/lib.rs` is the engine (headers RFC 3164/5424/6587, priority
  tables, structured data, stdin/file line loop, journald entries);
  `src/main.rs` reproduces glibc `getopt_long` (permutation, clusters,
  abbreviations, optional args) and all option handlers;
  `src/ffi.rs` is the only `unsafe` module (getaddrinfo/socket/
  connect, gethostname, getpwuid, localtime_r, strerror).
- Differential contract: wire bytes and diagnostics must stay
  byte-identical to the reference `logger` (util-linux 2.39.3);
  verified over UDP/TCP/unix listeners and error paths.

## Repository Skill

- Read `.agents/skills/sigmaos-logger-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
