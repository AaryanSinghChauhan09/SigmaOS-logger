# SigmaOS-logger — Current Working & Connection Status

## Component

- **Name:** SigmaOS-logger
- **Description:** syslog(1) client: /dev/log unix socket, remote UDP/TCP RFC 5424/3164/6587, journald entries
- **Manifest:** `COMPONENT.toml`
- **Agent rules:** `AGENTS.md`

## Working status

- Implementation: complete Rust port of the reference `logger` — lib engine (`src/lib.rs`), getopt_long-compatible CLI (`src/main.rs`), isolated libc FFI (`src/ffi.rs`).
- Verification gates: `cargo build`, `cargo test` (28/28), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` — all clean.
- Differential verification vs util-linux `logger` 2.39.3: byte-identical datagrams/streams over UDP, TCP and unix sockets; identical stderr diagnostics and exit codes across priorities (`pencode` glibc CODE tables), `-S` strtosize parsing, `--id` strtoul rules, SD-ID/SD-PARAM validation, `--prio-prefix`, stdin/file line handling (incl. NUL truncation and blank-line rules), getopt error text, and journald entries.
- Known gap: `SCM_CREDENTIALS` pid override for `--id` over unix sockets requires root; not implemented.

## Contract

- Provides:  `logger`
- Depends on:  
- Interconnect hook: `tools-sigmaos.sh`

## Connection status

- Part of the SigmaOS multi-repository component ecosystem; single `main` branch per repository.
- Cross-component wiring is declared in `COMPONENT.toml` ([contract] provides/depends_on) and exercised through `tools-sigmaos.sh`.
- Gaps and next milestones are tracked in `COMPONENT.toml` ([maturity]) and the project wiki.

## AI agent rules for future development

See `AGENTS.md` — it is the authoritative rule set (build/test gates, no-unsafe, AAA tests,
GPL-3.0-or-later, SigmaOS identity, no upstream references, fail-fast, secure defaults).

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Implemented`
- **Next milestone:** SCM_CREDENTIALS pid override for root unix-socket logging
- **Test evidence:** cargo test 28/28; differential-verified vs util-linux logger 2.39.3 (UDP/TCP/unix wire formats, pencode, getopt errors, journald)
- Declared next milestone: SCM_CREDENTIALS pid override for root unix-socket logging
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
