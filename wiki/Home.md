# SigmaOS-logger

syslog(1) client: /dev/log unix socket, remote UDP/TCP RFC 5424/3164/6587, journald entries

**Status:** Implemented · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `logger`, `sigmaos-logger`
- **Depends on:** none declared
- **Test evidence:** `cargo test 28/28; differential-verified vs util-linux logger 2.39.3 (UDP/TCP/unix wire formats, pencode, getopt errors, journald)`
- **Next milestone:** SCM_CREDENTIALS pid override for root unix-socket logging

## Modules

- `ffi`

## Overview

syslog client — enter messages into the system log. SigmaOS-native implementation of the
`logger` tool: local `/dev/log` unix socket (datagram or stream), remote
syslog over UDP/TCP, journald native-protocol entries.

- **Category:** system
- **Engine:** logger
- **Tier:** 2
- **Language:** Rust
- **Provides:** `logger`

## Wire formats

- Local (no `-n`): BSD-style `<pri>Mon dd HH:MM:SS tag[pid]: msg`
- Remote default: RFC 5424 `<pri>1 <ts> <host> <app> <procid> <msgid> <SD> <msg>`
- `--rfc3164`: obsolete BSD format with hostname
- `--octet-count`: RFC 6587 octet counting (implied framing for TCP)
- `--rfc5424=notime,notq,nohost`: field-snipping flags
- `--sd-id`/`--sd-param`: RFC 5424 structured data elements
- `--msgid`: MSGID field
- `--journald[=<file>]`: journald FIELD=value entry (native protocol)

## Options

`-i/--id[=<id>]` (pid in PROCID/tag), `-f/--file`, `-e/--skip-empty`,
`--no-act`, `-p/--priority` (`facility.severity`, bare severity, or
numeric table values), `-s/--stderr`, `-S/--size` (strtosize suffixes),
`-t/--tag`, `-n/--server`, `-P/--port` (service names ok), `-T/--tcp`,
`-d/--udp`, `--prio-prefix` (`<pri>` line prefixes on stdin),
`-u/--socket`, `--socket-errors[=on|off|auto]`, `-h/--help`, `-V/--version`.

getopt_long semantics are reproduced: permutation, clustering,
unique-prefix abbreviations, optional arguments.

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Differential-verified against the reference `logger` (util-linux 2.39.3):
byte-identical wire output over UDP/TCP/unix sockets, identical
diagnostics and exit codes for the full option surface.

## Contract

This component declares its interface in `COMPONENT.toml`:

- `provides` — capabilities other components may depend on
- `depends_on` — component names this component requires

## License

GPL-3.0-or-later — see [LICENSE](../LICENSE).

## What's next

- Declared next milestone: SCM_CREDENTIALS pid override for root unix-socket logging
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-logger)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
