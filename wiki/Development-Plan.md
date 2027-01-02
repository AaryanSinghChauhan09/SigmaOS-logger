# SigmaOS-logger — Development Plan

> **Last Updated:** 2027-01-02 · **Domain:** Networking, IPC & Protocols · **Maturity:** `Implemented`

## 1. Current State & Contract

- **Description:** syslog(1) client: /dev/log unix socket, remote UDP/TCP RFC 5424/3164/6587, journald entries
- **Language / Scope:** `Rust` (3 source files, 2122 non-empty LOC, 1 test files)
- **Provides:** `logger`, `sigmaos-logger`
- **Depends On:** None declared
- **Test Evidence:** cargo test 28/28; differential-verified vs util-linux logger 2.39.3 (UDP/TCP/unix wire formats, pencode, getopt errors, journald)

## 2. Open-Source OS Parity Benchmarks

External distributions are referenced strictly as engineering benchmarks; shipped `SigmaOS-logger` code and docs remain 100% SigmaOS-branded (`GPL-3.0-or-later`).

- **Fleet Domain Benchmarks:** NetworkManager, systemd-networkd, iproute2, OpenBSD pf, WireGuard, Redox scheme IPC, D-Bus.
- **Debian / Stable Baseline:** Debian `NetworkManager` / `systemd-networkd` / `iproute2` / `nftables` clean separation
- **Cross-Distro Inspiration:** Linux Mint zero-config Wi-Fi/Bluetooth tray UX and Kali unprivileged/bounded packet-capture & network-audit diagnostics
- **Domain Engineering Rule:** Bound timeouts and buffers; validate IPv4/IPv6/URLs strictly and redact credentials from logs.

## 3. Phased Development Roadmap

### Phase 1 — Active Milestone
- SCM_CREDENTIALS pid override for root unix-socket logging

### Phase 2 — Open-Source OS Parity & Hardening
- Cover protocol/config parsing and timeout/malformed-packet failure paths with offline unit tests.
- Verify `--json` status output and deterministic exit codes.
- Document swappable network/firewall backend contracts.

### Phase 3 — Fleet Integration & Release Readiness
- Keep `COMPONENT.toml` (`provides`/`depends_on`) and `tools-sigmaos.sh` synced with `SigmaOS/COMPONENTS.toml`.
- Maintain AAA + FIRST unit and `tests/` CLI integration tests (including deterministic failure-path tests).
- Sync `STATUS.md`, `CHANGELOG.md`, and `wiki/` to `origin/main` and `<repo>.wiki.git`.

## 4. Verification Gate

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

## 5. See Also

- [Home](Home.md)
- [README](../README.md) · [STATUS](../STATUS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [Future Plan: Linux & BSD Parity](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki/Future-Plan-Linux-and-BSD-Parity)
- [Competitor Parity & Gap Matrix](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki/Competitor-Parity-And-Gap-Matrix)
