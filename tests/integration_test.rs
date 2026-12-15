//! Integration tests for SigmaOS-logger.
//!
//! AAA pattern. Unit-level tests cover the ported parsers
//! (`pencode`, `strtoul_or_err`, `strtosize_or_err`, SD validators);
//! end-to-end tests drive the real binary against in-process Unix
//! datagram and UDP listeners, asserting wire-format bytes.

use sigmaos_logger::{pencode, strtosize_or_err, strtoul_or_err, valid_sd_id, valid_sd_param};
use std::net::UdpSocket;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn logger_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_logger"))
}

fn run_logger(args: &[&str], stdin: &[u8]) -> Output {
    let mut c = Command::new(logger_bin());
    c.args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    {
        use std::io::Write;
        let mut inp = child.stdin.take().unwrap();
        inp.write_all(stdin).unwrap();
    }
    child.wait_with_output().unwrap()
}

/// Bind a unix datagram socket, run logger against it, return payload.
fn unix_capture(args: &[&str], extra: &[&str]) -> (Output, Vec<u8>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let uniq = format!(
        "sigmaos-logger-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    );
    let path = std::env::temp_dir().join(uniq);
    let _ = std::fs::remove_file(&path);
    let sock = UnixDatagram::bind(&path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let mut full: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    full.extend(extra.iter().map(|s| s.to_string()));
    full.push("-u".to_string());
    full.push(path.to_string_lossy().into_owned());

    let out = run_logger(&full.iter().map(|s| s.as_str()).collect::<Vec<_>>(), b"");
    let mut buf = vec![0u8; 65536];
    let n = sock.recv(&mut buf).unwrap_or(0);
    let _ = std::fs::remove_file(&path);
    (out, buf[..n].to_vec())
}

/// Strip volatile fields (time, pid) for stable assertions.
fn norm(b: &[u8]) -> String {
    regex_free_norm(&String::from_utf8_lossy(b))
}

fn regex_free_norm(s: &str) -> String {
    // "Dec 15 13:40:59" or ISO timestamps and [pid] / procid digits
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // ISO timestamp: YYYY-MM-DDTHH:MM:SS.ffffff+ZZ:ZZ
        if i + 20 < bytes.len()
            && bytes[i].is_ascii_digit()
            && bytes[i + 4] == b'-'
            && bytes[i + 7] == b'-'
            && bytes[i + 10] == b'T'
        {
            // skip through timezone offset
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_digit()
                    || matches!(bytes[j], b'-' | b'+' | b':' | b'.' | b'T'))
            {
                j += 1;
            }
            out.push_str("TS");
            i = j;
            continue;
        }
        // BSD time "Dec 15 13:40:59"
        if i + 14 < bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 3] == b' '
            && bytes[i + 6] == b' '
            && bytes[i + 9] == b':'
        {
            out.push_str("TS");
            i += 15;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    // collapse [pid] and standalone procid numbers are left; tests avoid -i
    out
}

// ---------- unit: pencode ----------

#[test]
fn pencode_facility_severity() {
    // Arrange/Act/Assert
    assert_eq!(pencode(b"user.info").unwrap(), 14);
    assert_eq!(pencode(b"local0.err").unwrap(), 131);
    assert_eq!(pencode(b"local7.debug").unwrap(), 191);
    assert_eq!(pencode(b"daemon.notice").unwrap(), 29);
}

#[test]
fn pencode_bare_severity_uses_user_facility() {
    assert_eq!(pencode(b"emerg").unwrap(), 8); // user.emerg
    assert_eq!(pencode(b"debug").unwrap(), 15); // user.debug
    assert_eq!(pencode(b"none").unwrap(), 8); // INTERNAL_NOPRI & 7 == 0
}

#[test]
fn pencode_kern_remapped_to_user() {
    assert_eq!(pencode(b"kern.emerg").unwrap(), 8);
    assert_eq!(pencode(b"kern.alert").unwrap(), 9);
}

#[test]
fn pencode_numeric_rules() {
    // numeric must match a code-table c_val exactly
    assert_eq!(pencode(b"0").unwrap(), 8); // emerg -> user.emerg
    assert_eq!(pencode(b"16").unwrap(), 8); // "none" -> 16 & 7 == 0
    assert!(pencode(b"13").is_err());
    assert!(pencode(b"191").is_err());
    // numeric facility part
    assert_eq!(pencode(b"24.emerg").unwrap(), 24); // daemon.emerg
    assert_eq!(pencode(b"128.info").unwrap(), 134); // local0.info
}

#[test]
fn pencode_names_and_aliases() {
    assert_eq!(pencode(b"USER.INFO").unwrap(), 14); // case-insensitive
    assert_eq!(pencode(b"security.alert").unwrap(), 33); // auth alias
    assert_eq!(pencode(b"mark.info").unwrap(), 198);
    assert_eq!(pencode(b"error").unwrap(), 11); // user.err
    assert_eq!(pencode(b"panic").unwrap(), 8);
}

#[test]
fn pencode_errors() {
    assert_eq!(pencode(b"user").unwrap_err(), "unknown priority name: user");
    assert_eq!(
        pencode(b"daemon").unwrap_err(),
        "unknown priority name: daemon"
    );
    assert_eq!(
        pencode(b"bad.name").unwrap_err(),
        "unknown facility name: bad"
    );
    assert_eq!(pencode(b"user.").unwrap_err(), "unknown priority name: ");
    assert_eq!(pencode(b".info").unwrap_err(), "unknown facility name: ");
    assert!(pencode(b"").is_err());
}

// ---------- unit: strtoul_or_err ----------

#[test]
fn strtoul_basic() {
    assert_eq!(strtoul_or_err(b"42", "e").unwrap(), 42);
    assert_eq!(strtoul_or_err(b" 42", "e").unwrap(), 42);
    assert_eq!(strtoul_or_err(b"+5", "e").unwrap(), 5);
    assert_eq!(strtoul_or_err(b"-0", "e").unwrap(), 0);
    assert_eq!(strtoul_or_err(b"18446744073709551615", "e").unwrap(), -1);
}

#[test]
fn strtoul_errors() {
    assert!(strtoul_or_err(b"-1", "failed to parse id")
        .unwrap_err()
        .contains("Numerical result out of range"));
    assert!(strtoul_or_err(b"abc", "failed to parse id")
        .unwrap_err()
        .contains("failed to parse id: 'abc'"));
    assert!(strtoul_or_err(b"42 ", "e").is_err());
    assert!(strtoul_or_err(b"", "e").is_err());
    assert!(strtoul_or_err(b"18446744073709551616", "e")
        .unwrap_err()
        .contains("Numerical result out of range"));
}

// ---------- unit: strtosize_or_err ----------

#[test]
fn strtosize_suffixes() {
    assert_eq!(strtosize_or_err(b"1K").unwrap(), 1024);
    assert_eq!(strtosize_or_err(b"1k").unwrap(), 1024);
    assert_eq!(strtosize_or_err(b"1KB").unwrap(), 1000);
    assert_eq!(strtosize_or_err(b"1KiB").unwrap(), 1024);
    assert_eq!(strtosize_or_err(b"0.5MB").unwrap(), 500_000);
    assert_eq!(strtosize_or_err(b"010").unwrap(), 8); // octal, base 0
    assert_eq!(strtosize_or_err(b"0").unwrap(), 0);
}

#[test]
fn strtosize_errors() {
    assert!(strtosize_or_err(b"abc").is_err());
    assert!(strtosize_or_err(b"-5").is_err());
    assert!(strtosize_or_err(b"K").is_err());
    assert!(strtosize_or_err(b"1KK").is_err());
    assert!(strtosize_or_err(b"16E").is_err()); // overflow -> ERANGE
}

// ---------- unit: structured data validators ----------

#[test]
fn sd_id_validation() {
    assert!(valid_sd_id(b"timeQuality"));
    assert!(valid_sd_id(b"origin"));
    assert!(valid_sd_id(b"meta"));
    assert!(valid_sd_id(b"x@123"));
    assert!(valid_sd_id(b"x@123.45"));
    assert!(valid_sd_id(b"a-b_c.d@1"));
    assert!(!valid_sd_id(b"x@"));
    assert!(!valid_sd_id(b"@123"));
    assert!(!valid_sd_id(b"x@abc"));
    assert!(!valid_sd_id(b"x@1."));
    assert!(!valid_sd_id(b"bad id@1"));
    assert!(!valid_sd_id(b"a=b@1"));
    assert!(!valid_sd_id(b"a[b@1"));
    assert!(!valid_sd_id(b""));
}

#[test]
fn sd_param_validation() {
    assert!(valid_sd_param(b"k=\"v\""));
    assert!(valid_sd_param(b"k=\"a b\""));
    assert!(valid_sd_param(b"k=\"a\\\"b\""));
    assert!(valid_sd_param(b"k=\"a\\]b\""));
    assert!(!valid_sd_param(b"bad"));
    assert!(!valid_sd_param(b"k=v"));
    assert!(!valid_sd_param(b"=\"v\""));
    assert!(!valid_sd_param(b"k=\"v"));
    assert!(!valid_sd_param(b"k=\"v\"x"));
    assert!(!valid_sd_param(b"k=\"a\\xb\"")); // bad escape
    assert!(!valid_sd_param(b"k=\"a]b\"")); // unescaped ]
}

// ---------- end-to-end: local unix datagram ----------

#[test]
fn e2e_local_format() {
    // Arrange: capture one datagram on a unix socket
    // Act
    let (out, payload) = unix_capture(&["-t", "tg", "hello"], &[]);
    // Assert
    assert!(out.status.success());
    let s = norm(&payload);
    assert!(s.starts_with("<13>TS tg: hello"), "got: {s}");
}

#[test]
fn e2e_local_rfc3164_includes_hostname() {
    let (out, payload) = unix_capture(&["--rfc3164", "-t", "tg", "m"], &[]);
    assert!(out.status.success());
    let s = norm(&payload);
    // <pri>TS HOSTNAME tg: m
    assert!(s.starts_with("<13>TS "), "got: {s}");
    assert!(s.contains(" tg: m"), "got: {s}");
}

#[test]
fn e2e_priority_changes_pri() {
    let (out, payload) = unix_capture(&["-p", "local7.debug", "-t", "tg", "m"], &[]);
    assert!(out.status.success());
    let s = norm(&payload);
    assert!(s.starts_with("<191>"), "got: {s}");
}

#[test]
fn e2e_size_truncates() {
    let (out, payload) = unix_capture(&["-S", "5", "-t", "tg", "abcdefghijklmnop"], &[]);
    assert!(out.status.success());
    let s = norm(&payload);
    assert!(s.ends_with("tg: abcde"), "got: {s}");
}

#[test]
fn e2e_stdin_lines() {
    let path = std::env::temp_dir().join(format!(
        "sigmaos-logger-in-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, b"one\n\ntwo\n").unwrap();
    let sock_path = std::env::temp_dir().join(format!(
        "sigmaos-logger-sock-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let sock = UnixDatagram::bind(&sock_path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let out = Command::new(logger_bin())
        .args([
            "-u",
            &sock_path.to_string_lossy(),
            "-t",
            "tg",
            "-f",
            &path.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let mut buf = vec![0u8; 65536];
    let mut msgs = Vec::new();
    // three lines -> three datagrams (blank line is sent without -e)
    for _ in 0..3 {
        let n = sock.recv(&mut buf).unwrap();
        msgs.push(norm(&buf[..n]));
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&sock_path);
    assert!(msgs[0].contains("one"), "{}", msgs[0]);
    assert!(msgs[1].ends_with("tg: "), "{}", msgs[1]); // empty message
    assert!(msgs[2].contains("two"), "{}", msgs[2]);
}

#[test]
fn e2e_prio_prefix() {
    let path = std::env::temp_dir().join(format!(
        "sigmaos-logger-pp-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, b"<13>hi\n<999>bad\nplain\n").unwrap();
    let sock_path = std::env::temp_dir().join(format!(
        "sigmaos-logger-pps-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let sock = UnixDatagram::bind(&sock_path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let out = Command::new(logger_bin())
        .args([
            "--prio-prefix",
            "-u",
            &sock_path.to_string_lossy(),
            "-t",
            "tg",
            "-f",
            &path.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let mut buf = vec![0u8; 65536];
    let mut msgs = Vec::new();
    for _ in 0..3 {
        let n = sock.recv(&mut buf).unwrap();
        msgs.push(norm(&buf[..n]));
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&sock_path);
    assert!(msgs[0].starts_with("<13>"), "{}", msgs[0]);
    assert!(msgs[0].ends_with("hi"), "{}", msgs[0]);
    assert!(msgs[1].starts_with("<13>"), "{}", msgs[1]); // <999> rejected -> default
    assert!(msgs[2].starts_with("<13>"), "{}", msgs[2]);
}

// ---------- end-to-end: remote UDP RFC5424 ----------

#[test]
fn e2e_remote_rfc5424() {
    // Arrange: UDP listener on ephemeral port
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    // Act
    let out = run_logger(
        &[
            "-n",
            "127.0.0.1",
            "-P",
            &port.to_string(),
            "-t",
            "tg",
            "--msgid",
            "m1",
            "hello",
        ],
        b"",
    );
    assert!(out.status.success());

    let mut buf = vec![0u8; 65536];
    let start = Instant::now();
    let n = loop {
        match sock.recv(&mut buf) {
            Ok(n) => break n,
            Err(e) if start.elapsed() > Duration::from_secs(3) => panic!("recv: {e}"),
            Err(_) => continue,
        }
    };
    let s = norm(&buf[..n]);
    // <13>1 TS HOST tg - m1 [timeQuality ...][...] hello
    assert!(s.starts_with("<13>1 TS "), "got: {s}");
    assert!(s.contains(" tg - m1 [timeQuality"), "got: {s}");
    assert!(s.ends_with("hello"), "got: {s}");
}

#[test]
fn e2e_remote_octet_count() {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let out = run_logger(
        &[
            "-n",
            "127.0.0.1",
            "-P",
            &port.to_string(),
            "--octet-count",
            "-t",
            "tg",
            "hi",
        ],
        b"",
    );
    assert!(out.status.success());
    let mut buf = vec![0u8; 65536];
    let n = sock.recv(&mut buf).unwrap();
    let s = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(s.starts_with(|c: char| c.is_ascii_digit()), "got: {s}");
    assert!(s.contains(" <13>1 "), "got: {s}");
    assert!(s.ends_with("hi"), "got: {s}");
}

// ---------- end-to-end: diagnostics ----------

#[test]
fn e2e_bad_priority() {
    let out = run_logger(&["-p", "bogus.name", "m"], b"");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown facility name: bogus"), "{err}");
}

#[test]
fn e2e_missing_file() {
    let out = run_logger(&["-f", "/nonexistent-xyz", "m"], b"");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("file /nonexistent-xyz: No such file or directory"),
        "{err}"
    );
}

#[test]
fn e2e_unknown_option() {
    let out = run_logger(&["--bogus"], b"");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unrecognized option '--bogus'"), "{err}");
    assert!(err.contains("Try 'logger --help'"), "{err}");
}

#[test]
fn e2e_bad_id() {
    let out = run_logger(&["--id=abc", "m"], b"");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("failed to parse id: 'abc'"), "{err}");
}

#[test]
fn e2e_sd_id_duplicate() {
    let out = run_logger(&["--sd-id", "a@1", "--sd-id", "a@1", "m"], b"");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("structured data ID 'a@1' is not unique"),
        "{err}"
    );
}

#[test]
fn e2e_sd_param_without_id() {
    let out = run_logger(&["--sd-param", "k=\"v\"", "m"], b"");
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--sd-id was not specified"), "{err}");
}

#[test]
fn e2e_journald_noact_empty() {
    // --no-act skips the send; empty input still exits 0.
    let out = run_logger(&["--no-act", "--journald"], b"");
    assert!(out.status.success());
}

#[test]
fn e2e_journald_noact_fields() {
    let out = run_logger(
        &["--no-act", "-s", "--journald"],
        b"MESSAGE=hi\nPRIORITY=3\n",
    );
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("MESSAGE=hi"), "{err}");
    assert!(err.contains("PRIORITY=3"), "{err}");
}
