//! SigmaOS-logger — syslog(3) client (util-linux/logger compatible).
//!
//! Sends log messages to the local syslog socket (`/dev/log`, RFC 3164
//! format) or a remote server (`-n`, RFC 5424 over UDP/TCP, RFC 6587
//! octet counting, or the obsolete BSD format with `--rfc3164`).
//!
//! Behaviour is a faithful port of the reference `logger` tool: option
//! semantics, header construction, message chunking, reconnect logic,
//! and diagnostic strings all mirror the upstream implementation.

#![deny(unsafe_code)]
#![warn(missing_docs)]

pub mod ffi;

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// `TYPE_UDP` mask bit from the reference.
pub const TYPE_UDP: i32 = 1 << 1;
/// `TYPE_TCP` mask bit from the reference.
pub const TYPE_TCP: i32 = 1 << 2;
/// `ALL_TYPES` mask bit from the reference.
pub const ALL_TYPES: i32 = TYPE_UDP | TYPE_TCP;

/// Which syslog header generator is in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// Pick RFC 5424 for remote servers, local format otherwise.
    Auto,
    /// Obsolete BSD format (`--rfc3164`), hostname included.
    Rfc3164,
    /// RFC 5424 (`--rfc5424[=snip]`).
    Rfc5424,
}

/// Unix-socket error reporting mode (`--socket-errors`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketErrors {
    /// Never report.
    Off,
    /// Always report.
    On,
    /// Report when `--no-act`, `-s`, or systemd is booted.
    Auto,
}

/// One RFC 5424 structured-data element (`--sd-id` + `--sd-param`s).
#[derive(Debug, Clone)]
pub struct StructuredData {
    /// SD-ID string.
    pub id: Vec<u8>,
    /// SD-PARAM strings (`name="value"`).
    pub params: Vec<Vec<u8>>,
}

/// Logger configuration assembled from the command line.
#[derive(Debug)]
pub struct Opts {
    /// Message priority (`-p`), default `user.notice` = 13.
    pub pri: i64,
    /// PROCID value: `None`, or pid / `--id` value.
    pub pid: Option<i64>,
    /// APP-NAME / tag (`-t`), `None` = login name.
    pub tag: Option<Vec<u8>>,
    /// MSGID field (`--msgid`).
    pub msgid: Option<Vec<u8>>,
    /// Unix socket path (`-u`), `None` = `/dev/log`.
    pub unix_socket: Option<Vec<u8>>,
    /// Remote server (`-n`).
    pub server: Option<Vec<u8>>,
    /// Remote port as the raw service string (`-P`).
    pub port: Option<Vec<u8>>,
    /// Allowed transport mask (`-d`/`-T`).
    pub socket_type: i32,
    /// Maximum message size (`-S`), default 1024.
    pub max_message_size: usize,
    /// User-supplied structured data (`--sd-id`/`--sd-param`).
    pub user_sds: Vec<StructuredData>,
    /// RFC 5424 timestamp field enabled.
    pub rfc5424_time: bool,
    /// RFC 5424 timeQuality SD enabled.
    pub rfc5424_tq: bool,
    /// RFC 5424 hostname field enabled.
    pub rfc5424_host: bool,
    /// Skip empty lines (`-e`).
    pub skip_empty_lines: bool,
    /// RFC 6587 octet counting (`--octet-count`).
    pub octet_count: bool,
    /// `<pri>` prefix parsing on input lines (`--prio-prefix`).
    pub prio_prefix: bool,
    /// Mirror each message to stderr (`-s`).
    pub stderr_printout: bool,
    /// Do everything except write (`--no-act`).
    pub noact: bool,
    /// Unix socket error mode.
    pub socket_errors: SocketErrors,
    /// Header protocol selection.
    pub proto: Proto,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            pri: 13,
            pid: None,
            tag: None,
            msgid: None,
            unix_socket: None,
            server: None,
            port: None,
            socket_type: ALL_TYPES,
            max_message_size: 1024,
            user_sds: Vec::new(),
            rfc5424_time: true,
            rfc5424_tq: true,
            rfc5424_host: true,
            skip_empty_lines: false,
            octet_count: false,
            prio_prefix: false,
            stderr_printout: false,
            noact: false,
            socket_errors: SocketErrors::Auto,
            proto: Proto::Auto,
        }
    }
}

/// Input source: stdin (or a `-f` file already `freopen`ed onto it).
pub enum Input {
    /// Standard input stream.
    Stdin,
    /// File handle standing in for stdin (reference `freopen`).
    File(File),
}

/// Connected output destination.
enum Conn {
    Udp(UdpSocket),
    Tcp(TcpStream),
    UnixDgram(UnixDatagram),
    UnixStream(UnixStream),
}

impl Conn {
    fn send(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Udp(s) => s.send(data),
            Conn::Tcp(s) => s.write(data),
            Conn::UnixDgram(s) => s.send(data),
            Conn::UnixStream(s) => s.write(data),
        }
    }
    /// `TYPE_*` bit describing this connection for the `\n` rule.
    #[allow(dead_code)]
    fn kind(&self) -> i32 {
        match self {
            Conn::Udp(_) | Conn::UnixDgram(_) => TYPE_UDP,
            Conn::Tcp(_) | Conn::UnixStream(_) => TYPE_TCP,
        }
    }
}

/// Fatal error carrying the already formatted `errx` message body.
#[derive(Debug)]
pub struct Fatal(pub String);

/// The logger engine (reference `struct logger_ctl` + helpers).
pub struct Logger {
    opts: Opts,
    prog: String,
    fd: Option<Conn>,
    /// Effective socket type after connect (reference `socket_type`).
    conn_type: i32,
    hdr: Vec<u8>,
    tag: Vec<u8>,
    /// Reserved structured data (timeQuality), persists across headers.
    reserved_sds: Vec<StructuredData>,
}

fn is_digit(b: u8) -> bool {
    b.is_ascii_digit()
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn to_lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// Case-insensitive byte-string equality (`strcasecmp` on ASCII).
fn str_eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| to_lower(*x) == to_lower(*y))
}

// ---- priority names (glibc `prioritynames`/`facilitynames` CODE tables) ----

// `facilitynames[]` from glibc `<syslog.h>` — `c_val` is the already
// shifted `LOG_*` facility value (`LOG_FACILITY << 3`).
const FACILITY_NAMES: &[(&[u8], i64)] = &[
    (b"auth", 32),
    (b"authpriv", 80),
    (b"cron", 72),
    (b"daemon", 24),
    (b"ftp", 88),
    (b"kern", 0),
    (b"lpr", 48),
    (b"mail", 16),
    (b"mark", 192),
    (b"news", 56),
    (b"security", 32),
    (b"syslog", 40),
    (b"user", 8),
    (b"uucp", 64),
    (b"local0", 128),
    (b"local1", 136),
    (b"local2", 144),
    (b"local3", 152),
    (b"local4", 160),
    (b"local5", 168),
    (b"local6", 176),
    (b"local7", 184),
];

// `prioritynames[]` from glibc `<syslog.h>`; `none` is INTERNAL_NOPRI.
const PRIORITY_NAMES: &[(&[u8], i64)] = &[
    (b"alert", 1),
    (b"crit", 2),
    (b"debug", 7),
    (b"emerg", 0),
    (b"err", 3),
    (b"error", 3),
    (b"info", 6),
    (b"none", 16),
    (b"notice", 5),
    (b"panic", 0),
    (b"warn", 4),
    (b"warning", 4),
];

/// `strtol` base-10 over bytes: leading whitespace, optional sign,
/// digits; succeeds only when the whole string is consumed without errno.
fn strtol_full(s: &[u8]) -> Option<i64> {
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: i64 = 0;
    let mut overflow = false;
    while i < s.len() && is_digit(s[i]) {
        let d = (s[i] - b'0') as i64;
        v = match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(x) => x,
            None => {
                overflow = true;
                i64::MAX
            }
        };
        i += 1;
    }
    if i == start || i != s.len() || overflow {
        return None;
    }
    Some(if neg { -v } else { v })
}

/// `decode()`: numeric values must match a code-table entry exactly;
/// otherwise case-insensitive name lookup.
fn decode(name: &[u8], table: &[(&[u8], i64)]) -> Option<i64> {
    if name.is_empty() {
        return None;
    }
    if is_digit(name[0]) {
        let num = strtol_full(name)?;
        for &(_, v) in table {
            if num == v {
                return Some(num);
            }
        }
        return None;
    }
    table
        .iter()
        .find(|(n, _)| str_eq_ci(name, n))
        .map(|(_, v)| *v)
}

const LOG_USER: i64 = 8; // LOG_USER << 3 (already shifted in facilitynames)
const LOG_KERN: i64 = 0;
const LOG_PRIMASK: i64 = 0x07;
const LOG_FACMASK: i64 = 0x03f8;

/// `pencode()`: parse `facility.severity`, bare severity, or numeric
/// severity; `kern` facility is remapped to `user`.
pub fn pencode(s: &[u8]) -> Result<i64, String> {
    let dot = s.iter().position(|&b| b == b'.');
    let (facility, level_name) = match dot {
        Some(d) => {
            let facility = decode(&s[..d], FACILITY_NAMES).ok_or_else(|| {
                format!(
                    "unknown facility name: {}",
                    String::from_utf8_lossy(&s[..d])
                )
            })?;
            (facility, &s[d + 1..])
        }
        None => (LOG_USER, s),
    };
    let level = decode(level_name, PRIORITY_NAMES).ok_or_else(|| {
        format!(
            "unknown priority name: {}",
            String::from_utf8_lossy(level_name)
        )
    })?;
    let facility = if facility == LOG_KERN {
        LOG_USER
    } else {
        facility
    };
    Ok((level & LOG_PRIMASK) | (facility & LOG_FACMASK))
}

// ---- structured data validation (reference helpers) ----

/// First occurrence of `c` not escaped by a backslash (`ul_strchr_escaped`).
fn strchr_escaped(s: &[u8], c: u8) -> Option<usize> {
    let mut i = 0;
    while i < s.len() {
        if s[i] == c {
            // count preceding backslashes
            let mut bs = 0;
            let mut j = i;
            while j > 0 && s[j - 1] == b'\\' {
                bs += 1;
                j -= 1;
            }
            if bs % 2 == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// `valid_structured_data_param`: whole arg must be `name="value"`.
pub fn valid_sd_param(s: &[u8]) -> bool {
    let eq = s.iter().position(|&b| b == b'=');
    let qm1 = s.iter().position(|&b| b == b'"');
    let (Some(eq), Some(qm1)) = (eq, qm1) else {
        return false;
    };
    let qm2 = strchr_escaped(&s[qm1 + 1..], b'"').map(|i| qm1 + 1 + i);
    let Some(qm2) = qm2 else { return false };

    // ']' inside the quoted value must be escaped
    let mut pos = qm1 + 1;
    while pos < s.len() {
        match s[pos..].iter().position(|&b| b == b']') {
            None => break,
            Some(off) => {
                let p = pos + off;
                if p > qm2 || strchr_escaped(&s[pos..], b']') == Some(p - pos) {
                    return false;
                }
                pos = p + 1;
            }
        }
    }

    // '\' allowed only before '[]"\'
    let mut pos = qm1 + 1;
    while pos < s.len() {
        match s[pos..].iter().position(|&b| b == b'\\') {
            None => break,
            Some(off) => {
                let p = pos + off;
                if p + 1 >= s.len() || !matches!(s[p + 1], b'[' | b']' | b'"' | b'\\') {
                    return false;
                }
                pos = p + 1;
                if pos < s.len() && s[pos] == b'\\' {
                    pos += 1;
                }
            }
        }
    }

    eq > 0 && eq < qm1 && eq + 1 == qm1 && qm1 < qm2 && qm2 + 1 == s.len()
}

/// `isdigit_strend`: all digits, at least one, nothing after.
fn isdigit_strend(s: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < s.len() && is_digit(s[i]) {
        i += 1;
    }
    if i > 0 && i == s.len() {
        Some(i)
    } else {
        None
    }
}

/// `valid_structured_data_id`: `name@<digits[.digits...]>` or one of the
/// standardized IDs `timeQuality`, `origin`, `meta`.
pub fn valid_sd_id(s: &[u8]) -> bool {
    let at = s.iter().position(|&b| b == b'@');
    if at.is_none() && (s == b"timeQuality" || s == b"origin" || s == b"meta") {
        return true;
    }
    let Some(at) = at else { return false };
    if at == 0 || at + 1 >= s.len() {
        return false;
    }

    // private enterprise number: digits with optional .digits groups
    let mut p = at + 1;
    while p < s.len() {
        if isdigit_strend(&s[p..]).is_some() {
            break;
        }
        // must be <digits>.<more>
        let mut e = p;
        while e < s.len() && is_digit(s[e]) {
            e += 1;
        }
        if e == p || e >= s.len() || s[e] != b'.' || e + 1 >= s.len() {
            return false;
        }
        p = e + 1;
    }
    if p >= s.len() {
        // fell through: pen ended exactly at a '.' boundary — invalid
        // (the loop only exits via break on all-digits or return false)
        return false;
    }

    // name part: forbid [ = " @, blanks and control chars
    for &b in &s[..at] {
        if matches!(b, b'[' | b'=' | b'"' | b'@') || is_blank(b) || b.is_ascii_control() {
            return false;
        }
    }
    true
}

// ---- time helpers ----

const MONTHS3: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn now() -> (i64, i64) {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs() as i64, d.subsec_micros() as i64)
}

/// `rfc3164_current_time`: `Dec 15 13:10:15` (15 chars, local).
fn rfc3164_time() -> String {
    let (secs, _usec) = now();
    let t = ffi::local_time(secs).unwrap_or(ffi::LocalTime {
        year: 1970,
        month: 1,
        mday: 1,
        hour: 0,
        min: 0,
        sec: 0,
        gmtoff: 0,
    });
    format!(
        "{} {:2} {:02}:{:02}:{:02}",
        MONTHS3[(t.month - 1) as usize],
        t.mday,
        t.hour,
        t.min,
        t.sec
    )
}

/// RFC 5424 timestamp `2026-12-15T13:10:15.123456+05:30` (local).
fn rfc5424_time() -> String {
    let (secs, usec) = now();
    let t = ffi::local_time(secs).unwrap_or(ffi::LocalTime {
        year: 1970,
        month: 1,
        mday: 1,
        hour: 0,
        min: 0,
        sec: 0,
        gmtoff: 0,
    });
    let off = t.gmtoff;
    let (y, m, d, h, mi, s) = (t.year, t.month, t.mday, t.hour, t.min, t.sec);
    let sign = if off < 0 { '-' } else { '+' };
    let ao = off.abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}{}{:02}:{:02}",
        y,
        m,
        d,
        h,
        mi,
        s,
        usec.rem_euclid(1_000_000),
        sign,
        ao / 3600,
        (ao % 3600) / 60
    )
}

// ---- headers ----

fn hostname_bytes() -> Option<Vec<u8>> {
    ffi::hostname()
}

impl Logger {
    /// Build a new engine. `prog` is the short program name for messages.
    pub fn new(opts: Opts, prog: impl Into<String>) -> Self {
        Logger {
            opts,
            prog: prog.into(),
            fd: None,
            conn_type: ALL_TYPES,
            hdr: Vec::new(),
            tag: Vec::new(),
            reserved_sds: Vec::new(),
        }
    }

    fn proto(&self) -> Proto {
        match self.opts.proto {
            Proto::Auto => {
                if self.opts.server.is_some() {
                    Proto::Rfc5424
                } else {
                    Proto::Auto
                }
            }
            p => p,
        }
    }

    /// `syslog_local_header`: `<pri>Dec 15 13:10:15 tag[pid]: ` (no host).
    fn local_header(&mut self) {
        let mut h = Vec::new();
        h.extend_from_slice(format!("<{}>", self.opts.pri).as_bytes());
        h.extend_from_slice(rfc3164_time().as_bytes());
        h.push(b' ');
        h.extend_from_slice(&self.tag);
        if let Some(pid) = self.opts.pid {
            h.extend_from_slice(format!("[{}]", pid as i32).as_bytes());
        }
        h.extend_from_slice(b": ");
        self.hdr = h;
    }

    /// `syslog_rfc3164_header`: hostname included, cut at first '.'.
    fn rfc3164_header(&mut self) {
        let host = match hostname_bytes() {
            Some(h) => match h.iter().position(|&b| b == b'.') {
                Some(d) => h[..d].to_vec(),
                None => h,
            },
            None => b"-".to_vec(),
        };
        let tag: Vec<u8> = self.tag.iter().take(200).copied().collect();
        let mut h = Vec::new();
        h.extend_from_slice(format!("<{}>", self.opts.pri).as_bytes());
        let t = rfc3164_time();
        h.extend_from_slice(
            t.as_bytes()
                .iter()
                .take(15)
                .copied()
                .collect::<Vec<u8>>()
                .as_slice(),
        );
        h.push(b' ');
        h.extend_from_slice(&host);
        h.push(b' ');
        h.extend_from_slice(&tag);
        if let Some(pid) = self.opts.pid {
            h.extend_from_slice(format!("[{}]", pid as i32).as_bytes());
        }
        h.extend_from_slice(b": ");
        self.hdr = h;
    }

    fn sd_element_string(sd: &StructuredData) -> Option<Vec<u8>> {
        if sd.params.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        out.push(b'[');
        out.extend_from_slice(&sd.id);
        for p in &sd.params {
            out.push(b' ');
            out.extend_from_slice(p);
        }
        out.push(b']');
        Some(out)
    }

    fn structured_data_string(&self) -> Vec<u8> {
        let mut res: Vec<u8> = Vec::new();
        for sd in &self.reserved_sds {
            if let Some(s) = Self::sd_element_string(sd) {
                res.extend_from_slice(&s);
            }
        }
        for sd in &self.opts.user_sds {
            if let Some(s) = Self::sd_element_string(sd) {
                res.extend_from_slice(&s);
            }
        }
        if res.is_empty() {
            b"-".to_vec()
        } else {
            res
        }
    }

    /// `syslog_rfc5424_header`.
    fn rfc5424_header(&mut self) -> Result<(), Fatal> {
        let time: Vec<u8> = if self.opts.rfc5424_time {
            rfc5424_time().into_bytes()
        } else {
            b"-".to_vec()
        };
        let host: Vec<u8> = if self.opts.rfc5424_host {
            match hostname_bytes() {
                Some(h) => {
                    if h.len() > 255 {
                        return Err(Fatal(format!(
                            "hostname '{}' is too long",
                            String::from_utf8_lossy(&h)
                        )));
                    }
                    h
                }
                None => b"-".to_vec(),
            }
        } else {
            b"-".to_vec()
        };
        if self.tag.len() > 48 {
            return Err(Fatal(format!(
                "tag '{}' is too long",
                String::from_utf8_lossy(&self.tag)
            )));
        }
        let procid: Vec<u8> = match self.opts.pid {
            Some(p) => format!("{}", p as i32).into_bytes(),
            None => b"-".to_vec(),
        };
        let msgid: Vec<u8> = self.opts.msgid.clone().unwrap_or_else(|| b"-".to_vec());

        // timeQuality reserved SD (added once; user 'timeQuality' id
        // disables rfc5424_tq before we get here).
        let has_tq = self.reserved_sds.iter().any(|sd| sd.id == b"timeQuality");
        if self.opts.rfc5424_tq && !has_tq {
            self.reserved_sds.push(StructuredData {
                id: b"timeQuality".to_vec(),
                params: vec![b"tzKnown=\"1\"".to_vec(), b"isSynced=\"0\"".to_vec()],
            });
        }
        let sd = self.structured_data_string();

        let mut h = Vec::new();
        h.extend_from_slice(format!("<{}>1 ", self.opts.pri).as_bytes());
        h.extend_from_slice(&time);
        h.push(b' ');
        h.extend_from_slice(&host);
        h.push(b' ');
        h.extend_from_slice(&self.tag);
        h.push(b' ');
        h.extend_from_slice(&procid);
        h.push(b' ');
        h.extend_from_slice(&msgid);
        h.push(b' ');
        h.extend_from_slice(&sd);
        h.push(b' ');
        self.hdr = h;
        Ok(())
    }

    fn generate_header(&mut self) -> Result<(), Fatal> {
        match self.proto() {
            Proto::Auto => self.local_header(),
            Proto::Rfc3164 => self.rfc3164_header(),
            Proto::Rfc5424 => self.rfc5424_header()?,
        }
        Ok(())
    }

    // ---- socket layer ----

    fn unix_connect(&self, path: &[u8]) -> Result<(Conn, i32), io::Error> {
        let mask = self.opts.socket_type;
        let mut last: Option<io::Error> = None;
        let upath = Path::new(OsStr::from_bytes(path));
        if mask & TYPE_UDP != 0 {
            match UnixDatagram::unbound().and_then(|s| s.connect(upath).map(|_| s)) {
                Ok(s) => return Ok((Conn::UnixDgram(s), TYPE_UDP)),
                Err(e) => last = Some(e),
            }
        }
        if mask & TYPE_TCP != 0 {
            match UnixStream::connect(upath) {
                Ok(s) => return Ok((Conn::UnixStream(s), TYPE_TCP)),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::from_raw_os_error(0)))
    }

    /// `__logger_open` + `logger_open` tail (syslogfp/tag defaults done
    /// lazily in `prepare`).
    fn open_socket(&mut self) -> Result<(), Fatal> {
        if let Some(server) = self.opts.server.clone() {
            let port = self
                .opts
                .port
                .as_deref()
                .map(|p| String::from_utf8_lossy(p).into_owned());
            let server_s = String::from_utf8_lossy(&server).into_owned();
            match ffi::inet_connect(&server_s, port.as_deref(), self.opts.socket_type) {
                Ok((conn, ty)) => {
                    self.conn_type = ty;
                    self.fd = Some(match conn {
                        ffi::InetConn::Udp(s) => Conn::Udp(s),
                        ffi::InetConn::Tcp(s) => Conn::Tcp(s),
                    });
                    Ok(())
                }
                Err(e) => Err(Fatal(e.message(&server_s))),
            }
        } else {
            let path = self
                .opts
                .unix_socket
                .clone()
                .unwrap_or_else(|| b"/dev/log".to_vec());
            // `sizeof(sockaddr_un.sun_path)` == 108; C `errx`s before connect.
            if path.len() >= 108 {
                return Err(Fatal(format!(
                    "openlog {}: pathname too long",
                    String::from_utf8_lossy(&path)
                )));
            }
            match self.unix_connect(&path) {
                Ok((conn, ty)) => {
                    self.conn_type = ty;
                    self.fd = Some(conn);
                    Ok(())
                }
                Err(e) => {
                    if self.unix_errors_on() {
                        let errno = e.raw_os_error().unwrap_or(0);
                        let msg = ffi::errstr(errno);
                        Err(Fatal(format!(
                            "socket {}: {}",
                            String::from_utf8_lossy(&path),
                            String::from_utf8_lossy(&msg)
                        )))
                    } else {
                        self.fd = None;
                        Ok(())
                    }
                }
            }
        }
    }

    fn unix_errors_on(&self) -> bool {
        match self.opts.socket_errors {
            SocketErrors::Off => false,
            SocketErrors::On => true,
            SocketErrors::Auto => self.opts.noact || self.opts.stderr_printout || sd_booted(),
        }
    }

    /// `logger_reopen`: drop the fd and connect again.
    fn reopen(&mut self) -> Result<(), Fatal> {
        self.fd = None;
        self.open_socket()
    }

    /// `write_output`: build the wire image, send, mirror to stderr.
    /// C builds iovecs with `strlen`, so embedded NUL truncates.
    fn write_output(&mut self, msg_in: &[u8]) -> Result<(), Fatal> {
        if !self.opts.noact && self.fd.is_none() {
            self.reopen()?;
        }

        let nul = |b: &[u8]| b.iter().position(|&x| x == 0).unwrap_or(b.len());
        let hdr = &self.hdr[..nul(&self.hdr)];
        let msg = &msg_in[..nul(msg_in)];

        let mut wire: Vec<u8> = Vec::new();
        if self.opts.octet_count {
            wire.extend_from_slice(format!("{} ", hdr.len() + msg.len()).as_bytes());
        }
        wire.extend_from_slice(hdr);
        wire.extend_from_slice(msg);
        if self.conn_type == TYPE_TCP && !self.opts.octet_count {
            wire.push(b'\n');
        }

        if !self.opts.noact {
            if let Some(conn) = self.fd.as_mut() {
                if conn.send(&wire).is_err() {
                    // reconnect and retry once
                    self.fd = None;
                    self.reopen()?;
                    if let Some(conn) = self.fd.as_mut() {
                        if conn.send(&wire).is_err() {
                            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                            self.warn_send_failed(errno);
                        }
                    }
                }
            }
        }

        if self.opts.stderr_printout {
            let mut out = wire;
            if !out.ends_with(b"\n") {
                out.push(b'\n');
            }
            let _ = io::stderr().write_all(&out);
        }
        Ok(())
    }

    fn warn_send_failed(&self, errno: i32) {
        let msg = ffi::errstr(errno);
        eprintln!(
            "{}: send message failed: {}",
            self.prog,
            String::from_utf8_lossy(&msg)
        );
    }

    /// `xmalloc` failure diagnostic (`err(ENOMEM, "cannot allocate %zu bytes")`).
    fn alloc_fatal(size: usize) -> Fatal {
        Fatal(format!(
            "cannot allocate {size} bytes: Cannot allocate memory"
        ))
    }

    /// `logger_command_line`: join operands with ' ', chunk at max size.
    pub fn command_line(&mut self, args: &[Vec<u8>]) -> Result<(), Fatal> {
        let max = self.opts.max_message_size;
        // C: `xmalloc(max_message_size + 1)`
        let need = max.wrapping_add(1);
        let mut buf: Vec<u8> = Vec::new();
        if buf.try_reserve(need).is_err() {
            return Err(Self::alloc_fatal(need));
        }
        for arg in args {
            let len = arg.len();
            if buf.len() + len >= max && !buf.is_empty() {
                self.write_output(&buf)?;
                buf.clear();
            }
            if max < len {
                self.write_output(&arg[..max])?;
                continue;
            }
            if !buf.is_empty() {
                buf.push(b' ');
            }
            buf.extend_from_slice(arg);
        }
        if !buf.is_empty() {
            self.write_output(&buf)?;
        }
        Ok(())
    }

    /// `logger_stdin`: per-line processing with optional `<pri>` prefix.
    pub fn stdin_lines<R: Read>(&mut self, reader: R) -> Result<(), Fatal> {
        let default_pri = self.opts.pri;
        let max = self.opts.max_message_size;
        let mut src = ByteSrc::new(reader);
        // C: `xmalloc(max_message_size + 2 + 2)`
        let need = max.wrapping_add(4);
        let mut buf: Vec<u8> = Vec::new();
        if buf.try_reserve(need).is_err() {
            return Err(Self::alloc_fatal(need));
        }

        // `c` is `None` at EOF, mirroring `getchar()` returning EOF.
        let mut c = src.next();
        while let Some(first) = c {
            buf.clear();
            let mut ch = Some(first);
            if self.opts.prio_prefix && first == b'<' {
                let mut pri: i64 = 0;
                buf.push(first);
                // while (isdigit(c = getchar()) && pri <= 191)
                loop {
                    ch = src.next();
                    match ch {
                        Some(b) if is_digit(b) && pri <= 191 => {
                            buf.push(b);
                            pri = pri * 10 + i64::from(b - b'0');
                        }
                        _ => break,
                    }
                }
                // if (c != EOF && c != '\n') buf[i++] = c;
                if let Some(b) = ch {
                    if b != b'\n' {
                        buf.push(b);
                    }
                }
                // if (c == '>' && 0 <= pri && pri <= 191)
                if ch == Some(b'>') && (0..=191).contains(&pri) {
                    buf.clear();
                    if pri & LOG_FACMASK == 0 {
                        pri |= default_pri & LOG_FACMASK;
                    }
                    self.opts.pri = pri;
                } else {
                    self.opts.pri = default_pri;
                }
                // if (c != EOF && c != '\n') c = getchar();
                if let Some(b) = ch {
                    if b != b'\n' {
                        ch = src.next();
                    }
                }
            }
            // while (c != EOF && c != '\n' && i < max_message_size)
            while let Some(b) = ch {
                if b == b'\n' || buf.len() >= max {
                    break;
                }
                buf.push(b);
                ch = src.next();
            }
            // if (i > 0 || !skip_empty_lines)
            if !buf.is_empty() || !self.opts.skip_empty_lines {
                self.generate_header()?;
                self.write_output(&buf)?;
            }
            // if (c == '\n') c = getchar();
            if ch == Some(b'\n') {
                ch = src.next();
            }
            c = ch;
        }
        Ok(())
    }

    /// Top-level `main()` tail: connect, then argv-message or stdin path.
    pub fn run(&mut self, input: Input, message: Option<Vec<Vec<u8>>>) -> Result<(), Fatal> {
        // user-supplied SD-ID "timeQuality" disables the reserved element
        if self.opts.user_sds.iter().any(|sd| sd.id == b"timeQuality") {
            self.opts.rfc5424_tq = false;
        }

        // tag defaults to the login name (xgetlogin), else "<someone>"
        self.tag = match self.opts.tag.clone() {
            Some(t) => t,
            None => ffi::login_name().unwrap_or_else(|| b"<someone>".to_vec()),
        };

        self.open_socket()?;

        match message {
            Some(args) => {
                self.generate_header()?;
                self.command_line(&args)
            }
            None => match input {
                Input::Stdin => {
                    let stdin = io::stdin();
                    self.stdin_lines(stdin.lock())
                }
                Input::File(f) => self.stdin_lines(BufReader::new(f)),
            },
        }
    }
}

/// Byte-at-a-time reader mirroring `getchar()` on stdin.
struct ByteSrc<R: Read> {
    inner: BufReader<R>,
}

impl<R: Read> ByteSrc<R> {
    fn new(r: R) -> Self {
        ByteSrc {
            inner: BufReader::new(r),
        }
    }
    fn next(&mut self) -> Option<u8> {
        let mut b = [0u8; 1];
        match self.inner.read(&mut b) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(b[0]),
        }
    }
}

fn sd_booted() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

// ---- --journald support ----

/// `rtrim_whitespace`: strip trailing `isspace` bytes.
fn rtrim_whitespace(buf: &mut Vec<u8>) -> usize {
    while let Some(&b) = buf.last() {
        if is_space(b) {
            buf.pop();
        } else {
            break;
        }
    }
    buf.len()
}

/// `journald_entry`: read `FIELD=value` lines, merge `MESSAGE=` lines,
/// send one native-protocol datagram to the journal socket.
pub fn journald_entry<R: BufRead>(opts: &Opts, _prog: &str, mut reader: R) -> Result<(), Fatal> {
    let mut fields: Vec<Vec<u8>> = Vec::new();
    let mut msg_idx: Option<usize> = None;
    loop {
        let mut line = Vec::new();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let n = rtrim_whitespace(&mut line);
        if n == 0 {
            // C `break`s on the first blank/whitespace-only line.
            break;
        }
        if line.starts_with(b"MESSAGE=") {
            match msg_idx {
                None => {
                    msg_idx = Some(fields.len());
                    fields.push(line);
                }
                Some(mi) => {
                    let mut merged = fields[mi].clone();
                    merged.push(b'\n');
                    merged.extend_from_slice(&line[8..]);
                    fields[mi] = merged;
                }
            }
            continue;
        }
        fields.push(line);
    }

    let mut ret_ok = true;
    if !opts.noact {
        // `sd_journal_sendv(iovec, 0)` fails on an empty field set.
        ret_ok = !fields.is_empty() && journald_send(&fields).is_ok();
    }
    if opts.stderr_printout {
        let mut err = io::stderr();
        for f in &fields {
            let _ = err.write_all(f);
            let _ = err.write_all(b"\n");
        }
    }
    if !ret_ok {
        return Err(Fatal("journald entry could not be written".to_string()));
    }
    Ok(())
}

/// `sd_journal_sendv` equivalent: one datagram, each field `\n`-terminated.
fn journald_send(fields: &[Vec<u8>]) -> io::Result<()> {
    let sock = UnixDatagram::unbound()?;
    sock.connect("/run/systemd/journal/socket")?;
    let mut dgram = Vec::new();
    for f in fields {
        dgram.extend_from_slice(f);
        if !f.ends_with(b"\n") {
            dgram.push(b'\n');
        }
    }
    sock.send(&dgram)?;
    Ok(())
}

// ---- strtosize / strtoul helpers ----

/// `ul_strtou64` base-10 (`strtoul_or_err`): rejects negative values via
/// a `strtoimax` probe (ERANGE), then `strtoumax` with errno precedence
/// over trailing-garbage EINVAL.
pub fn strtoul_or_err(s: &[u8], errmesg: &str) -> Result<i64, String> {
    let einv = || format!("{errmesg}: '{}'", String::from_utf8_lossy(s));
    let erange = || {
        format!(
            "{errmesg}: '{}': Numerical result out of range",
            String::from_utf8_lossy(s)
        )
    };
    if s.is_empty() {
        return Err(einv());
    }
    // strtoimax probe: '-' followed by a nonzero value is ERANGE.
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    if i < s.len() && s[i] == b'-' {
        i += 1;
        let ds = i;
        let mut nz = false;
        while i < s.len() && is_digit(s[i]) {
            if s[i] != b'0' {
                nz = true;
            }
            i += 1;
        }
        if nz && i > ds {
            return Err(erange());
        }
    }
    let (v, end, range) = strtoumax_base(s, 10);
    if range {
        return Err(erange());
    }
    if end == 0 || end != s.len() {
        return Err(einv());
    }
    Ok(v as i64)
}

/// `strtoumax` for base 10 or 0 (auto-detect 0x/0 prefixes).
fn strtoumax_base(s: &[u8], base: u32) -> (u64, usize, bool) {
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let neg = i < s.len() && s[i] == b'-';
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        i += 1;
    }
    let radix = if base == 0 {
        if i + 1 < s.len() && s[i] == b'0' && (s[i + 1] == b'x' || s[i + 1] == b'X') {
            i += 2;
            16
        } else if i < s.len() && s[i] == b'0' {
            8
        } else {
            10
        }
    } else {
        base
    };
    let mut v: u64 = 0;
    let mut any = false;
    let mut range = false;
    while i < s.len() {
        let d = match (s[i] as char).to_digit(radix) {
            Some(d) => d as u64,
            None => break,
        };
        any = true;
        match v.checked_mul(radix as u64).and_then(|x| x.checked_add(d)) {
            Some(x) => v = x,
            None => {
                v = u64::MAX;
                range = true;
            }
        }
        i += 1;
    }
    if !any {
        return (0, 0, false);
    }
    if neg {
        v = v.wrapping_neg();
    }
    (v, i, range)
}

/// `strtosize_or_err` for `-S`: returns the byte limit or a formatted
/// fatal message body (`failed to parse message size: ...`).
pub fn strtosize_or_err(s: &[u8]) -> Result<usize, String> {
    match parse_size(s) {
        Ok(v) => Ok(v as usize),
        Err(errno) => {
            let msg = ffi::errstr(errno);
            if errno != 0 {
                Err(format!(
                    "failed to parse message size: '{}': {}",
                    String::from_utf8_lossy(s),
                    String::from_utf8_lossy(&msg)
                ))
            } else {
                Err(format!(
                    "failed to parse message size: '{}'",
                    String::from_utf8_lossy(s)
                ))
            }
        }
    }
}

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;

/// `parse_size`: `[0-9]+[.frac](K|M|G|T|P|E|Z|Y|k|m|g|t|p|e|z|y)[iB|B]?`
/// with 1024 base for bare/`iB` suffixes and 1000 for `B` suffixes.
fn parse_size(s: &[u8]) -> Result<u64, i32> {
    // skip leading whitespace; reject '-'
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    if i < s.len() && s[i] == b'-' {
        return Err(EINVAL);
    }
    if s.is_empty() {
        return Err(EINVAL);
    }

    let (x, end, range) = strtoumax_base(s, 0);
    if range {
        return Err(ERANGE);
    }
    if end == 0 {
        return Err(EINVAL);
    }
    let mut p = end;
    if p >= s.len() {
        return Ok(x);
    }

    // suffix parsing (check_suffix loop; '.' fraction handled inline)
    let mut frac: u64 = 0;
    let mut frac_div: u32 = 1; // 10^(frac_zeros + frac_digits)
    let mut base: u64 = 1024;

    let pwr: u32 = loop {
        // check_suffix
        let b1 = s.get(p + 1).copied();
        let b2 = s.get(p + 2).copied();
        let b3 = s.get(p + 3).copied();
        if b1 == Some(b'i') && matches!(b2, Some(b'B') | Some(b'b')) && b3.is_none() {
            base = 1024;
        } else if matches!(b1, Some(b'B') | Some(b'b')) && b2.is_none() {
            base = 1000;
        } else if b1.is_some() {
            // decimal fraction?
            if frac == 0 && s[p] == b'.' {
                let mut f = p + 1;
                let mut zeros = 0u32;
                while f < s.len() && s[f] == b'0' {
                    zeros += 1;
                    f += 1;
                }
                let fstart = f;
                let mut fv: u64 = 0;
                let mut fend = f;
                while fend < s.len() && is_digit(s[fend]) {
                    fv = fv
                        .saturating_mul(10)
                        .saturating_add((s[fend] - b'0') as u64);
                    fend += 1;
                }
                if fend == fstart {
                    // no digits after '.' → C sets end=fstr; suffix check
                    // resumes at the first non-digit position.
                    if fend >= s.len() {
                        return Err(EINVAL);
                    }
                    p = fend;
                    continue;
                }
                frac = fv;
                let digits = (fend - fstart) as u32;
                frac_div = 10u32.saturating_pow(zeros + digits);
                if frac != 0 && fend >= s.len() {
                    return Err(EINVAL); // frac without suffix
                }
                p = fend;
                continue;
            }
            return Err(EINVAL);
        }

        // suffix letter at s[p]
        let c = s[p];
        break match c {
            b'K' | b'k' => 1,
            b'M' | b'm' => 2,
            b'G' | b'g' => 3,
            b'T' | b't' => 4,
            b'P' | b'p' => 5,
            b'E' | b'e' => 6,
            b'Z' | b'z' => 7,
            b'Y' | b'y' => 8,
            _ => return Err(EINVAL),
        };
    };

    // do_scale_by_power(&x, base, pwr)
    let mut scaled = x;
    for _ in 0..pwr {
        scaled = match scaled.checked_mul(base) {
            Some(v) => v,
            None => return Err(ERANGE),
        };
    }
    if frac != 0 && pwr != 0 {
        // frac_base = base^pwr ; add frac_base * frac / frac_div
        let mut frac_base: u128 = 1;
        for _ in 0..pwr {
            frac_base = frac_base.saturating_mul(base as u128);
        }
        let add = frac_base * frac as u128 / frac_div as u128;
        scaled = match u128::from(scaled).checked_add(add) {
            Some(v) if v <= u128::from(u64::MAX) => v as u64,
            _ => return Err(ERANGE),
        };
    }
    Ok(scaled)
}
