//! SigmaOS-logger — syslog(3) client (util-linux/logger).
//!
//! Sends log messages to the local syslog socket (`/dev/log`,
//! RFC 3164 format) or a remote server (`-n`, RFC 5424 over UDP/TCP).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::io::{self, BufRead, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// I/O failure.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// Bad option/value.
    #[error("{0}")]
    Usage(String),
}

/// Result alias.
pub type ComponentResult<T> = Result<T, ComponentError>;

const FACILITIES: [(&str, u8); 20] = [
    ("kern", 0),
    ("user", 1),
    ("mail", 2),
    ("daemon", 3),
    ("auth", 4),
    ("syslog", 5),
    ("lpr", 6),
    ("news", 7),
    ("uucp", 8),
    ("cron", 9),
    ("authpriv", 10),
    ("ftp", 11),
    ("local0", 16),
    ("local1", 17),
    ("local2", 18),
    ("local3", 19),
    ("local4", 20),
    ("local5", 21),
    ("local6", 22),
    ("local7", 23),
];

const SEVERITIES: [(&str, u8); 8] = [
    ("emerg", 0),
    ("alert", 1),
    ("crit", 2),
    ("err", 3),
    ("warning", 4),
    ("notice", 5),
    ("info", 6),
    ("debug", 7),
];

/// Parse `facility.severity`, `facility`, `severity`, or numeric PRI.
pub fn parse_priority(s: &str) -> ComponentResult<u8> {
    if let Ok(n) = s.parse::<u8>() {
        if n <= 191 {
            return Ok(n);
        }
        return Err(ComponentError::Usage(format!("invalid priority '{s}'")));
    }
    let (fac, sev) = match s.split_once('.') {
        Some((f, v)) => (f, Some(v)),
        None => (s, None),
    };
    let f = FACILITIES
        .iter()
        .find(|(n, _)| *n == fac)
        .map(|(_, v)| *v)
        .ok_or_else(|| ComponentError::Usage(format!("unknown facility '{fac}'")))?;
    let sev_v = match sev {
        Some(v) => SEVERITIES
            .iter()
            .find(|(n, _)| *n == v)
            .map(|(_, x)| *x)
            .ok_or_else(|| ComponentError::Usage(format!("unknown severity '{v}'")))?,
        None => 5, // notice
    };
    Ok(f * 8 + sev_v)
}

/// Hostname from `/proc/sys/kernel/hostname` (fallback "localhost").
pub fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "localhost".into())
}

/// Current uid name for the default tag.
pub fn default_tag() -> String {
    std::env::var("USER").unwrap_or_else(|_| "unknown".into())
}

// ---- minimal civil-time + TZif local offset (same approach as `last`) ----

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn be64(b: &[u8], o: usize) -> i64 {
    i64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

fn tz_offset(secs: i64) -> i64 {
    use std::sync::OnceLock;
    static OFF: OnceLock<Option<(Vec<i64>, Vec<u8>, Vec<i64>)>> = OnceLock::new();
    let data = OFF.get_or_init(|| {
        let d = fs::read("/etc/localtime").ok()?;
        if d.len() < 44 || &d[0..4] != b"TZif" {
            return None;
        }
        let ver = d[4];
        let tc = be32(&d, 32) as usize; // timecnt (offset 32 in header)
        let tyc = be32(&d, 36) as usize; // typecnt
        let lc = be32(&d, 28) as usize; // leapcnt
        let scc = be32(&d, 24) as usize; // isstdcnt
        let icc = be32(&d, 20) as usize; // isutcnt
        let chc = be32(&d, 40) as usize; // charcnt
        if ver == 0 {
            return parse_tz_block(&d, 44, tc, tyc, lc, scc, icc, chc, false);
        }
        let v1 = tc * 5 + tyc * 6 + chc + lc * 8 + scc + icc;
        let h2 = 44 + v1;
        if d.len() < h2 + 44 {
            return parse_tz_block(&d, 44, tc, tyc, lc, scc, icc, chc, false);
        }
        let tc2 = be32(&d, h2 + 32) as usize;
        let ty2 = be32(&d, h2 + 36) as usize;
        let lc2 = be32(&d, h2 + 28) as usize;
        let sc2 = be32(&d, h2 + 24) as usize;
        let ic2 = be32(&d, h2 + 20) as usize;
        let ch2 = be32(&d, h2 + 40) as usize;
        parse_tz_block(&d, h2 + 44, tc2, ty2, lc2, sc2, ic2, ch2, true)
    });
    let Some((times, idx, offs)) = data else {
        return 0;
    };
    if offs.is_empty() {
        return 0;
    }
    let pos = times.partition_point(|&x| x <= secs);
    let ti = if pos == 0 {
        idx.first().copied().unwrap_or(0) as usize
    } else {
        idx[pos - 1] as usize
    };
    offs.get(ti).copied().unwrap_or(0)
}

fn parse_tz_block(
    d: &[u8],
    mut off: usize,
    timecnt: usize,
    typecnt: usize,
    leapcnt: usize,
    stdcnt: usize,
    isutcnt: usize,
    charcnt: usize,
    wide: bool,
) -> Option<(Vec<i64>, Vec<u8>, Vec<i64>)> {
    let tsz = if wide { 8 } else { 4 };
    let mut times = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        times.push(if wide {
            be64(d, off)
        } else {
            i64::from(i32::from_be_bytes(d[off..off + 4].try_into().unwrap()))
        });
        off += tsz;
    }
    let idx: Vec<u8> = d[off..off + timecnt].to_vec();
    off += timecnt;
    let mut offs = Vec::with_capacity(typecnt);
    for _ in 0..typecnt {
        offs.push(i64::from(i32::from_be_bytes(
            d[off..off + 4].try_into().unwrap(),
        )));
        off += 6;
    }
    off += charcnt + leapcnt * (if wide { 12 } else { 8 }) + stdcnt + isutcnt;
    let _ = off;
    Some((times, idx, offs))
}

fn civil(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

const MONTHS3: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// RFC 3164 timestamp `Dec  9 18:20:48` (local).
pub fn rfc3164_time(secs: i64, _usec: i64) -> String {
    let lt = secs + tz_offset(secs);
    let (_y, m, d, h, mi, s) = civil(lt);
    format!(
        "{} {:2} {:02}:{:02}:{:02}",
        MONTHS3[(m - 1) as usize],
        d,
        h,
        mi,
        s
    )
}

/// RFC 5424 timestamp `2026-12-09T18:20:48.245248+05:30` (local).
pub fn rfc5424_time(secs: i64, usec: i64) -> String {
    let off = tz_offset(secs);
    let lt = secs + off;
    let (y, m, d, h, mi, s) = civil(lt);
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

/// RFC 3164 syslog line for the local socket.
pub fn rfc3164_line(pri: u8, tag: &str, msg: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!(
        "<{}>{} {}[{}]: {}",
        pri,
        rfc3164_time(now.as_secs() as i64, now.subsec_micros() as i64),
        tag,
        std::process::id(),
        msg
    )
}

/// RFC 5424 syslog line for remote servers.
pub fn rfc5424_line(pri: u8, tag: &str, msg: &str) -> String {
    rfc5424_line_ex(pri, tag, "-", "-", msg)
}

/// RFC 5424 line with explicit PROCID and MSGID fields.
pub fn rfc5424_line_ex(pri: u8, tag: &str, procid: &str, msgid: &str, msg: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!(
        "<{}>1 {} {} {} {} {} [timeQuality tzKnown=\"1\" isSynced=\"0\"] {}",
        pri,
        rfc5424_time(now.as_secs() as i64, now.subsec_micros() as i64),
        hostname(),
        tag,
        procid,
        msgid,
        msg
    )
}

/// Send one datagram to the local syslog socket.
pub fn send_local(line: &str, socket: &Path) -> ComponentResult<()> {
    let sock = UnixDatagram::unbound()?;
    sock.send_to(line.as_bytes(), socket)?;
    Ok(())
}

/// Send one datagram to a remote UDP syslog server.
pub fn send_udp(line: &str, server: &str, port: u16) -> ComponentResult<()> {
    let s = UdpSocket::bind("0.0.0.0:0")?;
    s.send_to(line.as_bytes(), format!("{server}:{port}"))?;
    Ok(())
}

/// Send one message over TCP (RFC 6587 octet-counted? plain line).
pub fn send_tcp(line: &str, server: &str, port: u16) -> ComponentResult<()> {
    let mut s = TcpStream::connect(format!("{server}:{port}"))?;
    s.write_all(line.as_bytes())?;
    s.write_all(b"\n")?;
    Ok(())
}

/// Collect log messages: file lines, stdin lines, or argv message.
pub fn collect_messages(
    file: Option<&Path>,
    args_msg: Option<&str>,
) -> ComponentResult<Vec<String>> {
    if let Some(p) = file {
        let f = fs::File::open(p)?;
        let mut out = Vec::new();
        for line in io::BufReader::new(f).lines() {
            out.push(line?);
        }
        return Ok(out);
    }
    if let Some(m) = args_msg {
        return Ok(vec![m.to_string()]);
    }
    let stdin = io::stdin();
    let mut out = Vec::new();
    for line in stdin.lock().lines() {
        out.push(line?);
    }
    Ok(out)
}
