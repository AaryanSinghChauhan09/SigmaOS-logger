//! Isolated libc FFI for SigmaOS-logger.
//!
//! The only module in this crate containing `unsafe`. It mirrors the
//! OS-interface helpers the reference `logger` relies on: `gethostname`,
//! `getpwuid`/`getuid` (the `xgetlogin` fallback chain), `getaddrinfo`
//! family resolution with `gai_strerror` texts, `socket`/`connect` for
//! the remote transport, and `strerror` for diagnostic strings.

#![allow(unsafe_code)]
#![allow(missing_docs)]

use std::ffi::{CStr, CString};
use std::io::{self, Write};
use std::mem;
use std::net::{TcpStream, UdpSocket};
use std::os::raw::{c_char, c_int, c_uint, c_void};
use std::os::unix::io::FromRawFd;

pub const AF_UNSPEC: i32 = 0;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_STREAM: i32 = 1;

#[repr(C)]
struct AddrInfo {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: u32,
    ai_addr: *mut c_void,
    ai_canonname: *mut c_char,
    ai_next: *mut AddrInfo,
}

unsafe extern "C" {
    fn gethostname(name: *mut c_char, len: usize) -> c_int;
    fn getuid() -> c_uint;
    fn getpwuid(uid: c_uint) -> *mut Passwd;
    fn getaddrinfo(
        node: *const c_char,
        service: *const c_char,
        hints: *const AddrInfo,
        res: *mut *mut AddrInfo,
    ) -> c_int;
    fn freeaddrinfo(res: *mut AddrInfo);
    fn gai_strerror(errcode: c_int) -> *const c_char;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn strerror(errnum: c_int) -> *const c_char;
    fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
}

/// glibc `struct tm` (x86_64 layout: 9 ints, pad, `tm_gmtoff`, `tm_zone`).
#[repr(C)]
pub struct Tm {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    pub tm_mon: i32,
    pub tm_year: i32,
    pub tm_wday: i32,
    pub tm_yday: i32,
    pub tm_isdst: i32,
    pub tm_gmtoff: i64,
    pub tm_zone: *mut c_char,
}

/// `localtime_r(3)` fields logger needs; `None` on failure.
pub struct LocalTime {
    /// `tm_year + 1900`.
    pub year: i64,
    /// `tm_mon + 1` (1..=12).
    pub month: u32,
    pub mday: u32,
    pub hour: u32,
    pub min: u32,
    pub sec: u32,
    /// `tm_gmtoff`: seconds east of UTC.
    pub gmtoff: i64,
}

/// `localtime_r` wrapper honouring `TZ` like the reference.
pub fn local_time(secs: i64) -> Option<LocalTime> {
    let mut tm: Tm = unsafe { mem::zeroed() };
    let r = unsafe { localtime_r(&secs, &mut tm) };
    if r.is_null() {
        return None;
    }
    Some(LocalTime {
        year: i64::from(tm.tm_year) + 1900,
        month: (tm.tm_mon + 1) as u32,
        mday: tm.tm_mday as u32,
        hour: tm.tm_hour as u32,
        min: tm.tm_min as u32,
        sec: tm.tm_sec as u32,
        gmtoff: tm.tm_gmtoff,
    })
}

#[repr(C)]
struct Passwd {
    pw_name: *mut c_char,
    pw_passwd: *mut c_char,
    pw_uid: c_uint,
    pw_gid: c_uint,
    pw_gecos: *mut c_char,
    pw_dir: *mut c_char,
    pw_shell: *mut c_char,
}

fn cstr_bytes(ptr: *const c_char) -> Option<Vec<u8>> {
    if ptr.is_null() {
        return None;
    }
    unsafe { Some(CStr::from_ptr(ptr).to_bytes().to_vec()) }
}

/// `gethostname(2)`; `None` on failure (matches `xgethostname` NULL).
pub fn hostname() -> Option<Vec<u8>> {
    let mut buf = [0i8; 256];
    let rc = unsafe { gethostname(buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return None;
    }
    cstr_bytes(buf.as_ptr())
}

/// `xgetlogin`: `getpwuid(getuid())->pw_name`, `None` when unavailable.
pub fn login_name() -> Option<Vec<u8>> {
    let uid = unsafe { getuid() };
    let pw = unsafe { getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    let name = cstr_bytes(unsafe { (*pw).pw_name });
    match name {
        Some(n) if !n.is_empty() => Some(n),
        _ => None,
    }
}

/// `strerror(errno)` as owned bytes.
pub fn errstr(errno: i32) -> Vec<u8> {
    let p = unsafe { strerror(errno) };
    cstr_bytes(p).unwrap_or_default()
}

/// Connected remote socket plus the transport kind that won.
pub enum InetConn {
    /// Connected UDP socket.
    Udp(UdpSocket),
    /// Connected TCP stream.
    Tcp(TcpStream),
}

impl InetConn {
    /// Single `sendmsg`-equivalent write; partial TCP writes count as
    /// success, matching the reference's `< 0` failure check.
    pub fn send(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            InetConn::Udp(s) => s.send(data),
            InetConn::Tcp(s) => s.write(data),
        }
    }
}

/// Fatal remote-connect failure, mirroring `errx` sites in `inet_socket`.
#[derive(Debug)]
pub enum InetError {
    /// `getaddrinfo` failed for this effective port string.
    Resolve { port: String, gai: String },
    /// Every permitted transport failed to `connect(2)`.
    Connect { port: String },
}

impl InetError {
    /// `errx` message body (without the `prog:` prefix).
    pub fn message(&self, server: &str) -> String {
        match self {
            InetError::Resolve { port, gai } => {
                format!("failed to resolve name {server} port {port}: {gai}")
            }
            InetError::Connect { port } => {
                format!("failed to connect to {server} port {port}")
            }
        }
    }
}

/// Mirror of `inet_socket()`: try UDP then TCP (per the `TYPE_*` mask),
/// `getaddrinfo` with `AF_UNSPEC`, first result only, fatal on resolve
/// failure, fall through to the next transport on `socket`/`connect`.
/// Returns the connected socket and the `TYPE_*` bit that won.
pub fn inet_connect(
    server: &str,
    port: Option<&str>,
    mask: i32,
) -> Result<(InetConn, i32), InetError> {
    const TYPE_UDP: i32 = 2;
    const TYPE_TCP: i32 = 4;

    let mut last_port = String::new();
    for want_tcp in [false, true] {
        let ty = if want_tcp { TYPE_TCP } else { TYPE_UDP };
        if mask & ty == 0 {
            continue;
        }
        let p = match port {
            Some(p) => p.to_string(),
            None if want_tcp => "syslog-conn".to_string(),
            None => "syslog".to_string(),
        };
        last_port = p.clone();

        let st = if want_tcp { SOCK_STREAM } else { SOCK_DGRAM };
        match addrinfo_connect(server, &p, st) {
            Ok(conn) => return Ok((conn, ty)),
            Err(AddrFail::Resolve(gai)) => {
                return Err(InetError::Resolve { port: p, gai });
            }
            Err(AddrFail::Connect) => continue,
        }
    }
    Err(InetError::Connect { port: last_port })
}

enum AddrFail {
    Resolve(String),
    Connect,
}

fn addrinfo_connect(server: &str, port: &str, socktype: i32) -> Result<InetConn, AddrFail> {
    let node = CString::new(server).map_err(|_| AddrFail::Connect)?;
    let service = CString::new(port).map_err(|_| AddrFail::Connect)?;

    let mut hints: AddrInfo = unsafe { mem::zeroed() };
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;

    let mut res: *mut AddrInfo = std::ptr::null_mut();
    let rc = unsafe { getaddrinfo(node.as_ptr(), service.as_ptr(), &hints, &mut res) };
    if rc != 0 {
        let msg = cstr_bytes(unsafe { gai_strerror(rc) })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        return Err(AddrFail::Resolve(msg));
    }
    if res.is_null() {
        unsafe { freeaddrinfo(res) };
        return Err(AddrFail::Connect);
    }

    // Only the first addrinfo result is used, like the reference.
    let first = unsafe { &*res };
    let family = first.ai_family;
    let protocol = first.ai_protocol;
    let addr = first.ai_addr;
    let addrlen = first.ai_addrlen;
    let socktype_real = first.ai_socktype;

    let mut fd = -1;
    let mut connected = false;
    if !addr.is_null() {
        fd = unsafe { socket(family, socktype_real, protocol) };
        if fd >= 0 {
            connected = unsafe { connect(fd, addr as *const c_void, addrlen) } == 0;
            if !connected {
                unsafe { close(fd) };
                fd = -1;
            }
        }
    }
    unsafe { freeaddrinfo(res) };

    if !connected || fd < 0 {
        return Err(AddrFail::Connect);
    }

    // Safety: `fd` is a fresh connected socket owned by us.
    let conn = unsafe {
        if socktype == SOCK_DGRAM {
            InetConn::Udp(UdpSocket::from_raw_fd(fd))
        } else {
            InetConn::Tcp(TcpStream::from_raw_fd(fd))
        }
    };
    Ok(conn)
}
