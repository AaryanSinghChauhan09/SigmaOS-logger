//! logger — enter messages into the system log.
//!
//! Faithful port of util-linux `logger`: glibc `getopt_long` semantics
//! (permutation, clustering, unique-prefix abbreviations, optional
//! arguments), `pencode` priorities, RFC 3164/5424/6587 wire formats,
//! journald entries, and matching diagnostics.

use sigmaos_logger::ffi;
use sigmaos_logger::{
    journald_entry, pencode, strtosize_or_err, strtoul_or_err, valid_sd_id, valid_sd_param, Fatal,
    Input, Logger, Opts, Proto, SocketErrors, StructuredData, TYPE_TCP, TYPE_UDP,
};
use std::env;
use std::ffi::OsStr;
use std::io::BufReader;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process::ExitCode;

const USAGE: &str = "logger [options] [<message>]

Enter messages into the system log.

Options:
  -i                       log the logger command's PID
      --id[=<id>]          log the given <id>, or otherwise the PID
  -f, --file <file>        log the contents of this file
  -e, --skip-empty         do not log empty lines when processing files
      --no-act             do everything except the write the log
  -p, --priority <prio>    mark given message with this priority
      --octet-count        use rfc6587 octet counting
      --prio-prefix        look for a prefix on every line read from stdin
  -s, --stderr             output message to standard error as well
  -S, --size <size>        maximum size for a single message
  -t, --tag <tag>          mark every line with this tag
  -n, --server <name>      write to this remote syslog server
  -P, --port <port>        use this port for UDP or TCP connection
  -T, --tcp                use TCP only
  -d, --udp                use UDP only
      --rfc3164            use the obsolete BSD syslog protocol
      --rfc5424[=<snip>]   use the syslog protocol (the default for remote);
                           <snip> can be notime, or notq, and/or nohost
      --sd-id <id>         rfc5424 structured data ID
      --sd-param <data>    rfc5424 structured data name=value
      --msgid <msgid>      set rfc5424 message id field
  -u, --socket <socket>    write to this Unix socket
      --socket-errors[=<on|off|auto>]
                           print connection errors when using Unix sockets
      --journald[=<file>]  write journald entry
  -h, --help               display this help
  -V, --version            display version
";

// ---- getopt_long emulation ----

#[derive(Clone, Copy, PartialEq)]
enum ArgKind {
    None,
    Required,
    Optional,
}

struct LongOpt {
    name: &'static str,
    kind: ArgKind,
    val: i32,
}

const OPT_PRIO_PREFIX: i32 = 1000;
const OPT_JOURNALD: i32 = 1001;
const OPT_RFC3164: i32 = 1002;
const OPT_RFC5424: i32 = 1003;
const OPT_SOCKET_ERRORS: i32 = 1004;
const OPT_MSGID: i32 = 1005;
const OPT_NOACT: i32 = 1006;
const OPT_ID: i32 = 1007;
const OPT_SD_ID: i32 = 1008;
const OPT_SD_PARAM: i32 = 1009;
const OPT_OCTET_COUNT: i32 = 1010;
const OPT_H: i32 = b'h' as i32;
const OPT_V: i32 = b'V' as i32;
const OPT_E: i32 = b'e' as i32;
const OPT_S2: i32 = b's' as i32;
const OPT_I: i32 = b'i' as i32;
const OPT_D: i32 = b'd' as i32;
const OPT_T: i32 = b'T' as i32;
const OPT_F: i32 = b'f' as i32;
const OPT_P: i32 = b'p' as i32;
const OPT_T2: i32 = b't' as i32;
const OPT_U: i32 = b'u' as i32;
const OPT_S: i32 = b'S' as i32;
const OPT_N: i32 = b'n' as i32;
const OPT_P2: i32 = b'P' as i32;

// Order matches the reference `longopts[]` table (matters for the
// ambiguous-option possibility list).
const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: "id",
        kind: ArgKind::Optional,
        val: OPT_ID,
    },
    LongOpt {
        name: "stderr",
        kind: ArgKind::None,
        val: b's' as i32,
    },
    LongOpt {
        name: "file",
        kind: ArgKind::Required,
        val: b'f' as i32,
    },
    LongOpt {
        name: "no-act",
        kind: ArgKind::None,
        val: OPT_NOACT,
    },
    LongOpt {
        name: "priority",
        kind: ArgKind::Required,
        val: b'p' as i32,
    },
    LongOpt {
        name: "tag",
        kind: ArgKind::Required,
        val: b't' as i32,
    },
    LongOpt {
        name: "socket",
        kind: ArgKind::Required,
        val: b'u' as i32,
    },
    LongOpt {
        name: "socket-errors",
        kind: ArgKind::Required,
        val: OPT_SOCKET_ERRORS,
    },
    LongOpt {
        name: "udp",
        kind: ArgKind::None,
        val: b'd' as i32,
    },
    LongOpt {
        name: "tcp",
        kind: ArgKind::None,
        val: b'T' as i32,
    },
    LongOpt {
        name: "server",
        kind: ArgKind::Required,
        val: b'n' as i32,
    },
    LongOpt {
        name: "port",
        kind: ArgKind::Required,
        val: b'P' as i32,
    },
    LongOpt {
        name: "version",
        kind: ArgKind::None,
        val: b'V' as i32,
    },
    LongOpt {
        name: "help",
        kind: ArgKind::None,
        val: b'h' as i32,
    },
    LongOpt {
        name: "octet-count",
        kind: ArgKind::None,
        val: OPT_OCTET_COUNT,
    },
    LongOpt {
        name: "prio-prefix",
        kind: ArgKind::None,
        val: OPT_PRIO_PREFIX,
    },
    LongOpt {
        name: "rfc3164",
        kind: ArgKind::None,
        val: OPT_RFC3164,
    },
    LongOpt {
        name: "rfc5424",
        kind: ArgKind::Optional,
        val: OPT_RFC5424,
    },
    LongOpt {
        name: "size",
        kind: ArgKind::Required,
        val: b'S' as i32,
    },
    LongOpt {
        name: "msgid",
        kind: ArgKind::Required,
        val: OPT_MSGID,
    },
    LongOpt {
        name: "skip-empty",
        kind: ArgKind::None,
        val: b'e' as i32,
    },
    LongOpt {
        name: "sd-id",
        kind: ArgKind::Required,
        val: OPT_SD_ID,
    },
    LongOpt {
        name: "sd-param",
        kind: ArgKind::Required,
        val: OPT_SD_PARAM,
    },
    LongOpt {
        name: "journald",
        kind: ArgKind::Optional,
        val: OPT_JOURNALD,
    },
];

// "ef:ip:S:st:u:dTn:P:Vh"
const SHORTOPTS: &[u8] = b"ef:ip:S:st:u:dTn:P:Vh";

fn short_takes_arg(c: u8) -> bool {
    // find c in SHORTOPTS; arg if followed by ':'
    let mut i = 0;
    while i < SHORTOPTS.len() {
        if SHORTOPTS[i] == c {
            return SHORTOPTS.get(i + 1) == Some(&b':');
        }
        i += 1;
    }
    false
}

fn prog_name(argv0: &[u8]) -> String {
    let base = match argv0.iter().rposition(|&b| b == b'/') {
        Some(p) => &argv0[p + 1..],
        None => argv0,
    };
    String::from_utf8_lossy(base).into_owned()
}

fn try_help(prog: &str) -> ! {
    eprintln!("Try '{prog} --help' for more information.");
    std::process::exit(1);
}

struct Parser<'a> {
    args: &'a [Vec<u8>],
    i: usize,
    prog: &'a str,
}

/// One parsed option occurrence: option value + optional argument.
type Ev = (i32, Option<Vec<u8>>);

impl<'a> Parser<'a> {
    /// Advance and return the next argv element (for required args).
    fn next_arg(&mut self) -> Option<Vec<u8>> {
        let a = self.args.get(self.i).cloned();
        if a.is_some() {
            self.i += 1;
        }
        a
    }

    fn parse_long(&mut self, arg: &[u8]) -> Ev {
        // arg includes leading "--"
        let body = &arg[2..];
        let eq = body.iter().position(|&b| b == b'=');
        let (name, inline_val) = match eq {
            Some(p) => (&body[..p], Some(body[p + 1..].to_vec())),
            None => (body, None),
        };

        // exact match wins over prefix matches
        let mut matches: Vec<&LongOpt> = LONGOPTS
            .iter()
            .filter(|o| o.name.as_bytes() == name)
            .collect();
        if matches.is_empty() {
            matches = LONGOPTS
                .iter()
                .filter(|o| o.name.as_bytes().starts_with(name) && !name.is_empty())
                .collect();
        }
        if matches.is_empty() {
            eprintln!(
                "{}: unrecognized option '--{}'",
                self.prog,
                String::from_utf8_lossy(name)
            );
            try_help(self.prog);
        }
        if matches.len() > 1 {
            let list: Vec<String> = matches.iter().map(|o| format!("'--{}'", o.name)).collect();
            eprintln!(
                "{}: option '--{}' is ambiguous; possibilities: {}",
                self.prog,
                String::from_utf8_lossy(name),
                list.join(" ")
            );
            try_help(self.prog);
        }
        let opt = matches[0];
        match opt.kind {
            ArgKind::None => {
                if inline_val.is_some() {
                    eprintln!(
                        "{}: option '--{}' doesn't allow an argument",
                        self.prog, opt.name
                    );
                    try_help(self.prog);
                }
                (opt.val, None)
            }
            ArgKind::Required => {
                if let Some(v) = inline_val {
                    (opt.val, Some(v))
                } else {
                    match self.next_arg() {
                        Some(v) => (opt.val, Some(v)),
                        None => {
                            eprintln!(
                                "{}: option '--{}' requires an argument",
                                self.prog, opt.name
                            );
                            try_help(self.prog);
                        }
                    }
                }
            }
            ArgKind::Optional => (opt.val, inline_val),
        }
    }

    fn parse_shorts(&mut self, arg: &[u8]) -> Vec<Ev> {
        // arg includes leading '-'; not "--" (handled by caller)
        let mut out = Vec::new();
        let mut j = 1;
        while j < arg.len() {
            let c = arg[j];
            if !SHORTOPTS.contains(&c) {
                eprintln!("{}: invalid option -- '{}'", self.prog, c as char);
                try_help(self.prog);
            }
            if short_takes_arg(c) {
                let val = if j + 1 < arg.len() {
                    arg[j + 1..].to_vec()
                } else {
                    match self.next_arg() {
                        Some(v) => v,
                        None => {
                            eprintln!(
                                "{}: option requires an argument -- '{}'",
                                self.prog, c as char
                            );
                            try_help(self.prog);
                        }
                    }
                };
                out.push((c as i32, Some(val)));
                return out;
            }
            out.push((c as i32, None));
            j += 1;
        }
        out
    }

    /// Parse all argv[1..] with GNU getopt permutation.
    fn parse_all(&mut self) -> (Vec<Ev>, Vec<Vec<u8>>) {
        let mut events = Vec::new();
        let mut operands: Vec<Vec<u8>> = Vec::new();
        let mut end_opts = false;
        while self.i < self.args.len() {
            let arg = self.args[self.i].clone();
            self.i += 1;
            if end_opts {
                operands.push(arg);
                continue;
            }
            if arg == b"--" {
                end_opts = true;
                continue;
            }
            if arg.len() > 2 && arg.starts_with(b"--") {
                events.push(self.parse_long(&arg));
            } else if arg.len() > 1 && arg[0] == b'-' {
                events.extend(self.parse_shorts(&arg));
            } else {
                operands.push(arg);
            }
        }
        (events, operands)
    }
}

// ---- option handlers ----

fn bs(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn fatal(prog: &str, msg: String) -> ExitCode {
    eprintln!("{prog}: {msg}");
    ExitCode::from(1)
}

fn warnx(prog: &str, msg: &str) {
    eprintln!("{prog}: {msg}");
}

fn parse_rfc5424_flags(o: &mut Opts, arg: &[u8], prog: &str) {
    // `strtok(arg, ",")`: empty tokens are skipped entirely.
    for tok in arg.split(|&b| b == b',').filter(|t| !t.is_empty()) {
        match tok {
            b"notime" => {
                o.rfc5424_time = false;
                o.rfc5424_tq = false;
            }
            b"notq" => o.rfc5424_tq = false,
            b"nohost" => o.rfc5424_host = false,
            _ => warnx(
                prog,
                &format!("ignoring unknown option argument: {}", bs(tok)),
            ),
        }
    }
}

fn main() -> ExitCode {
    let argv0: Vec<u8> = env::args_os()
        .next()
        .map(|s| s.into_vec())
        .unwrap_or_else(|| b"logger".to_vec());
    let prog = prog_name(&argv0);

    let args: Vec<Vec<u8>> = env::args_os().skip(1).map(|s| s.into_vec()).collect();
    let mut p = Parser {
        args: &args,
        i: 0,
        prog: &prog,
    };
    let (events, operands) = p.parse_all();

    let mut o = Opts::default();
    let mut file_input: Option<std::fs::File> = None;
    let mut journald_file: Option<Option<std::fs::File>> = None;
    let mut unix_errors_mode = SocketErrors::Auto;

    for (val, arg) in events {
        match val {
            OPT_H => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            OPT_V => {
                println!("logger (sigmaos) 0.1.0");
                return ExitCode::SUCCESS;
            }
            OPT_E => o.skip_empty_lines = true,
            OPT_S2 => o.stderr_printout = true,
            OPT_I => o.pid = Some(i64::from(std::process::id())),
            OPT_D => o.socket_type = TYPE_UDP,
            OPT_T => o.socket_type = TYPE_TCP,
            OPT_NOACT => o.noact = true,
            OPT_OCTET_COUNT => o.octet_count = true,
            OPT_PRIO_PREFIX => o.prio_prefix = true,
            OPT_RFC3164 => o.proto = Proto::Rfc3164,
            OPT_RFC5424 => {
                o.proto = Proto::Rfc5424;
                if let Some(a) = arg {
                    parse_rfc5424_flags(&mut o, &a, &prog);
                }
            }
            OPT_F => {
                let path = arg.unwrap();
                match std::fs::File::open(OsStr::from_bytes(&path)) {
                    Ok(f) => file_input = Some(f),
                    Err(e) => {
                        let errno = e.raw_os_error().unwrap_or(0);
                        let msg = ffi::errstr(errno);
                        return fatal(
                            &prog,
                            format!("file {}: {}", bs(&path), String::from_utf8_lossy(&msg)),
                        );
                    }
                }
            }
            OPT_P => match pencode(&arg.unwrap()) {
                Ok(pri) => o.pri = pri,
                Err(msg) => return fatal(&prog, msg),
            },
            OPT_T2 => o.tag = Some(arg.unwrap()),
            OPT_U => o.unix_socket = Some(arg.unwrap()),
            OPT_S => match strtosize_or_err(&arg.unwrap()) {
                Ok(n) => o.max_message_size = n,
                Err(msg) => return fatal(&prog, msg),
            },
            OPT_N => o.server = Some(arg.unwrap()),
            OPT_P2 => o.port = Some(arg.unwrap()),
            OPT_MSGID => {
                let m = arg.unwrap();
                if m.contains(&b' ') {
                    return fatal(&prog, "--msgid cannot contain space".to_string());
                }
                o.msgid = Some(m);
            }
            OPT_ID => match arg {
                Some(a) => match strtoul_or_err(&a, "failed to parse id") {
                    // `ctl.pid` is `pid_t`: value truncates to 32 bits and
                    // 0 means "unset" (falsy in the C checks).
                    Ok(v) => {
                        let p32 = v as i32;
                        o.pid = if p32 == 0 { None } else { Some(i64::from(p32)) };
                    }
                    Err(msg) => return fatal(&prog, msg),
                },
                None => o.pid = Some(i64::from(std::process::id())),
            },
            OPT_SOCKET_ERRORS => {
                unix_errors_mode = match arg.unwrap().as_slice() {
                    b"off" => SocketErrors::Off,
                    b"on" => SocketErrors::On,
                    b"auto" => SocketErrors::Auto,
                    other => {
                        warnx(
                            &prog,
                            &format!("invalid argument: {}: using automatic errors", bs(other)),
                        );
                        SocketErrors::Auto
                    }
                };
            }
            OPT_SD_ID => {
                let id = arg.unwrap();
                if !valid_sd_id(&id) {
                    return fatal(&prog, format!("invalid structured data ID: '{}'", bs(&id)));
                }
                if o.user_sds.iter().any(|sd| sd.id == id) {
                    return fatal(
                        &prog,
                        format!("structured data ID '{}' is not unique", bs(&id)),
                    );
                }
                o.user_sds.push(StructuredData {
                    id,
                    params: Vec::new(),
                });
            }
            OPT_SD_PARAM => {
                let param = arg.unwrap();
                if !valid_sd_param(&param) {
                    return fatal(
                        &prog,
                        format!("invalid structured data parameter: '{}'", bs(&param)),
                    );
                }
                match o.user_sds.last_mut() {
                    None => {
                        return fatal(
                            &prog,
                            format!("--sd-id was not specified for --sd-param {}", bs(&param)),
                        );
                    }
                    Some(sd) => sd.params.push(param),
                }
            }
            OPT_JOURNALD => match arg {
                Some(path) => match std::fs::File::open(OsStr::from_bytes(&path)) {
                    Ok(f) => journald_file = Some(Some(f)),
                    Err(e) => {
                        let errno = e.raw_os_error().unwrap_or(0);
                        let msg = ffi::errstr(errno);
                        return fatal(
                            &prog,
                            format!(
                                "cannot open {}: {}",
                                bs(&path),
                                String::from_utf8_lossy(&msg)
                            ),
                        );
                    }
                },
                None => journald_file = Some(None),
            },
            _ => {}
        }
    }
    o.socket_errors = unix_errors_mode;

    if file_input.is_some() && !operands.is_empty() {
        warnx(
            &prog,
            "--file <file> and <message> are mutually exclusive, message is ignored",
        );
    }

    // --journald path returns before socket setup
    if let Some(jf) = journald_file {
        let res = match jf {
            Some(f) => journald_entry(&o, &prog, BufReader::new(f)),
            None => {
                let stdin = std::io::stdin();
                journald_entry(&o, &prog, stdin.lock())
            }
        };
        return match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(Fatal(msg)) => fatal(&prog, msg),
        };
    }

    let input = match file_input {
        Some(f) => Input::File(f),
        None => Input::Stdin,
    };
    let message = if operands.is_empty() {
        None
    } else {
        Some(operands)
    };

    let mut logger = Logger::new(o, prog.clone());
    match logger.run(input, message) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fatal(msg)) => fatal(&prog, msg),
    }
}
