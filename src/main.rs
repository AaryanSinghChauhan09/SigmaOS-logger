//! logger — enter messages into the system log.

use sigmaos_logger::{
    collect_messages, default_tag, parse_priority, rfc3164_line, rfc5424_line_ex, send_local,
    send_tcp, send_udp, ComponentResult,
};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "logger [options] [<message>]

Enter messages into the system log.

Options:
  -p, --priority <prio>    message priority (facility.severity or 0-191)
  -t, --tag <tag>          message tag (default: user name)
  -f, --file <file>        log contents of file, one message per line
  -e, --skip-empty         skip empty lines from files
  -n, --server <name>      remote syslog server (UDP, RFC 5424)
  -P, --port <port>        remote server port (default 514)
  -T, --tcp                use TCP to remote server
  -d, --udp                use UDP to remote server (default)
  -u, --socket <path>      local syslog socket (default /dev/log)
      --rfc3164            use BSD syslog format even for remote
      --no-act             do everything except write the log
  -i                       include logger PID in tag
      --id[=<id>]          log the given id instead of pid
  -h, --help               display this help
  -V, --version            display version
";

struct Opts {
    pri: u8,
    tag: String,
    file: Option<PathBuf>,
    skip_empty: bool,
    server: Option<String>,
    port: u16,
    tcp: bool,
    socket: PathBuf,
    rfc3164: bool,
    no_act: bool,
    msgid: Option<String>,
}

fn main() -> ExitCode {
    let mut o = Opts {
        pri: 13, // user.notice
        tag: default_tag(),
        file: None,
        skip_empty: false,
        server: None,
        port: 514,
        tcp: false,
        socket: PathBuf::from("/dev/log"),
        rfc3164: false,
        no_act: false,
        msgid: None,
    };
    let mut msg_parts: Vec<String> = Vec::new();
    let mut i = 0usize;
    let argv: Vec<String> = env::args().skip(1).collect();
    while i < argv.len() {
        let a = &argv[i];
        let mut take = |i: &mut usize| -> Option<String> {
            *i += 1;
            argv.get(*i).cloned()
        };
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("logger (sigmaos) 0.1.0");
                return ExitCode::SUCCESS;
            }
            "-p" | "--priority" => match take(&mut i).and_then(|v| parse_priority(&v).ok()) {
                Some(p) => o.pri = p,
                None => {
                    eprintln!("logger: invalid priority");
                    return ExitCode::from(1);
                }
            },
            "-t" | "--tag" => match take(&mut i) {
                Some(t) => o.tag = t,
                None => return ExitCode::from(1),
            },
            "-f" | "--file" => match take(&mut i) {
                Some(f) => o.file = Some(PathBuf::from(f)),
                None => return ExitCode::from(1),
            },
            "-e" | "--skip-empty" => o.skip_empty = true,
            "-n" | "--server" => match take(&mut i) {
                Some(s) => o.server = Some(s),
                None => return ExitCode::from(1),
            },
            "-P" | "--port" => match take(&mut i).and_then(|v| v.parse::<u16>().ok()) {
                Some(p) => o.port = p,
                None => return ExitCode::from(1),
            },
            "-T" | "--tcp" => o.tcp = true,
            "-d" | "--udp" => o.tcp = false,
            "-u" | "--socket" => match take(&mut i) {
                Some(s) => o.socket = PathBuf::from(s),
                None => return ExitCode::from(1),
            },
            "--rfc3164" => o.rfc3164 = true,
            "--no-act" => o.no_act = true,
            "-i" => {}
            "--id" => {
                o.msgid = take(&mut i);
            }
            _ if a.starts_with("--id=") => {
                o.msgid = Some(a.trim_start_matches("--id=").to_string());
            }
            _ if a.starts_with('-') => {
                eprintln!("logger: invalid option -- '{}'", a.trim_start_matches('-'));
                return ExitCode::from(1);
            }
            _ => msg_parts.push(a.clone()),
        }
        i += 1;
    }

    let msg_arg = if msg_parts.is_empty() {
        None
    } else {
        Some(msg_parts.join(" "))
    };

    let messages = match collect_messages(o.file.as_deref(), msg_arg.as_deref()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("logger: {e}");
            return ExitCode::from(1);
        }
    };

    let result: ComponentResult<()> = (|| {
        for m in messages {
            if o.skip_empty && m.is_empty() {
                continue;
            }
            let line = if o.server.is_some() {
                if o.rfc3164 {
                    rfc3164_line(o.pri, &o.tag, &m)
                } else {
                    rfc5424_line_ex(o.pri, &o.tag, "-", o.msgid.as_deref().unwrap_or("-"), &m)
                }
            } else {
                rfc3164_line(o.pri, &o.tag, &m)
            };
            if o.no_act {
                println!("{line}");
                continue;
            }
            match &o.server {
                Some(srv) => {
                    if o.tcp {
                        send_tcp(&line, srv, o.port)?;
                    } else {
                        send_udp(&line, srv, o.port)?;
                    }
                }
                None => send_local(&line, &o.socket)?,
            }
        }
        Ok(())
    })();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("logger: {e}");
            ExitCode::from(1)
        }
    }
}
