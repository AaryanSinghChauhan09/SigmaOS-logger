//! Integration tests for SigmaOS-logger.

use sigmaos_logger::{parse_priority, rfc3164_line, rfc5424_line};

#[test]
fn priority_names() {
    assert_eq!(parse_priority("user.info").unwrap(), 14);
    assert_eq!(parse_priority("local0.err").unwrap(), 131);
    assert_eq!(parse_priority("kern.emerg").unwrap(), 0);
    assert_eq!(parse_priority("daemon").unwrap(), 29); // daemon.notice
    assert_eq!(parse_priority("13").unwrap(), 13);
    assert!(parse_priority("bogus.x").is_err());
    assert!(parse_priority("200").is_err());
}

#[test]
fn rfc3164_shape() {
    let line = rfc3164_line(14, "mytag", "hello");
    assert!(line.starts_with("<14>"));
    assert!(line.contains(" mytag[") && line.contains("]: hello"));
}

#[test]
fn rfc5424_shape() {
    let line = rfc5424_line(131, "rt", "err msg");
    assert!(line.starts_with("<131>1 "));
    assert!(line.contains(" rt - - [timeQuality"));
    assert!(line.ends_with("err msg"));
    // ISO timestamp with timezone offset
    assert!(line.contains('T') && line.contains('+'));
}
