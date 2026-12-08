//! Parsers for options that have their own syntax in OpenSSH's `readconf.c`.

use std::str::FromStr;
use std::time::Duration;

use super::{SshConfigParser, SshParserError, SshParserResult};
use crate::{
    AddKeysToAgent, ControlPersist, EscapeChar, FingerprintHash, ForwardAgent, ForwardListen,
    IpQos, LocalForward, LogFacility, LogLevel, ObscureKeystrokeTiming, RekeyLimit, SetEnv,
    StreamLocalBindMask, TunnelDevice, TunnelId,
};

/// DiffServ names accepted by `IPQoS`, from the `ipqos[]` table of OpenSSH's `misc.c`.
const IPQOS_NAMES: &[&str] = &[
    "af11",
    "af12",
    "af13",
    "af21",
    "af22",
    "af23",
    "af31",
    "af32",
    "af33",
    "af41",
    "af42",
    "af43",
    "cs0",
    "cs1",
    "cs2",
    "cs3",
    "cs4",
    "cs5",
    "cs6",
    "cs7",
    "ef",
    "le",
    "lowdelay",
    "throughput",
    "reliability",
    "none",
];

/// The first argument, or [`SshParserError::MissingArgument`].
fn first(args: &[String]) -> SshParserResult<&String> {
    args.first().ok_or(SshParserError::MissingArgument)
}

/// Convert an OpenSSH time to a [`Duration`], like `convtime()` does.
fn time(arg: &str) -> SshParserResult<Duration> {
    SshConfigParser::convert_time(arg)
        .map(Duration::from_secs)
        .ok_or(SshParserError::ExpectedTime)
}

fn unsupported<T>(arg: &str) -> SshParserResult<T> {
    Err(SshParserError::UnsupportedValue(arg.to_string()))
}

/// OpenSSH permits one or more ASCII letters, digits, or underscores.
fn valid_env_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// OpenSSH accepts a TCP service from the system services database as a port.
fn valid_remote_open_port(port: &str) -> bool {
    if port == "*" {
        return true;
    }
    if let Ok(number) = port.parse::<u16>() {
        return number > 0;
    }
    #[cfg(windows)]
    let services_path =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default())
            .join("System32/drivers/etc/services");
    #[cfg(not(windows))]
    let services_path = "/etc/services";
    std::fs::read_to_string(services_path).is_ok_and(|services| {
        services.lines().any(|line| {
            let mut fields = line
                .split('#')
                .next()
                .unwrap_or_default()
                .split_ascii_whitespace();
            let Some(name) = fields.next() else {
                return false;
            };
            fields.next().is_some_and(|number| number.ends_with("/tcp"))
                && (name == port || fields.any(|alias| alias == port))
        })
    })
}

/// Parse a decimal, `0x` hexadecimal, or leading-`0` octal number, like `strtol` with base 0.
fn parse_c_integer(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if s.len() > 1 && s.starts_with('0') {
        u32::from_str_radix(&s[1..], 8).ok()
    } else {
        u32::from_str(s).ok()
    }
}

/// Parse a size with an optional `K`, `M`, `G`, `T`, `P`, or `E` suffix, like `scan_scaled()`.
fn scan_scaled(s: &str) -> Option<u64> {
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (number, suffix) = s.split_at(split);
    let multiplier: u64 = match suffix.to_ascii_uppercase().as_str() {
        "" => 1,
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        "P" => 1 << 50,
        "E" => 1 << 60,
        _ => return None,
    };
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty() {
        return None;
    }
    let mut bytes = whole.parse::<u64>().ok()?.checked_mul(multiplier)?;
    if !fraction.is_empty() {
        let fraction: f64 = format!("0.{fraction}").parse().ok()?;
        bytes = bytes.checked_add((fraction * multiplier as f64) as u64)?;
    }
    Some(bytes)
}

fn parse_tunnel_id(s: &str) -> Option<TunnelId> {
    if s == "any" {
        return Some(TunnelId::Any);
    }
    let id = u32::from_str(s).ok()?;
    (id <= 0x7fff_ffff).then_some(TunnelId::Id(id))
}

impl SshConfigParser {
    pub(crate) fn parse_canonical_domains(args: Vec<String>) -> SshParserResult<Vec<String>> {
        let mut domains = Self::parse_string_list(args)?;
        for domain in &mut domains {
            if !domain.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                || domain.contains("..")
                || !domain
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
            {
                return unsupported(domain);
            }
            domain.make_ascii_lowercase();
            if domain.ends_with('.') {
                domain.pop();
            }
        }
        Ok(domains)
    }

    pub(crate) fn parse_permitted_cnames(args: Vec<String>) -> SshParserResult<Vec<String>> {
        let mut entries = Self::parse_string_list(args)?;
        for entry in &mut entries {
            if entry != "*"
                && !entry.eq_ignore_ascii_case("none")
                && !entry
                    .split_once(':')
                    .is_some_and(|(_, targets)| !targets.is_empty())
            {
                return unsupported(entry);
            }
            entry.make_ascii_lowercase();
        }
        Ok(entries)
    }

    pub(crate) fn parse_channel_timeouts(args: Vec<String>) -> SshParserResult<Vec<String>> {
        let entries = Self::parse_string_list(args)?;
        for entry in &entries {
            if !entry.eq_ignore_ascii_case("none")
                && !entry.split_once('=').is_some_and(|(pattern, timeout)| {
                    !pattern.is_empty() && Self::convert_time(timeout).is_some()
                })
            {
                return unsupported(entry);
            }
        }
        Ok(entries)
    }

    pub(crate) fn parse_permit_remote_open(args: Vec<String>) -> SshParserResult<Vec<String>> {
        let entries = Self::parse_string_list(args)?;
        for entry in &entries {
            if entry.eq_ignore_ascii_case("none")
                || (entries.len() == 1 && entry.eq_ignore_ascii_case("any"))
            {
                continue;
            }
            let host_port = if let Some(bracketed) = entry.strip_prefix('[') {
                bracketed
                    .split_once(']')
                    .and_then(|(host, tail)| tail.strip_prefix(':').map(|port| (host, port)))
            } else {
                entry
                    .split_once(':')
                    .filter(|(host, _)| !host.contains('/'))
            };
            if !host_port.is_some_and(|(_, port)| valid_remote_open_port(port)) {
                return unsupported(entry);
            }
        }
        Ok(entries)
    }

    pub(crate) fn parse_send_env(args: Vec<String>) -> SshParserResult<Vec<String>> {
        if args.is_empty() {
            return Err(SshParserError::MissingArgument);
        }
        if let Some(invalid) = args.iter().find(|arg| arg.is_empty() || arg.contains('=')) {
            return unsupported(invalid);
        }
        Ok(args)
    }

    /// Parse `AddKeysToAgent`: `yes`, `no`, `ask`, `confirm [lifetime]`, or a lifetime.
    pub(crate) fn parse_add_keys_to_agent(args: Vec<String>) -> SshParserResult<AddKeysToAgent> {
        if let Some(extra) = args.get(2) {
            return unsupported(extra);
        }
        let arg = first(&args)?;
        let lifetime = args.get(1);
        let keyword = |name: &str| arg.eq_ignore_ascii_case(name);

        if keyword("yes") || keyword("true") {
            return match lifetime {
                None => Ok(AddKeysToAgent::Yes { lifetime: None }),
                Some(_) => unsupported(arg),
            };
        }
        if keyword("no") || keyword("false") {
            return match lifetime {
                None => Ok(AddKeysToAgent::No),
                Some(_) => unsupported(arg),
            };
        }
        if keyword("ask") {
            return match lifetime {
                None => Ok(AddKeysToAgent::Ask),
                Some(_) => unsupported(arg),
            };
        }
        if keyword("confirm") {
            let lifetime = lifetime.map(|lifetime| time(lifetime)).transpose()?;
            return Ok(AddKeysToAgent::Confirm { lifetime });
        }
        match lifetime {
            None => Ok(AddKeysToAgent::Yes {
                lifetime: Some(time(arg)?),
            }),
            Some(_) => unsupported(arg),
        }
    }

    /// Parse `ForwardAgent`: `yes`, `no`, or the path or variable of an agent socket.
    pub(crate) fn parse_forward_agent(args: Vec<String>) -> SshParserResult<ForwardAgent> {
        let arg = Self::one_arg(&args)?;
        if arg.eq_ignore_ascii_case("yes") || arg.eq_ignore_ascii_case("true") {
            Ok(ForwardAgent::Yes)
        } else if arg.eq_ignore_ascii_case("no") || arg.eq_ignore_ascii_case("false") {
            Ok(ForwardAgent::No)
        } else if arg
            .strip_prefix('$')
            .is_some_and(|name| !name.starts_with('{') && !valid_env_name(name))
        {
            unsupported(arg)
        } else {
            Ok(ForwardAgent::Socket(arg.clone()))
        }
    }

    /// Parse `ControlPersist`: `yes`, `no`, or a time.
    pub(crate) fn parse_control_persist(args: Vec<String>) -> SshParserResult<ControlPersist> {
        let arg = Self::one_arg(&args)?;
        match arg.as_str() {
            "yes" | "true" => Ok(ControlPersist::Yes),
            "no" | "false" => Ok(ControlPersist::No),
            _ => Ok(ControlPersist::Timeout(time(arg)?)),
        }
    }

    /// Parse `EscapeChar`: `none`, a character, or `^` and a character in `@` to `DEL`.
    pub(crate) fn parse_escape_char(args: Vec<String>) -> SshParserResult<EscapeChar> {
        let arg = Self::one_arg(&args)?;
        if arg == "none" {
            return Ok(EscapeChar::None);
        }
        let mut chars = arg.chars();
        match (chars.next(), chars.next(), chars.next()) {
            (Some(c), None, _) => Ok(EscapeChar::Char(c)),
            (Some('^'), Some(c), None) if (64..128).contains(&(c as u32)) => {
                Ok(EscapeChar::Char(((c as u8) & 31) as char))
            }
            _ => unsupported(arg),
        }
    }

    /// Parse `FingerprintHash`.
    pub(crate) fn parse_fingerprint_hash(args: Vec<String>) -> SshParserResult<FingerprintHash> {
        let arg = Self::one_arg(&args)?;
        match arg.to_ascii_lowercase().as_str() {
            "md5" => Ok(FingerprintHash::Md5),
            "sha1" => Ok(FingerprintHash::Sha1),
            "sha256" => Ok(FingerprintHash::Sha256),
            "sha384" => Ok(FingerprintHash::Sha384),
            "sha512" => Ok(FingerprintHash::Sha512),
            _ => unsupported(arg),
        }
    }

    /// Parse `IPQoS`: one or two classes, each a DiffServ name or a number from 0 to 255.
    pub(crate) fn parse_ip_qos(args: Vec<String>) -> SshParserResult<IpQos> {
        let interactive = first(&args)?;
        if let Some(extra) = args.get(2) {
            return unsupported(extra);
        }
        for arg in &args {
            let name = IPQOS_NAMES
                .iter()
                .any(|name| arg.eq_ignore_ascii_case(name));
            if !name && !parse_c_integer(arg).is_some_and(|value| value <= 255) {
                return unsupported(arg);
            }
        }
        Ok(IpQos {
            interactive: interactive.clone(),
            bulk: args.get(1).cloned(),
        })
    }

    /// Parse `SyslogFacility`.
    pub(crate) fn parse_log_facility(args: Vec<String>) -> SshParserResult<LogFacility> {
        let arg = Self::one_arg(&args)?;
        match arg.to_ascii_uppercase().as_str() {
            "DAEMON" => Ok(LogFacility::Daemon),
            "USER" => Ok(LogFacility::User),
            "AUTH" => Ok(LogFacility::Auth),
            "AUTHPRIV" => Ok(LogFacility::AuthPriv),
            "LOCAL0" => Ok(LogFacility::Local0),
            "LOCAL1" => Ok(LogFacility::Local1),
            "LOCAL2" => Ok(LogFacility::Local2),
            "LOCAL3" => Ok(LogFacility::Local3),
            "LOCAL4" => Ok(LogFacility::Local4),
            "LOCAL5" => Ok(LogFacility::Local5),
            "LOCAL6" => Ok(LogFacility::Local6),
            "LOCAL7" => Ok(LogFacility::Local7),
            _ => unsupported(arg),
        }
    }

    /// Parse `LogLevel`.
    pub(crate) fn parse_log_level(args: Vec<String>) -> SshParserResult<LogLevel> {
        let arg = Self::one_arg(&args)?;
        match arg.to_ascii_uppercase().as_str() {
            "QUIET" => Ok(LogLevel::Quiet),
            "FATAL" => Ok(LogLevel::Fatal),
            "ERROR" => Ok(LogLevel::Error),
            "INFO" => Ok(LogLevel::Info),
            "VERBOSE" => Ok(LogLevel::Verbose),
            "DEBUG" | "DEBUG1" => Ok(LogLevel::Debug1),
            "DEBUG2" => Ok(LogLevel::Debug2),
            "DEBUG3" => Ok(LogLevel::Debug3),
            _ => unsupported(arg),
        }
    }

    /// Parse `ObscureKeystrokeTiming`: `yes`, `no`, or `interval:N` with N from 1 to 1000.
    pub(crate) fn parse_obscure_keystroke_timing(
        args: Vec<String>,
    ) -> SshParserResult<ObscureKeystrokeTiming> {
        let arg = Self::one_arg(&args)?;
        match arg.as_str() {
            "yes" | "true" => Ok(ObscureKeystrokeTiming::Yes),
            "no" | "false" => Ok(ObscureKeystrokeTiming::No),
            _ => match arg
                .strip_prefix("interval:")
                .and_then(|interval| u32::from_str(interval).ok())
            {
                Some(interval) if (1..=1000).contains(&interval) => {
                    Ok(ObscureKeystrokeTiming::Interval(interval))
                }
                _ => unsupported(arg),
            },
        }
    }

    /// Parse `RekeyLimit`: `default` or a size, then an optional time or `none`.
    pub(crate) fn parse_rekey_limit(args: Vec<String>) -> SshParserResult<RekeyLimit> {
        if let Some(extra) = args.get(2) {
            return unsupported(extra);
        }
        let arg = first(&args)?;
        let bytes = if arg == "default" {
            None
        } else {
            match scan_scaled(arg) {
                Some(bytes) if bytes == 0 || bytes >= 16 => Some(bytes),
                _ => return unsupported(arg),
            }
        };
        let interval = match args.get(1).map(String::as_str) {
            None | Some("none") => None,
            Some(interval) => Some(time(interval)?),
        };
        Ok(RekeyLimit { bytes, interval })
    }

    /// Parse `SetEnv`: `NAME=value` pairs, where the first pair of a name wins.
    pub(crate) fn parse_set_env(args: Vec<String>) -> SshParserResult<SetEnv> {
        if args.is_empty() {
            return Err(SshParserError::MissingArgument);
        }
        let mut pairs: Vec<(String, String)> = Vec::new();
        for arg in &args {
            let Some((name, value)) = arg.split_once('=') else {
                return unsupported(arg);
            };
            if !pairs.iter().any(|(existing, _)| existing == name) {
                pairs.push((name.to_string(), Self::unquote_argument(value)));
            }
        }
        Ok(SetEnv(pairs))
    }

    /// Parse `StreamLocalBindMask`: an octal number from 0 to `0o777`.
    pub(crate) fn parse_stream_local_bind_mask(
        args: Vec<String>,
    ) -> SshParserResult<StreamLocalBindMask> {
        let arg = Self::one_arg(&args)?;
        match u32::from_str_radix(arg, 8) {
            Ok(mask) if mask <= 0o777 => Ok(StreamLocalBindMask(mask)),
            _ => unsupported(arg),
        }
    }

    /// Parse `TunnelDevice`: `local[:remote]`, each `any` or a device number.
    pub(crate) fn parse_tunnel_device(args: Vec<String>) -> SshParserResult<TunnelDevice> {
        let arg = Self::one_arg(&args)?;
        let (local, remote) = match arg.split_once(':') {
            Some((local, remote)) => (local, Some(remote)),
            None => (arg.as_str(), None),
        };
        let Some(local) = parse_tunnel_id(local) else {
            return unsupported(arg);
        };
        let remote = match remote {
            Some(remote) => match parse_tunnel_id(remote) {
                Some(remote) => Some(remote),
                None => return unsupported(arg),
            },
            None => None,
        };
        Ok(TunnelDevice { local, remote })
    }

    /// Parse `LocalForward`: a listen side and a destination.
    pub(crate) fn parse_local_forward(args: Vec<String>) -> SshParserResult<LocalForward> {
        if let [listen, destination] = args.as_slice()
            && let Some(listen) = Self::parse_forward_listen(listen)
            && let Some(destination) = Self::parse_forward_destination(destination)
        {
            return Ok(LocalForward::new(listen, destination));
        }
        Err(SshParserError::InvalidForward(args))
    }

    /// Parse `DynamicForward`: a listen side.
    pub(crate) fn parse_dynamic_forward(args: Vec<String>) -> SshParserResult<ForwardListen> {
        if let [listen] = args.as_slice()
            && let Some(listen) = Self::parse_forward_listen(listen)
        {
            return Ok(listen);
        }
        Err(SshParserError::InvalidForward(args))
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::{Debug, Display};
    use std::path::PathBuf;
    use std::time::Duration;

    use pretty_assertions::assert_eq;

    use super::*;
    use crate::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    /// Each input parses to its value, and the value's `Display` parses back to it.
    fn assert_values<T: PartialEq + Debug + Display>(
        parse: fn(Vec<String>) -> SshParserResult<T>,
        cases: &[(&str, T)],
    ) {
        for (input, expected) in cases {
            assert_eq!(&parse(args(input)).unwrap(), expected, "input {input}");
            let shown = expected.to_string();
            assert_eq!(&parse(args(&shown)).unwrap(), expected, "display {shown}");
        }
    }

    fn assert_rejected<T: Debug>(parse: fn(Vec<String>) -> SshParserResult<T>, inputs: &[&str]) {
        for input in inputs {
            assert!(parse(args(input)).is_err(), "input {input:?}");
        }
    }

    fn secs(s: u64) -> Option<Duration> {
        Some(Duration::from_secs(s))
    }

    #[test]
    fn should_parse_add_keys_to_agent() {
        let parse = SshConfigParser::parse_add_keys_to_agent;
        assert_values(
            parse,
            &[
                ("YES", AddKeysToAgent::Yes { lifetime: None }),
                ("false", AddKeysToAgent::No),
                ("ask", AddKeysToAgent::Ask),
                ("confirm", AddKeysToAgent::Confirm { lifetime: None }),
                (
                    "confirm 5m",
                    AddKeysToAgent::Confirm {
                        lifetime: secs(300),
                    },
                ),
                (
                    "1h",
                    AddKeysToAgent::Yes {
                        lifetime: secs(3600),
                    },
                ),
            ],
        );
        assert_rejected(parse, &["", "maybe", "yes 5m", "confirm 5x"]);
    }

    #[test]
    fn should_parse_forward_agent() {
        let parse = SshConfigParser::parse_forward_agent;
        assert_values(
            parse,
            &[
                ("True", ForwardAgent::Yes),
                ("no", ForwardAgent::No),
                (
                    "/tmp/agent.sock",
                    ForwardAgent::Socket("/tmp/agent.sock".to_string()),
                ),
                (
                    "$SSH_AUTH_SOCK",
                    ForwardAgent::Socket("$SSH_AUTH_SOCK".to_string()),
                ),
            ],
        );
        assert_values(
            parse,
            &[("$1BAD", ForwardAgent::Socket("$1BAD".to_string()))],
        );
        assert_rejected(parse, &["", "$", "$BAD-NAME"]);
    }

    #[test]
    fn should_parse_control_persist() {
        let parse = SshConfigParser::parse_control_persist;
        assert_values(
            parse,
            &[
                ("yes", ControlPersist::Yes),
                ("false", ControlPersist::No),
                ("10m", ControlPersist::Timeout(Duration::from_secs(600))),
            ],
        );
        assert_rejected(parse, &["", "YES", "none"]);
    }

    #[test]
    fn should_parse_escape_char() {
        let parse = SshConfigParser::parse_escape_char;
        assert_values(
            parse,
            &[
                ("none", EscapeChar::None),
                ("~", EscapeChar::Char('~')),
                ("^", EscapeChar::Char('^')),
                ("^A", EscapeChar::Char('\u{1}')),
            ],
        );
        assert_eq!(EscapeChar::Char('\u{1}').to_string(), "^A");
        assert_rejected(parse, &["", "ab", "^1"]);
    }

    #[test]
    fn should_parse_enumerated_values() {
        assert_values(
            SshConfigParser::parse_fingerprint_hash,
            &[
                ("MD5", FingerprintHash::Md5),
                ("sha256", FingerprintHash::Sha256),
            ],
        );
        assert_rejected(SshConfigParser::parse_fingerprint_hash, &["", "sha3"]);
        assert_values(
            SshConfigParser::parse_log_facility,
            &[
                ("authpriv", LogFacility::AuthPriv),
                ("LOCAL7", LogFacility::Local7),
            ],
        );
        assert_rejected(SshConfigParser::parse_log_facility, &["", "LOCAL8"]);
        assert_values(
            SshConfigParser::parse_log_level,
            &[
                ("quiet", LogLevel::Quiet),
                ("DEBUG", LogLevel::Debug1),
                ("DEBUG3", LogLevel::Debug3),
            ],
        );
        assert_rejected(SshConfigParser::parse_log_level, &["", "TRACE"]);
    }

    #[test]
    fn should_parse_ip_qos() {
        let parse = SshConfigParser::parse_ip_qos;
        assert_values(
            parse,
            &[
                (
                    "af21",
                    IpQos {
                        interactive: "af21".to_string(),
                        bulk: None,
                    },
                ),
                (
                    "EF cs1",
                    IpQos {
                        interactive: "EF".to_string(),
                        bulk: Some("cs1".to_string()),
                    },
                ),
                (
                    "0x10 255",
                    IpQos {
                        interactive: "0x10".to_string(),
                        bulk: Some("255".to_string()),
                    },
                ),
            ],
        );
        assert_rejected(parse, &["", "af99", "256", "ef cs1 cs2"]);
    }

    #[test]
    fn should_parse_obscure_keystroke_timing() {
        let parse = SshConfigParser::parse_obscure_keystroke_timing;
        assert_values(
            parse,
            &[
                ("yes", ObscureKeystrokeTiming::Yes),
                ("false", ObscureKeystrokeTiming::No),
                ("interval:80", ObscureKeystrokeTiming::Interval(80)),
            ],
        );
        assert_rejected(
            parse,
            &["", "YES", "interval:0", "interval:1001", "interval:x"],
        );
    }

    #[test]
    fn should_parse_rekey_limit() {
        let parse = SshConfigParser::parse_rekey_limit;
        assert_values(
            parse,
            &[
                (
                    "default",
                    RekeyLimit {
                        bytes: None,
                        interval: None,
                    },
                ),
                (
                    "0",
                    RekeyLimit {
                        bytes: Some(0),
                        interval: None,
                    },
                ),
                (
                    "1G 1h",
                    RekeyLimit {
                        bytes: Some(1 << 30),
                        interval: secs(3600),
                    },
                ),
                (
                    "1.5k none",
                    RekeyLimit {
                        bytes: Some(1536),
                        interval: None,
                    },
                ),
            ],
        );
        assert_rejected(parse, &["", "15", "1Q", "1G 5x"]);
    }

    #[test]
    fn should_parse_set_env() {
        let parse = SshConfigParser::parse_set_env;
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_values(
            parse,
            &[
                (
                    "FOO=bar BAZ=",
                    SetEnv(vec![pair("FOO", "bar"), pair("BAZ", "")]),
                ),
                ("A=1 A=2", SetEnv(vec![pair("A", "1")])),
            ],
        );
        assert_rejected(parse, &["", "FOO"]);
        // quoted values keep their whitespace, and the display reads back
        let quoted = SetEnv(vec![pair("GREETING", "hello world")]);
        assert_eq!(parse(vec![quoted.to_string()]).unwrap(), quoted);
    }

    #[test]
    fn should_parse_stream_local_bind_mask() {
        let parse = SshConfigParser::parse_stream_local_bind_mask;
        assert_values(
            parse,
            &[
                ("0177", StreamLocalBindMask(0o177)),
                ("777", StreamLocalBindMask(0o777)),
            ],
        );
        assert_eq!(StreamLocalBindMask(0o22).to_string(), "0022");
        assert_rejected(parse, &["", "0778", "1000", "x"]);
    }

    #[test]
    fn should_parse_tunnel_device() {
        let parse = SshConfigParser::parse_tunnel_device;
        assert_values(
            parse,
            &[
                (
                    "any",
                    TunnelDevice {
                        local: TunnelId::Any,
                        remote: None,
                    },
                ),
                (
                    "0:any",
                    TunnelDevice {
                        local: TunnelId::Id(0),
                        remote: Some(TunnelId::Any),
                    },
                ),
                (
                    "3:4",
                    TunnelDevice {
                        local: TunnelId::Id(3),
                        remote: Some(TunnelId::Id(4)),
                    },
                ),
            ],
        );
        assert_rejected(parse, &["", "x", "1:", "-1"]);
    }

    #[test]
    fn should_parse_local_and_dynamic_forwards() {
        assert_values(
            SshConfigParser::parse_local_forward,
            &[
                (
                    "8080 localhost:80",
                    LocalForward::new(
                        ForwardListen::Port(8080),
                        ForwardDestination::Host {
                            host: "localhost".to_string(),
                            port: 80,
                        },
                    ),
                ),
                (
                    "[::1]:8080 /tmp/local.sock",
                    LocalForward::new(
                        ForwardListen::Host {
                            host: "::1".to_string(),
                            port: 8080,
                        },
                        ForwardDestination::UnixSocket(PathBuf::from("/tmp/local.sock")),
                    ),
                ),
            ],
        );
        assert_rejected(
            SshConfigParser::parse_local_forward,
            &["", "8080", "8080 80", "8080 a:1 b:2"],
        );
        assert_values(
            SshConfigParser::parse_dynamic_forward,
            &[
                ("1080", ForwardListen::Port(1080)),
                (
                    "localhost:1080",
                    ForwardListen::Host {
                        host: "localhost".to_string(),
                        port: 1080,
                    },
                ),
            ],
        );
        assert_rejected(
            SshConfigParser::parse_dynamic_forward,
            &["", "localhost", "1080 extra"],
        );
    }
}
