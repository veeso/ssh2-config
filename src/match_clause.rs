//! # match clause
//!
//! Criteria of `Match` blocks

use std::borrow::Cow;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Longest `localnetwork` entry OpenSSH accepts: an IPv6 address plus `/` and a mask length.
const MAX_LOCAL_NETWORK_ENTRY_LEN: usize = 49;

/// Characters a `localnetwork` entry may contain.
const LOCAL_NETWORK_CHARS: &str = "0123456789abcdefABCDEF.:/";

/// A criterion of a `Match` line, such as `host web*` or `user deploy`.
///
/// Arguments that OpenSSH reads as pattern lists are stored as written, comma-separated.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::{MatchClause, MatchCriterion};
///
/// let clause = MatchClause::new(MatchCriterion::Host("web*".to_string()), false);
/// assert_eq!(clause.to_string(), "host web*");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchCriterion {
    /// `all`: always holds.
    All,
    /// `canonical`: holds only in the final pass.
    Canonical,
    /// `final`: holds only in the final pass, and requests it.
    Final,
    /// `exec`: the command whose exit status decides the criterion.
    Exec(String),
    /// `localnetwork`: a list of CIDR networks.
    LocalNetwork(String),
    /// `host`: a pattern list for the target host name.
    Host(String),
    /// `originalhost`: a pattern list for the host name given on the command line.
    OriginalHost(String),
    /// `tagged`: a pattern list for the tag. An empty string means "no tag".
    Tagged(String),
    /// `command`: a pattern list for the remote command. An empty string means "no command".
    Command(String),
    /// `user`: a pattern list for the remote user.
    User(String),
    /// `localuser`: a pattern list for the local user.
    LocalUser(String),
    /// `version`: a pattern list for the `ssh` release.
    Version(String),
    /// `sessiontype`: a pattern list for the session type.
    SessionType(String),
}

impl MatchCriterion {
    /// Returns the lower-case keyword and the argument, when the criterion takes one.
    fn keyword_and_argument(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::All => ("all", None),
            Self::Canonical => ("canonical", None),
            Self::Final => ("final", None),
            Self::Exec(argument) => ("exec", Some(argument)),
            Self::LocalNetwork(argument) => ("localnetwork", Some(argument)),
            Self::Host(argument) => ("host", Some(argument)),
            Self::OriginalHost(argument) => ("originalhost", Some(argument)),
            Self::Tagged(argument) => ("tagged", Some(argument)),
            Self::Command(argument) => ("command", Some(argument)),
            Self::User(argument) => ("user", Some(argument)),
            Self::LocalUser(argument) => ("localuser", Some(argument)),
            Self::Version(argument) => ("version", Some(argument)),
            Self::SessionType(argument) => ("sessiontype", Some(argument)),
        }
    }
}

/// A [`MatchCriterion`] with its optional negation, such as `!host web*`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::{MatchClause, MatchCriterion};
///
/// let clause = MatchClause::new(MatchCriterion::User("root".to_string()), true);
/// assert!(clause.negated);
/// assert_eq!(clause.to_string(), "!user root");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchClause {
    /// The criterion to check.
    pub criterion: MatchCriterion,
    /// Whether the criterion is negated with a leading `!`.
    pub negated: bool,
}

impl MatchClause {
    /// Creates a new `MatchClause` from a criterion and its negation.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ssh2_config::{MatchClause, MatchCriterion};
    ///
    /// let clause = MatchClause::new(MatchCriterion::All, false);
    /// assert_eq!(clause.criterion, MatchCriterion::All);
    /// assert!(!clause.negated);
    /// ```
    pub fn new(criterion: MatchCriterion, negated: bool) -> Self {
        Self { criterion, negated }
    }
}

/// Writes the clause in OpenSSH syntax.
///
/// An argument is wrapped in double quotes when it is empty or contains whitespace, quotes,
/// backslashes or `#`, so the output parses back to the same clause.
impl fmt::Display for MatchClause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negated {
            f.write_str("!")?;
        }
        let (keyword, argument) = self.criterion.keyword_and_argument();
        f.write_str(keyword)?;
        let Some(argument) = argument else {
            return Ok(());
        };
        f.write_str(" ")?;
        if argument.is_empty() || argument.contains(is_quoted_char) {
            f.write_str("\"")?;
            for c in argument.chars() {
                if c == '\\' || c == '"' {
                    f.write_str("\\")?;
                }
                write!(f, "{c}")?;
            }
            f.write_str("\"")
        } else {
            f.write_str(argument)
        }
    }
}

/// Returns whether an argument containing the character needs double quotes.
fn is_quoted_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '#')
}

/// What the hook set with [`SshConfig::match_hook`](crate::SshConfig::match_hook) gets to decide a criterion.
///
/// The hook answers for the criterion itself, without its leading `!`. `host`, `user` and
/// `final_pass` hold the values the library uses for `Match host`, `Match user` and
/// `Match final` at that point of the query. Arguments such as the one of `exec` arrive as
/// written, with OpenSSH `TOKENS` like `%h` unexpanded.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::{MatchCriterion, ParseRule, SshConfig};
///
/// let mut reader = "Match exec \"test -f /etc/office\"\n    Port 2222\n".as_bytes();
/// let config = SshConfig::default()
///     .match_hook(|context| match context.criterion {
///         MatchCriterion::Exec(command) => Some(command == "test -f /etc/office"),
///         _ => None,
///     })
///     .parse(&mut reader, ParseRule::STRICT)
///     .expect("Failed to parse configuration");
///
/// assert_eq!(config.query("any").port, Some(2222));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchContext<'a> {
    /// The criterion to decide, without its negation.
    pub criterion: &'a MatchCriterion,
    /// The target host name, as `Match host` sees it.
    pub host: &'a str,
    /// The host name given on the command line.
    pub original_host: &'a str,
    /// The remote user, as `Match user` sees it, when known.
    pub user: Option<&'a str>,
    /// The local user name, when known.
    pub local_user: Option<&'a str>,
    /// Whether the final pass is running.
    pub final_pass: bool,
}

/// Decides a criterion the library cannot check.
type MatchHookFn = dyn Fn(&MatchContext<'_>) -> Option<bool> + Send + Sync;

/// The caller's decision function for the criteria the library cannot check.
#[derive(Clone)]
pub(crate) struct MatchHook(Arc<MatchHookFn>);

impl MatchHook {
    /// Wraps a decision function.
    pub(crate) fn new(
        hook: impl Fn(&MatchContext<'_>) -> Option<bool> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(hook))
    }
}

impl PartialEq for MatchHook {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for MatchHook {}

impl fmt::Debug for MatchHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MatchHook")
    }
}

/// What a `Match` criterion is evaluated against.
pub(crate) struct MatchState<'a> {
    /// The target host name: the `HostName` obtained so far with `%h` expanded, or the original host.
    pub host: &'a str,
    /// The host name given on the command line.
    pub original_host: &'a str,
    /// The remote user: the query user, else the `User` obtained so far, else the local user.
    pub user: Option<&'a str>,
    /// The local user name.
    pub local_user: Option<&'a str>,
    /// Whether the final pass is running.
    pub final_pass: bool,
    /// Decides the criteria the library cannot check.
    pub hook: Option<&'a MatchHook>,
}

impl MatchClause {
    /// Evaluates the clause, inverted when it is negated.
    ///
    /// Returns `None` when the criterion cannot be checked: for `user` when the remote user is
    /// unknown, for `localuser` when the local user is unknown, and for `exec`, `localnetwork`,
    /// `tagged`, `command`, `version` and `sessiontype` when there is no hook or the hook
    /// answers `None`.
    pub(crate) fn evaluate(&self, state: &MatchState<'_>) -> Option<bool> {
        let holds = match &self.criterion {
            MatchCriterion::All => true,
            MatchCriterion::Canonical | MatchCriterion::Final => state.final_pass,
            MatchCriterion::Host(list) => match_pattern_list(state.host, list, true),
            MatchCriterion::OriginalHost(list) => {
                match_pattern_list(state.original_host, list, true)
            }
            MatchCriterion::User(list) => match_pattern_list(state.user?, list, false),
            MatchCriterion::LocalUser(list) => match_pattern_list(state.local_user?, list, false),
            MatchCriterion::Exec(_)
            | MatchCriterion::LocalNetwork(_)
            | MatchCriterion::Tagged(_)
            | MatchCriterion::Command(_)
            | MatchCriterion::Version(_)
            | MatchCriterion::SessionType(_) => {
                let hook = state.hook?;
                (hook.0)(&MatchContext {
                    criterion: &self.criterion,
                    host: state.host,
                    original_host: state.original_host,
                    user: state.user,
                    local_user: state.local_user,
                    final_pass: state.final_pass,
                })?
            }
        };
        Some(holds != self.negated)
    }
}

/// Returns whether every clause evaluates to `Some(true)`.
///
/// Evaluation stops at the first clause that does not, so the hook is not asked about the
/// criteria after it.
pub(crate) fn clauses_match(clauses: &[MatchClause], state: &MatchState<'_>) -> bool {
    clauses
        .iter()
        .all(|clause| clause.evaluate(state) == Some(true))
}

/// Replaces `%h` with the original host and `%%` with `%`, keeping any other `%` sequence.
pub(crate) fn expand_host_name<'a>(host_name: &'a str, original_host: &str) -> Cow<'a, str> {
    if !host_name.contains("%h") && !host_name.contains("%%") {
        return Cow::Borrowed(host_name);
    }
    let mut result = String::with_capacity(host_name.len());
    let mut chars = host_name.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('%', Some('h')) => {
                result.push_str(original_host);
                chars.next();
            }
            ('%', Some('%')) => {
                result.push('%');
                chars.next();
            }
            _ => result.push(c),
        }
    }
    Cow::Owned(result)
}

/// Returns whether `value` holds for the pattern `list`, like OpenSSH `match_pattern_list`.
///
/// `list` is made of comma-separated patterns, with `*` and `?` wildcards. A matching
/// `!pattern` makes the whole list fail, and the list holds only when some non-negated
/// pattern matches. A list of only negated patterns, or an empty list, never holds.
/// With `ignore_case`, the patterns and the value are compared lower-cased, like
/// `match_hostname`.
pub(crate) fn match_pattern_list(value: &str, list: &str, ignore_case: bool) -> bool {
    // OpenSSH reserves two bytes in its 1024-byte subpattern buffer.
    const MAX_SUBPATTERN_BYTES: usize = 1022;

    let mut got_positive = false;
    let mut rest = list;
    while !rest.is_empty() {
        let (item, tail) = rest.split_once(',').unwrap_or((rest, ""));
        rest = tail;
        let (pattern, negated) = match item.strip_prefix('!') {
            Some(pattern) => (pattern, true),
            None => (item, false),
        };
        if pattern.len() > MAX_SUBPATTERN_BYTES {
            return false;
        }
        if match_pattern(value.as_bytes(), pattern.as_bytes(), ignore_case) {
            if negated {
                return false;
            }
            got_positive = true;
        }
    }
    got_positive
}

/// Matches literal bytes, single-byte wildcards, and variable-length stars.
fn match_pattern(mut value: &[u8], mut pattern: &[u8], ignore_case: bool) -> bool {
    let mut star: Option<(&[u8], &[u8])> = None;
    while let Some((&byte, rest)) = value.split_first() {
        match pattern.split_first() {
            Some((b'*', tail)) => {
                pattern = tail;
                star = Some((value, tail));
            }
            Some((&literal, tail))
                if literal == b'?'
                    || literal == byte
                    || (ignore_case && literal.eq_ignore_ascii_case(&byte)) =>
            {
                value = rest;
                pattern = tail;
            }
            _ => {
                // Retry the suffix with the most recent star consuming one more byte.
                let Some(([_first, remaining @ ..], suffix)) = star else {
                    return false;
                };
                value = remaining;
                pattern = suffix;
                star = Some((remaining, suffix));
            }
        }
    }
    pattern.iter().all(|byte| *byte == b'*')
}

/// Returns whether `list` is a valid `localnetwork` argument, like OpenSSH `addr_match_cidr_list`.
///
/// Each comma-separated entry must be non-empty, at most 49 characters long, made only of
/// `0-9a-fA-F.:/`, and be an IPv4 or IPv6 address with an optional `/masklen` that has no host
/// bits set beyond the mask.
pub(crate) fn validate_local_network(list: &str) -> bool {
    list.split(',').all(is_valid_cidr_entry)
}

/// Returns whether a single `localnetwork` entry is a valid network.
fn is_valid_cidr_entry(entry: &str) -> bool {
    if entry.is_empty()
        || entry.len() > MAX_LOCAL_NETWORK_ENTRY_LEN
        || !entry.chars().all(|c| LOCAL_NETWORK_CHARS.contains(c))
    {
        return false;
    }
    let (address, mask) = match entry.split_once('/') {
        Some((address, mask)) => (address, Some(mask)),
        None => (entry, None),
    };
    let mask = match mask.map(str::parse::<u32>) {
        Some(Ok(mask)) => Some(mask),
        Some(Err(_)) => return false,
        None => None,
    };
    if let Some(address) = numeric_ipv4(address) {
        let mask = mask.unwrap_or(32);
        // `checked_shl` yields `None` for a zero-length mask, which has no network bits.
        let network_bits = u32::MAX
            .checked_shl(32u32.saturating_sub(mask))
            .unwrap_or(0);
        mask <= 32 && u32::from(address) & !network_bits == 0
    } else if let Ok(address) = address.parse::<Ipv6Addr>() {
        let mask = mask.unwrap_or(128);
        let network_bits = u128::MAX
            .checked_shl(128u32.saturating_sub(mask))
            .unwrap_or(0);
        mask <= 128 && u128::from(address) & !network_bits == 0
    } else {
        false
    }
}

/// Parses a numeric IPv4 address using the platform's accepted spellings, without DNS.
#[cfg(any(unix, windows))]
pub(crate) fn numeric_ipv4(address: &str) -> Option<Ipv4Addr> {
    if !address.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    if let Ok(ip) = address.parse() {
        return Some(ip);
    }
    match numeric_socket(address, dns_lookup::AddrFamily::Inet.into())? {
        std::net::SocketAddr::V4(socket) => Some(*socket.ip()),
        _ => None,
    }
}

/// Resolves a single numeric address, including any IPv6 scope identifier.
#[cfg(any(unix, windows))]
fn numeric_socket(address: &str, family: i32) -> Option<std::net::SocketAddr> {
    use dns_lookup::{AddrInfoHints, SockType, getaddrinfo};
    #[cfg(unix)]
    use libc::AI_NUMERICHOST;
    #[cfg(windows)]
    const AI_NUMERICHOST: i32 = windows_sys::Win32::Networking::WinSock::AI_NUMERICHOST as i32;

    let hints = AddrInfoHints {
        flags: AI_NUMERICHOST,
        address: family,
        socktype: SockType::Stream.into(),
        ..AddrInfoHints::default()
    };
    let mut entries = getaddrinfo(Some(address), None, Some(hints)).ok()?;
    let socket = entries.next()?.ok()?.sockaddr;
    entries.next().is_none().then_some(socket)
}

/// Formats a numeric destination as the platform would for the final configuration pass.
#[cfg(any(unix, windows))]
pub(crate) fn normalize_numeric_host(
    host: &str,
    family: Option<crate::AddressFamily>,
) -> Option<String> {
    use dns_lookup::{AddrFamily, getnameinfo};
    #[cfg(unix)]
    const NUMERIC_FLAGS: i32 = libc::NI_NUMERICHOST | libc::NI_NUMERICSERV;
    #[cfg(windows)]
    const NUMERIC_FLAGS: i32 = {
        use windows_sys::Win32::Networking::WinSock::{NI_NUMERICHOST, NI_NUMERICSERV};
        (NI_NUMERICHOST | NI_NUMERICSERV) as i32
    };

    if !host.contains(':') && !host.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    let family = match family {
        Some(crate::AddressFamily::Inet) => AddrFamily::Inet.into(),
        Some(crate::AddressFamily::Inet6) => AddrFamily::Inet6.into(),
        _ => dns_lookup::AddrInfoHints::default().address,
    };
    let address = numeric_socket(host, family)?;
    let (name, _) = getnameinfo(&address, NUMERIC_FLAGS).ok()?;
    Some(name)
}

/// Formats numeric destinations on targets without a system resolver.
#[cfg(not(any(unix, windows)))]
pub(crate) fn normalize_numeric_host(
    host: &str,
    family: Option<crate::AddressFamily>,
) -> Option<String> {
    if host.contains(':') && family != Some(crate::AddressFamily::Inet) {
        return Some(host.parse::<Ipv6Addr>().ok()?.to_string());
    }
    if family != Some(crate::AddressFamily::Inet6) {
        return Some(numeric_ipv4(host)?.to_string());
    }
    None
}

/// Parses traditional IPv4 numbers-and-dots notation on targets without a system resolver.
#[cfg(not(any(unix, windows)))]
pub(crate) fn numeric_ipv4(address: &str) -> Option<Ipv4Addr> {
    let number = |part: &str| {
        if !part.as_bytes().first()?.is_ascii_digit() {
            return None;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            return u32::from_str_radix(hex, 16).ok();
        }
        let radix = if part.starts_with('0') { 8 } else { 10 };
        u32::from_str_radix(part, radix).ok()
    };
    let mut parts = address.split('.');
    let last = number(parts.next_back()?)?;
    let mut bits = 0;
    let mut prefix_len = 0;
    for part in parts {
        if prefix_len == 24 {
            return None;
        }
        let octet = u8::try_from(number(part)?).ok()?;
        prefix_len += 8;
        bits |= u32::from(octet) << (32 - prefix_len);
    }
    // The final component occupies every remaining byte.
    (last <= u32::MAX >> prefix_len).then(|| Ipv4Addr::from(bits | last))
}

#[cfg(test)]
mod tests {

    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn should_match_pattern_lists_like_openssh() {
        let cases = [
            ("web1", "web*", false, true),
            ("db1", "web*", false, false),
            ("server1", "server?", false, true),
            ("server12", "server?", false, false),
            ("é", "?", false, false),
            ("é", "??", false, true),
            ("É", "é", true, false),
            ("b", "a,b,c", false, true),
            ("", "", false, false),
            ("", "a,,b", false, true),
            ("a", "a,", false, true),
            ("", "a,", false, false),
            (
                "www.example.com",
                "*.example.com,!secret.example.com",
                false,
                true,
            ),
            (
                "secret.example.com",
                "*.example.com,!secret.example.com",
                false,
                false,
            ),
            ("secret.example.com", "!secret.example.com", false, false),
            ("anything", "!secret.example.com", false, false),
            ("alice", "Alice", false, false),
            ("web1.example.com", "WEB1.Example.COM", true, true),
            ("WEB1.example.com", "web1.example.com", true, true),
        ];
        for (length, expected) in [(1022, true), (1023, false)] {
            let item = "a".repeat(length);
            assert_eq!(
                match_pattern_list("web", &format!("web,!{item}"), false),
                expected
            );
        }
        for (value, list, ignore_case, expected) in cases {
            assert_eq!(
                match_pattern_list(value, list, ignore_case),
                expected,
                "{value} against {list}"
            );
        }
    }

    #[test]
    fn should_validate_local_network_lists_like_openssh() {
        #[cfg(target_os = "macos")]
        {
            assert!(validate_local_network("008.0.0.0/8"));
            assert!(!validate_local_network("010.0.0.0/5"));
            assert!(validate_local_network("4294967296"));
        }
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            assert!(!validate_local_network("008.0.0.0/8"));
            assert!(validate_local_network("010.0.0.0/5"));
            assert!(!validate_local_network("4294967296"));
        }
        let valid = [
            "192.168.0.0/16",
            "10.0.0.1",
            "127.1",
            "010.0/5",
            "010.000.000.000/8",
            "10.1.65535",
            "4294967295",
            "0.0.0.0/0",
            "::1/128",
            "2001:db8::",
            "fe80::/10",
            "10.0.0.0/8,fe80::/10",
        ];
        for list in valid {
            assert!(validate_local_network(list), "{list} should be valid");
        }
        let invalid = [
            "",
            "192.168.1.1/24",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/x",
            "10.0.0.0/",
            "300.1.1.1",
            "10.1/8",
            "08.0",
            "010.008.000.000/8",
            "010.000.000.000.000/8",
            "256.0",
            "10.16777216",
            "10.1.65536",
            "example.com",
            "fe80::1%eth0",
            "10.0.0.0/8,",
            ",10.0.0.0/8",
            "0.0.0.1/0",
            "2001:db8:0:0:0:0:0:0:0",
        ];
        for list in invalid {
            assert!(!validate_local_network(list), "{list} should be invalid");
        }
    }

    #[test]
    fn should_expand_host_name_tokens_for_match_host() {
        assert_eq!(expand_host_name("%h.internal", "db"), "db.internal");
        assert_eq!(expand_host_name("%h-%h", "db"), "db-db");
        assert_eq!(expand_host_name("lit%%h", "db"), "lit%h");
        assert_eq!(expand_host_name("%p.example.com", "db"), "%p.example.com");
        assert_eq!(
            expand_host_name("plain.example.com", "db"),
            "plain.example.com"
        );
    }

    #[test]
    fn should_display_match_clauses_as_openssh_syntax() {
        let cases = [
            (MatchClause::new(MatchCriterion::All, false), "all"),
            (MatchClause::new(MatchCriterion::All, true), "!all"),
            (
                MatchClause::new(MatchCriterion::Canonical, false),
                "canonical",
            ),
            (MatchClause::new(MatchCriterion::Final, true), "!final"),
            (
                MatchClause::new(MatchCriterion::Host("a,b".to_string()), false),
                "host a,b",
            ),
            (
                MatchClause::new(MatchCriterion::OriginalHost("alias".to_string()), true),
                "!originalhost alias",
            ),
            (
                MatchClause::new(MatchCriterion::User("deploy".to_string()), false),
                "user deploy",
            ),
            (
                MatchClause::new(MatchCriterion::LocalUser("alice".to_string()), false),
                "localuser alice",
            ),
            (
                MatchClause::new(
                    MatchCriterion::LocalNetwork("10.0.0.0/8".to_string()),
                    false,
                ),
                "localnetwork 10.0.0.0/8",
            ),
            (
                MatchClause::new(MatchCriterion::Version("OpenSSH_10*".to_string()), false),
                "version OpenSSH_10*",
            ),
            (
                MatchClause::new(MatchCriterion::SessionType("shell".to_string()), false),
                "sessiontype shell",
            ),
            (
                MatchClause::new(MatchCriterion::Tagged(String::new()), false),
                r#"tagged """#,
            ),
            (
                MatchClause::new(MatchCriterion::Command(String::new()), true),
                r#"!command """#,
            ),
            (
                MatchClause::new(MatchCriterion::Exec("test -f /tmp/x".to_string()), false),
                r#"exec "test -f /tmp/x""#,
            ),
            (
                MatchClause::new(MatchCriterion::Exec(r#"say "hi" \o/"#.to_string()), false),
                r#"exec "say \"hi\" \\o/""#,
            ),
        ];
        for (clause, expected) in cases {
            assert_eq!(clause.to_string(), expected);
        }
    }
}
