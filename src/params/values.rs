//! Typed values for options that have their own syntax in OpenSSH.

use std::fmt;
use std::time::Duration;

use super::quote;

/// Value of `AddKeysToAgent`.
///
/// # Examples
///
/// ```rust
/// use std::time::Duration;
///
/// use ssh2_config::AddKeysToAgent;
///
/// let value = AddKeysToAgent::Confirm {
///     lifetime: Some(Duration::from_secs(300)),
/// };
///
/// assert_eq!(value.to_string(), "confirm 300");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddKeysToAgent {
    /// Keys are never added to the agent.
    No,
    /// Keys are added to the agent, optionally for a limited time.
    Yes {
        /// How long the agent keeps the key.
        lifetime: Option<Duration>,
    },
    /// Keys are added after asking for confirmation by the user.
    Ask,
    /// Keys are added, and the agent asks for confirmation on every use.
    Confirm {
        /// How long the agent keeps the key.
        lifetime: Option<Duration>,
    },
}

impl fmt::Display for AddKeysToAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes { lifetime: None } => f.write_str("yes"),
            Self::Yes {
                lifetime: Some(lifetime),
            } => write!(f, "{secs}", secs = lifetime.as_secs()),
            Self::Ask => f.write_str("ask"),
            Self::Confirm { lifetime: None } => f.write_str("confirm"),
            Self::Confirm {
                lifetime: Some(lifetime),
            } => write!(f, "confirm {secs}", secs = lifetime.as_secs()),
        }
    }
}

/// Value of `ForwardAgent`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::ForwardAgent;
///
/// assert_eq!(ForwardAgent::Yes.to_string(), "yes");
/// assert_eq!(
///     ForwardAgent::Socket("$SSH_AUTH_SOCK".to_string()).to_string(),
///     "$SSH_AUTH_SOCK"
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForwardAgent {
    /// The agent is not forwarded.
    No,
    /// The agent at the socket of the local `SSH_AUTH_SOCK` is forwarded.
    Yes,
    /// The agent at this socket path, or environment variable such as `$SSH_AUTH_SOCK`, is forwarded.
    Socket(String),
}

impl fmt::Display for ForwardAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Socket(socket) => f.write_str(&quote(socket)),
        }
    }
}

/// Value of `ControlPersist`.
///
/// # Examples
///
/// ```rust
/// use std::time::Duration;
///
/// use ssh2_config::ControlPersist;
///
/// assert_eq!(
///     ControlPersist::Timeout(Duration::from_secs(600)).to_string(),
///     "600"
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ControlPersist {
    /// The master connection closes with the first client.
    No,
    /// The master connection stays open in the background indefinitely.
    Yes,
    /// The master connection stays open for this long after the last client closes.
    Timeout(Duration),
}

impl fmt::Display for ControlPersist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Timeout(timeout) => write!(f, "{secs}", secs = timeout.as_secs()),
        }
    }
}

/// Value of `EscapeChar`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::EscapeChar;
///
/// assert_eq!(EscapeChar::None.to_string(), "none");
/// assert_eq!(EscapeChar::Char('~').to_string(), "~");
/// assert_eq!(EscapeChar::Char('\u{1}').to_string(), "^A");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EscapeChar {
    /// No escape character is used, so the session is transparent.
    None,
    /// The escape character.
    Char(char),
}

impl fmt::Display for EscapeChar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Char(c) if (*c as u32) < 32 => write!(f, "^{}", (*c as u8 | 64) as char),
            Self::Char(c) => f.write_str(&quote(&c.to_string())),
        }
    }
}

/// Value of `FingerprintHash`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::FingerprintHash;
///
/// assert_eq!(FingerprintHash::Sha256.to_string(), "sha256");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FingerprintHash {
    /// `md5`
    Md5,
    /// `sha1`
    Sha1,
    /// `sha256`
    Sha256,
    /// `sha384`
    Sha384,
    /// `sha512`
    Sha512,
}

impl fmt::Display for FingerprintHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        })
    }
}

/// Value of `IPQoS`.
///
/// Each class is a DiffServ name such as `af21` or `ef`, or a number from 0 to 255.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::IpQos;
///
/// let value = IpQos {
///     interactive: "af21".to_string(),
///     bulk: Some("cs1".to_string()),
/// };
///
/// assert_eq!(value.to_string(), "af21 cs1");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpQos {
    /// Class for interactive sessions.
    pub interactive: String,
    /// Class for non-interactive sessions, which is the interactive class when `None`.
    pub bulk: Option<String>,
}

impl fmt::Display for IpQos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.interactive)?;
        if let Some(bulk) = &self.bulk {
            write!(f, " {bulk}")?;
        }
        Ok(())
    }
}

/// Value of `SyslogFacility`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::LogFacility;
///
/// assert_eq!(LogFacility::AuthPriv.to_string(), "AUTHPRIV");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogFacility {
    /// `DAEMON`
    Daemon,
    /// `USER`
    User,
    /// `AUTH`
    Auth,
    /// `AUTHPRIV`
    AuthPriv,
    /// `LOCAL0`
    Local0,
    /// `LOCAL1`
    Local1,
    /// `LOCAL2`
    Local2,
    /// `LOCAL3`
    Local3,
    /// `LOCAL4`
    Local4,
    /// `LOCAL5`
    Local5,
    /// `LOCAL6`
    Local6,
    /// `LOCAL7`
    Local7,
}

impl fmt::Display for LogFacility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Daemon => "DAEMON",
            Self::User => "USER",
            Self::Auth => "AUTH",
            Self::AuthPriv => "AUTHPRIV",
            Self::Local0 => "LOCAL0",
            Self::Local1 => "LOCAL1",
            Self::Local2 => "LOCAL2",
            Self::Local3 => "LOCAL3",
            Self::Local4 => "LOCAL4",
            Self::Local5 => "LOCAL5",
            Self::Local6 => "LOCAL6",
            Self::Local7 => "LOCAL7",
        })
    }
}

/// Value of `LogLevel`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::LogLevel;
///
/// assert_eq!(LogLevel::Debug1.to_string(), "DEBUG1");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogLevel {
    /// `QUIET`
    Quiet,
    /// `FATAL`
    Fatal,
    /// `ERROR`
    Error,
    /// `INFO`
    Info,
    /// `VERBOSE`
    Verbose,
    /// `DEBUG1`, which `DEBUG` also means.
    Debug1,
    /// `DEBUG2`
    Debug2,
    /// `DEBUG3`
    Debug3,
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Quiet => "QUIET",
            Self::Fatal => "FATAL",
            Self::Error => "ERROR",
            Self::Info => "INFO",
            Self::Verbose => "VERBOSE",
            Self::Debug1 => "DEBUG1",
            Self::Debug2 => "DEBUG2",
            Self::Debug3 => "DEBUG3",
        })
    }
}

/// Value of `ObscureKeystrokeTiming`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::ObscureKeystrokeTiming;
///
/// assert_eq!(
///     ObscureKeystrokeTiming::Interval(80).to_string(),
///     "interval:80"
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObscureKeystrokeTiming {
    /// Keystroke timing is not obscured.
    No,
    /// Keystroke timing is obscured with the default interval of 20 milliseconds.
    Yes,
    /// Keystroke timing is obscured with this interval in milliseconds, from 1 to 1000.
    Interval(u32),
}

impl fmt::Display for ObscureKeystrokeTiming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Interval(interval) => write!(f, "interval:{interval}"),
        }
    }
}

/// Value of `RekeyLimit`.
///
/// # Examples
///
/// ```rust
/// use std::time::Duration;
///
/// use ssh2_config::RekeyLimit;
///
/// let value = RekeyLimit {
///     bytes: Some(1 << 30),
///     interval: Some(Duration::from_secs(3600)),
/// };
///
/// assert_eq!(value.to_string(), "1073741824 3600");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyLimit {
    /// Maximum bytes transmitted before the session key is renegotiated, or the default when `None`.
    pub bytes: Option<u64>,
    /// Maximum time before the session key is renegotiated, or no time limit when `None`.
    pub interval: Option<Duration>,
}

impl fmt::Display for RekeyLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.bytes {
            Some(bytes) => write!(f, "{bytes}")?,
            None => f.write_str("default")?,
        }
        if let Some(interval) = self.interval {
            write!(f, " {secs}", secs = interval.as_secs())?;
        }
        Ok(())
    }
}

/// Value of `SetEnv`: environment variables as `(name, value)` pairs.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::SetEnv;
///
/// let value = SetEnv(vec![
///     ("FOO".to_string(), "bar".to_string()),
///     ("GREETING".to_string(), "hello world".to_string()),
/// ]);
///
/// assert_eq!(value.to_string(), "FOO=bar GREETING=\"hello world\"");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetEnv(pub Vec<(String, String)>);

impl fmt::Display for SetEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, (name, value)) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{name}={value}", value = quote(value))?;
        }
        Ok(())
    }
}

/// Value of `StreamLocalBindMask`: the umask of Unix-domain socket files, from 0 to `0o777`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::StreamLocalBindMask;
///
/// assert_eq!(StreamLocalBindMask(0o177).to_string(), "0177");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamLocalBindMask(pub u32);

impl fmt::Display for StreamLocalBindMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{mask:04o}", mask = self.0)
    }
}

/// A `tun` device number for `TunnelDevice`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::TunnelId;
///
/// assert_eq!(TunnelId::Any.to_string(), "any");
/// assert_eq!(TunnelId::Id(3).to_string(), "3");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TunnelId {
    /// The first available device.
    Any,
    /// The device with this number.
    Id(u32),
}

impl fmt::Display for TunnelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => f.write_str("any"),
            Self::Id(id) => write!(f, "{id}"),
        }
    }
}

/// Value of `TunnelDevice`.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::{TunnelDevice, TunnelId};
///
/// let value = TunnelDevice {
///     local: TunnelId::Id(0),
///     remote: Some(TunnelId::Any),
/// };
///
/// assert_eq!(value.to_string(), "0:any");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelDevice {
    /// Device on the client.
    pub local: TunnelId,
    /// Device on the server, which is `any` when `None`.
    pub remote: Option<TunnelId>,
}

impl fmt::Display for TunnelDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{local}", local = self.local)?;
        if let Some(remote) = &self.remote {
            write!(f, ":{remote}")?;
        }
        Ok(())
    }
}
