//! Typed values for forwarding directives.

use std::fmt;
use std::path::{Path, PathBuf};

/// Describes a complete `RemoteForward` directive.
///
/// A missing destination represents SOCKS proxy mode.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::{RemoteForward, ForwardDestination, ForwardListen};
///
/// let forward = RemoteForward::new(
///     ForwardListen::Port(8080),
///     Some(ForwardDestination::Host {
///         host: "localhost".to_string(),
///         port: 80,
///     }),
/// );
///
/// assert_eq!(forward.to_string(), "8080 localhost:80");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteForward {
    /// Listening endpoint on the remote machine.
    pub listen: ForwardListen,
    /// Optional destination on the local machine.
    pub destination: Option<ForwardDestination>,
}

impl RemoteForward {
    /// Creates a remote forwarding specification.
    pub fn new(listen: ForwardListen, destination: Option<ForwardDestination>) -> Self {
        Self {
            listen,
            destination,
        }
    }
}

impl fmt::Display for RemoteForward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{listen}", listen = self.listen)?;
        if let Some(destination) = &self.destination {
            write!(f, " {destination}")?;
        }
        Ok(())
    }
}

/// Describes a complete `LocalForward` directive.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::{ForwardDestination, ForwardListen, LocalForward};
///
/// let forward = LocalForward::new(
///     ForwardListen::Port(8080),
///     ForwardDestination::Host {
///         host: "localhost".to_string(),
///         port: 80,
///     },
/// );
///
/// assert_eq!(forward.to_string(), "8080 localhost:80");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalForward {
    /// Listening endpoint on the local machine.
    pub listen: ForwardListen,
    /// Destination reached from the remote machine.
    pub destination: ForwardDestination,
}

impl LocalForward {
    /// Creates a local forwarding specification.
    pub fn new(listen: ForwardListen, destination: ForwardDestination) -> Self {
        Self {
            listen,
            destination,
        }
    }
}

impl fmt::Display for LocalForward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{listen} {destination}",
            listen = self.listen,
            destination = self.destination
        )
    }
}

/// Describes the listening endpoint of a forwarding directive.
///
/// Used by `RemoteForward`, `LocalForward`, and `DynamicForward`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardListen {
    /// Listen on a port using the server's default bind address.
    Port(u16),
    /// Listen on a host and port.
    Host {
        /// Bind host, address, wildcard, or empty string.
        host: String,
        /// Bind port.
        port: u16,
    },
    /// Listen on a Unix-domain socket.
    UnixSocket(PathBuf),
}

impl fmt::Display for ForwardListen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Port(port) => write!(f, "{port}"),
            Self::Host { host, port } => write_host_port(f, host, *port),
            Self::UnixSocket(path) => write_socket_path(f, path),
        }
    }
}

/// Describes the destination endpoint of a forwarding directive.
///
/// Used by `RemoteForward` and `LocalForward`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardDestination {
    /// Connect to a host and port.
    Host {
        /// Destination host or address.
        host: String,
        /// Destination port.
        port: u16,
    },
    /// Connect to a Unix-domain socket.
    UnixSocket(PathBuf),
}

impl fmt::Display for ForwardDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host { host, port } => write_host_port(f, host, *port),
            Self::UnixSocket(path) => write_socket_path(f, path),
        }
    }
}

fn write_host_port(f: &mut fmt::Formatter<'_>, host: &str, port: u16) -> fmt::Result {
    if host.contains(':') {
        write!(f, "[{host}]:{port}")
    } else {
        write!(f, "{host}:{port}")
    }
}

fn write_socket_path(f: &mut fmt::Formatter<'_>, path: &Path) -> fmt::Result {
    f.write_str(&super::quote(&path.to_string_lossy()))
}
