#![crate_name = "ssh2_config"]
#![crate_type = "lib"]

//! # ssh2-config
//!
//! ssh2-config a library which provides a parser for the SSH configuration file,
//! to be used in pair with the [ssh2](https://github.com/alexcrichton/ssh2-rs) crate, or
//! in general with any other OpenSSH compatible SSH client implementation.
//!
//! This library provides a method to parse the configuration file and returns the
//! configuration parsed into a structure.
//! The [`SshConfig`] structure provides all the attributes which **can** be used to configure the **ssh2 Session**
//! and to resolve the host, port and username.
//!
//! Once the configuration has been parsed you can use the [`SshConfig::query`]
//! method to query configuration for a certain host, based on the configured patterns.
//! Supported host settings have typed fields on [`HostParams`]. Deprecated, ignored, and unsupported
//! keywords retain their arguments in [`HostParams::unsupported_fields`]. `Host` and `Include`
//! control parsing. Strict parsing rejects `Match` and unknown keywords by default.
//!
//! The reference used for the configuration file and how parameters are resolved is the OpenSSH one,
//! is described at <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5>.
//!
//! ## Get started
//!
//! First of you need to add **ssh2-config** to your project dependencies:
//!
//! ```toml
//! ssh2-config = "0.10"
//! ```
//!
//! ## Feature flags
//!
//! | name              | description                                                   | default |
//! | ----------------- | ------------------------------------------------------------- | ------- |
//! | `default`         | Enable the default feature set, which is currently empty.     | ✔       |
//! | `nolog`           | Disable logging at compile time.                              |         |
//! | `reload-ssh-algo` | Regenerate default algorithms and known options from OpenSSH. |         |
//!
//! ## Example
//!
//! Here is a basic example:
//!
//! ```rust
//!
//! use ssh2::Session;
//! use ssh2_config::{HostParams, ParseRule, SshConfig};
//! use std::fs::File;
//! use std::io::BufReader;
//! use std::path::Path;
//!
//! let mut reader = BufReader::new(
//!     File::open(Path::new("./assets/ssh.config"))
//!         .expect("Could not open configuration file")
//! );
//!
//! let config = SshConfig::default().parse(&mut reader, ParseRule::STRICT).expect("Failed to parse configuration");
//!
//! // Query parameters for your host
//! // If there's no rule for your host, default params are returned
//! let params = config.query("192.168.1.2");
//!
//! // ...
//!
//! // serialize configuration to string
//! let s = config.to_string();
//!
//! ```
//!
//! ---
//!
//! ## How host parameters are resolved
//!
//! This topic has been debated a lot over the years, so finally since 0.5 this has been fixed to follow the official ssh configuration file rules, as described in the MAN <https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#DESCRIPTION>.
//!
//! > Unless noted otherwise, for each parameter, the first obtained value will be used. The configuration files contain sections separated by Host specifications, and that section is only applied for hosts that match one of the patterns given in the specification. The matched host name is usually the one given on the command line (see the CanonicalizeHostname option for exceptions).
//! >
//! > Since the first obtained value for each parameter is used, more host-specific declarations should be given near the beginning of the file, and general defaults at the end.
//!
//! This means that:
//!
//! 1. The first obtained value parsing the configuration top-down will be used
//! 2. Host specific rules ARE not overriding default ones if they are not the first obtained value
//! 3. If you want to achieve default values to be less specific than host specific ones, you should put the default values at the end of the configuration file using `Host *`.
//! 4. Algorithms, so `KexAlgorithms`, `Ciphers`, `MACs` and `HostKeyAlgorithms` use a different resolvers which supports appending, excluding and heading insertions, as described in the man page at ciphers: <https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Ciphers>.
//!
//! ### Resolvers examples
//!
//! ```ssh
//! Compression yes
//!
//! Host 192.168.1.1
//!     Compression no
//! ```
//!
//! If we get rules for `192.168.1.1`, compression will be `yes`, because it's the first obtained value.
//!
//! ```ssh
//! Host 192.168.1.1
//!     Compression no
//!
//! Host *
//!     Compression yes
//! ```
//!
//! If we get rules for `192.168.1.1`, compression will be `no`, because it's the first obtained value.
//!
//! If we get rules for `172.168.1.1`, compression will be `yes`, because it's the first obtained value MATCHING the host rule.
//!
//! ```ssh
//!
//! Host 192.168.1.1
//!     Ciphers +c
//! ```
//!
//! If we get rules for `192.168.1.1`, ciphers will be `c` appended to default algorithms, which can be specified in the [`SshConfig`] constructor.
//!
//! ## Configuring default algorithms
//!
//! When you invoke [`SshConfig::default`], the default algorithms are set from openssh source code,
//! which can be seen in the [`default_openssh_algorithms`] function documentation.
//!
//! If you want you can use a custom constructor [`SshConfig::default_algorithms`] to set your own default algorithms.

#![doc(html_playground_url = "https://play.rust-lang.org")]

#[macro_use]
extern crate log;

use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
// -- modules
mod default_algorithms;
mod host;
mod params;
mod parser;
mod serializer;

// -- export
pub use self::default_algorithms::{
    DefaultAlgorithms, default_algorithms as default_openssh_algorithms,
};
use self::host::clauses_intersect;
pub use self::host::{Host, HostClause};
#[doc(inline)]
pub use self::params::{
    AddKeysToAgent, AddressFamily, Algorithms, CanonicalizeHostname, ControlMaster, ControlPersist,
    EscapeChar, FingerprintHash, ForwardAgent, ForwardDestination, ForwardListen, HostParams,
    IpQos, LocalForward, LogFacility, LogLevel, ObscureKeystrokeTiming, PubkeyAuthentication,
    RekeyLimit, RemoteForward, RequestTty, SessionType, SetEnv, StreamLocalBindMask,
    StrictHostKeyChecking, TcpKeepAlive, Tunnel, TunnelDevice, TunnelId, WarnWeakCrypto, YesNoAsk,
};
pub use self::parser::{ParseRule, SshParserError, SshParserResult};

/// Describes the ssh configuration.
/// Configuration is described in this document: <http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5>
#[derive(Debug, Clone, Eq, Default)]
pub struct SshConfig {
    /// Default algorithms for ssh.
    default_algorithms: DefaultAlgorithms,
    /// Home directory used to expand `~` and to resolve relative `Include` paths against `<home>/.ssh`.
    /// `None` means the home directory is taken from [`dirs::home_dir`].
    home_dir: Option<PathBuf>,
    /// Rulesets for hosts.
    /// Default config will be stored with key `*`
    hosts: Vec<Host>,
    /// Inherited scopes for each host rule.
    host_scopes: Vec<HostScope>,
}

pub(crate) type HostScope = Vec<Vec<HostClause>>;

/// Compares parsed configurations, ignoring the home directory used to parse them.
impl PartialEq for SshConfig {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            default_algorithms,
            home_dir: _,
            hosts,
            host_scopes,
        } = self;
        let Self {
            default_algorithms: other_default_algorithms,
            home_dir: _,
            hosts: other_hosts,
            host_scopes: other_host_scopes,
        } = other;
        default_algorithms == other_default_algorithms
            && hosts == other_hosts
            && host_scopes == other_host_scopes
    }
}

impl fmt::Display for SshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        serializer::SshConfigSerializer::from(self).serialize(f)
    }
}

impl SshConfig {
    /// Constructs a new [`SshConfig`] from a list of [`Host`]s.
    ///
    /// You can later also set the [`DefaultAlgorithms`] using [`SshConfig::default_algorithms`].
    ///
    /// ```rust
    /// use ssh2_config::{DefaultAlgorithms, Host, SshConfig};
    ///
    /// let config = SshConfig::from_hosts(vec![/* put your hosts here */]).default_algorithms(DefaultAlgorithms::default());
    /// ```
    pub fn from_hosts(hosts: Vec<Host>) -> Self {
        Self {
            default_algorithms: DefaultAlgorithms::default(),
            home_dir: None,
            host_scopes: vec![Vec::new(); hosts.len()],
            hosts,
        }
    }

    /// Appends a host rule and its inherited scope.
    pub(crate) fn append_host(&mut self, host: Host, scope: HostScope) -> usize {
        self.hosts.push(host);
        self.host_scopes.push(scope);
        self.hosts.len() - 1
    }

    /// Returns whether a host rule and all its inherited scopes match a query.
    pub(crate) fn host_matches(&self, index: usize, pattern: &str) -> bool {
        let Some(host) = self.hosts.get(index) else {
            return false;
        };
        if !host.intersects(pattern) {
            return false;
        }

        self.host_scopes.get(index).is_none_or(|scope| {
            scope
                .iter()
                .all(|clauses| clauses_intersect(clauses, pattern))
        })
    }

    /// Query params for a certain host. Returns [`HostParams`] for the host.
    pub fn query<S: AsRef<str>>(&self, pattern: S) -> HostParams {
        let mut params = HostParams::new(&self.default_algorithms);
        // iter keys, overwrite if None top-down
        for (index, host) in self.hosts.iter().enumerate() {
            if self.host_matches(index, pattern.as_ref()) {
                debug!(
                    "Merging params for host: {:?} into params {params:?}",
                    host.pattern
                );
                params.overwrite_if_none(&host.params);
                trace!("Params after merge: {params:?}");
            }
        }
        // return calculated params
        params
    }

    /// Get an iterator over the [`Host`]s which intersect with the given host pattern
    pub fn intersecting_hosts(&self, pattern: &str) -> impl Iterator<Item = &'_ Host> {
        self.hosts
            .iter()
            .enumerate()
            .filter(move |(index, _)| self.host_matches(*index, pattern))
            .map(|(_, host)| host)
    }

    /// Set default algorithms for ssh.
    ///
    /// If you want to use the default algorithms from the system, you can use the `Default::default()` method.
    pub fn default_algorithms(mut self, algos: DefaultAlgorithms) -> Self {
        self.default_algorithms = algos;

        self
    }

    /// Sets the home directory used to resolve `~` and relative `Include` paths.
    ///
    /// A leading `~` or `~/` is expanded against this directory, and relative `Include`
    /// paths are resolved against `<home>/.ssh`. Other `~`-prefixed paths, such as `~user/...`,
    /// are kept as-is in both `Include` and path options such as `IdentityFile`; an `Include`
    /// pattern that matches no file is skipped. When it is not set, the home directory is taken
    /// from [`dirs::home_dir`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::io::BufReader;
    /// use std::path::PathBuf;
    ///
    /// use ssh2_config::{ParseRule, SshConfig};
    ///
    /// let mut reader = BufReader::new("IdentityFile ~/.ssh/id_ed25519\n".as_bytes());
    /// let config = SshConfig::default()
    ///     .home_dir("/home/alice")
    ///     .parse(&mut reader, ParseRule::STRICT)
    ///     .expect("Failed to parse configuration");
    ///
    /// assert_eq!(
    ///     config.query("any").identity_file,
    ///     Some(vec![PathBuf::from("/home/alice/.ssh/id_ed25519")])
    /// );
    /// ```
    pub fn home_dir(mut self, home_dir: impl Into<PathBuf>) -> Self {
        self.home_dir = Some(home_dir.into());

        self
    }

    /// Parse [`SshConfig`] from stream which implements [`BufRead`] and return parsed configuration or parser error
    ///
    /// `~` is expanded against the home set with [`SshConfig::home_dir`], or against
    /// [`dirs::home_dir`] when none is set, and relative `Include` paths are resolved against
    /// `<home>/.ssh`.
    ///
    /// ## Example
    ///
    /// ```rust,ignore
    /// let mut reader = BufReader::new(
    ///    File::open(Path::new("./assets/ssh.config"))
    ///       .expect("Could not open configuration file")
    /// );
    ///
    /// let config = SshConfig::default().parse(&mut reader, ParseRule::STRICT).expect("Failed to parse configuration");
    /// ```
    pub fn parse(mut self, reader: &mut impl BufRead, rules: ParseRule) -> SshParserResult<Self> {
        let home = self.home_dir.clone().or_else(dirs::home_dir);
        parser::SshConfigParser::parse(
            &mut self,
            reader,
            rules,
            None,
            &mut parser::IncludeContext::new(home),
        )
        .map(|_| self)
    }

    /// Parse `~/.ssh/config`` file and return parsed configuration [`SshConfig`] or parser error
    ///
    /// The file and every `~` or relative `Include` path in it are resolved against
    /// [`dirs::home_dir`]. To parse the configuration of another home, open `<home>/.ssh/config`
    /// and parse it with [`SshConfig::home_dir`] set, as shown below.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use std::fs::File;
    /// use std::io::BufReader;
    /// use std::path::Path;
    ///
    /// use ssh2_config::{ParseRule, SshConfig};
    ///
    /// let home = Path::new("/home/alice");
    /// let mut reader = BufReader::new(
    ///     File::open(home.join(".ssh").join("config")).expect("Could not open configuration file"),
    /// );
    /// let config = SshConfig::default()
    ///     .home_dir(home)
    ///     .parse(&mut reader, ParseRule::STRICT)
    ///     .expect("Failed to parse configuration");
    /// ```
    pub fn parse_default_file(rules: ParseRule) -> SshParserResult<Self> {
        let ssh_folder = dirs::home_dir()
            .ok_or_else(|| {
                SshParserError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    "Home folder not found",
                ))
            })?
            .join(".ssh");

        let mut reader =
            BufReader::new(File::open(ssh_folder.join("config")).map_err(SshParserError::Io)?);

        Self::default().parse(&mut reader, rules)
    }

    /// Get list of [`Host`]s in the configuration
    pub fn get_hosts(&self) -> &Vec<Host> {
        &self.hosts
    }
}

#[cfg(test)]
fn test_log() {
    use std::sync::Once;

    static INIT: Once = Once::new();

    INIT.call_once(|| {
        let _ = env_logger::builder()
            .filter_level(log::LevelFilter::Trace)
            .is_test(true)
            .try_init();
    });
}

#[cfg(test)]
mod tests {

    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn should_init_ssh_config() {
        test_log();

        let config = SshConfig::default();
        assert_eq!(config.hosts.len(), 0);
        assert_eq!(
            config.query("192.168.1.2"),
            HostParams::new(&DefaultAlgorithms::default())
        );
    }

    #[test]
    fn should_parse_default_config() -> Result<(), parser::SshParserError> {
        test_log();

        let _config = SshConfig::parse_default_file(ParseRule::ALLOW_UNKNOWN_FIELDS)?;
        Ok(())
    }

    #[test]
    fn should_parse_config() -> Result<(), parser::SshParserError> {
        test_log();

        use std::fs::File;
        use std::io::BufReader;
        use std::path::Path;

        let mut reader = BufReader::new(
            File::open(Path::new("./assets/ssh.config"))
                .expect("Could not open configuration file"),
        );

        SshConfig::default().parse(&mut reader, ParseRule::STRICT)?;

        Ok(())
    }

    #[test]
    fn should_ignore_home_dir_when_comparing() -> Result<(), parser::SshParserError> {
        test_log();

        let input = "Host a\n  User x\n";
        let with_home = SshConfig::default()
            .home_dir("/home/alice")
            .parse(&mut input.as_bytes(), ParseRule::STRICT)?;
        let without_home = SshConfig::default().parse(&mut input.as_bytes(), ParseRule::STRICT)?;
        assert_eq!(with_home, without_home);

        Ok(())
    }

    #[test]
    fn should_query_ssh_config() {
        test_log();

        let mut config = SshConfig::default();
        // add config
        let mut params1 = HostParams::new(&DefaultAlgorithms::default());
        params1.bind_address = Some("0.0.0.0".to_string());
        config.hosts.push(Host::new(
            vec![HostClause::new(String::from("192.168.*.*"), false)],
            params1.clone(),
        ));
        let mut params2 = HostParams::new(&DefaultAlgorithms::default());
        params2.bind_interface = Some(String::from("tun0"));
        config.hosts.push(Host::new(
            vec![HostClause::new(String::from("192.168.10.*"), false)],
            params2.clone(),
        ));

        let mut params3 = HostParams::new(&DefaultAlgorithms::default());
        params3.host_name = Some("172.26.104.4".to_string());
        config.hosts.push(Host::new(
            vec![
                HostClause::new(String::from("172.26.*.*"), false),
                HostClause::new(String::from("172.26.104.4"), true),
            ],
            params3.clone(),
        ));
        // Query
        assert_eq!(config.query("192.168.1.32"), params1);
        // merged case
        params1.overwrite_if_none(&params2);
        assert_eq!(config.query("192.168.10.1"), params1);
        // Negated case
        assert_eq!(config.query("172.26.254.1"), params3);
        assert_eq!(
            config.query("172.26.104.4"),
            HostParams::new(&DefaultAlgorithms::default())
        );
    }

    #[test]
    fn quoted_arguments_roundtrip() {
        for directive in [
            r#"ForwardAgent "/tmp/auth#1""#,
            r#"SetEnv FOO="a#b" BAR="a\"b""#,
            r#"ControlPath "=test""#,
            r#"ControlPath """#,
            r#"EscapeChar "=""#,
            r#"EscapeChar "\\""#,
            r#"LocalForward "/tmp/local#1" "/tmp/server#2""#,
            r#"IgnoreUnknown "=future,option#1""#,
            r#"Protocol "a b" "c#d""#,
            "IgnoreUnknown FutureOption\nFutureOption \"a b\" \"c#d\"",
        ] {
            let config = SshConfig::default()
                .parse(&mut directive.as_bytes(), ParseRule::STRICT)
                .expect("valid directive");
            let serialized = config.to_string();
            let reparsed = SshConfig::default()
                .parse(&mut serialized.as_bytes(), ParseRule::STRICT)
                .unwrap_or_else(|err| panic!("could not reparse {serialized:?}: {err}"));
            assert_eq!(config.query("test"), reparsed.query("test"), "{directive}");
        }
    }

    #[test]
    fn keyword_case_folding_is_ascii_only() {
        let config = SshConfig::default()
            .parse(&mut "kEePaLiVe yes".as_bytes(), ParseRule::STRICT)
            .unwrap();
        assert_eq!(config.query("test").tcp_keep_alive, Some(TcpKeepAlive::Yes));

        assert!(matches!(
            SshConfig::default().parse(&mut "KeepAlive yes".as_bytes(), ParseRule::STRICT),
            Err(SshParserError::UnknownField(name, _)) if name == "KeepAlive"
        ));
    }

    #[test]
    fn roundtrip() {
        test_log();

        // Root host
        let mut default_host_params = HostParams::new(&DefaultAlgorithms::default());
        default_host_params.add_keys_to_agent = Some(AddKeysToAgent::Yes { lifetime: None });
        let root_host_config = Host::new(
            vec![HostClause::new(String::from("*"), false)],
            default_host_params,
        );

        // A host using proxy jumps
        let mut host_params = HostParams::new(&DefaultAlgorithms::default());
        host_params.host_name = Some(String::from("192.168.10.1"));
        host_params.proxy_jump = Some(vec![String::from("jump.example.com")]);
        let host_config = Host::new(
            vec![HostClause::new(String::from("server"), false)],
            host_params,
        );

        // Create the overall config and serialise it
        let config = SshConfig::from_hosts(vec![root_host_config, host_config]);
        let config_string = config.to_string();

        // Parse the serialised string
        let mut reader = std::io::BufReader::new(config_string.as_bytes());
        let config_parsed = SshConfig::default()
            .parse(&mut reader, ParseRule::STRICT)
            .expect("Could not parse config.");

        assert_eq!(config, config_parsed);
    }

    #[test]
    fn should_get_intersecting_hosts() {
        test_log();

        let mut config = SshConfig::default();
        let mut params1 = HostParams::new(&DefaultAlgorithms::default());
        params1.bind_address = Some("0.0.0.0".to_string());
        config.hosts.push(Host::new(
            vec![HostClause::new(String::from("192.168.*.*"), false)],
            params1,
        ));
        let mut params2 = HostParams::new(&DefaultAlgorithms::default());
        params2.bind_interface = Some(String::from("tun0"));
        config.hosts.push(Host::new(
            vec![HostClause::new(String::from("192.168.10.*"), false)],
            params2,
        ));
        let mut params3 = HostParams::new(&DefaultAlgorithms::default());
        params3.host_name = Some("172.26.104.4".to_string());
        config.hosts.push(Host::new(
            vec![HostClause::new(String::from("172.26.*.*"), false)],
            params3,
        ));

        // Test intersecting_hosts returns correct hosts
        let matching: Vec<_> = config.intersecting_hosts("192.168.10.1").collect();
        assert_eq!(matching.len(), 2);

        let matching: Vec<_> = config.intersecting_hosts("192.168.1.1").collect();
        assert_eq!(matching.len(), 1);

        let matching: Vec<_> = config.intersecting_hosts("172.26.0.1").collect();
        assert_eq!(matching.len(), 1);

        // No matches
        let matching: Vec<_> = config.intersecting_hosts("10.0.0.1").collect();
        assert_eq!(matching.len(), 0);
    }

    #[test]
    fn should_set_default_algorithms() {
        test_log();

        let custom_algos = DefaultAlgorithms {
            ca_signature_algorithms: vec!["custom-algo".to_string()],
            ciphers: vec!["custom-cipher".to_string()],
            host_key_algorithms: vec!["custom-hostkey".to_string()],
            kex_algorithms: vec!["custom-kex".to_string()],
            mac: vec!["custom-mac".to_string()],
            pubkey_accepted_algorithms: vec!["custom-pubkey".to_string()],
        };

        let config = SshConfig::default().default_algorithms(custom_algos.clone());

        assert_eq!(config.default_algorithms, custom_algos);
    }

    #[test]
    fn should_create_config_from_hosts() {
        test_log();

        let mut params = HostParams::new(&DefaultAlgorithms::default());
        params.host_name = Some("example.com".to_string());
        let host = Host::new(
            vec![HostClause::new(String::from("example"), false)],
            params,
        );

        let config = SshConfig::from_hosts(vec![host.clone()]);
        assert_eq!(config.get_hosts().len(), 1);
        assert_eq!(config.get_hosts()[0], host);
    }

    #[test]
    fn should_query_empty_config() {
        test_log();

        let config = SshConfig::default();
        let params = config.query("any-host");

        // Should return default params
        assert!(params.host_name.is_none());
        assert!(params.port.is_none());
    }

    #[test]
    fn should_display_empty_config() {
        test_log();

        let config = SshConfig::default();
        let output = config.to_string();
        assert!(output.is_empty());
    }
}
