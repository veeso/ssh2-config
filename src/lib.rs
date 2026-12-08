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
//! keywords retain their arguments in [`HostParams::unsupported_fields`]. `Host`, `Match`, and
//! `Include` control parsing. Strict parsing rejects unknown keywords by default.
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
//! ## Match blocks
//!
//! `Match` blocks are parsed, queried and serialized. A `Match` line starts a new block, like `Host`,
//! and its settings apply only when all its criteria hold, as described at
//! <https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Match>.
//!
//! The criteria `all`, `host`, `originalhost`, `user`, `localuser`, `canonical` and `final` are
//! evaluated like OpenSSH does. Use [`SshConfig::query_with`] with a [`HostQuery`] to pass the
//! remote and local user; a `Match user` or `Match localuser` block never applies when the user it
//! checks is unknown.
//!
//! ```rust
//! use ssh2_config::{HostQuery, ParseRule, SshConfig};
//!
//! let mut reader = "Match host *.example.com user deploy\n    Port 2222\n".as_bytes();
//! let config = SshConfig::default()
//!     .parse(&mut reader, ParseRule::STRICT)
//!     .expect("Failed to parse configuration");
//!
//! let query = HostQuery::new("www.example.com").user("deploy");
//! assert_eq!(config.query_with(&query).port, Some(2222));
//! assert_eq!(config.query("www.example.com").port, None);
//! ```
//!
//! The criteria `exec`, `localnetwork`, `tagged`, `command`, `version` and `sessiontype` are decided
//! by the hook set with [`SshConfig::match_hook`]. Without a hook, or when it answers `None`, their
//! block never applies, negated or not. The library never runs the command of `Match exec`.
//!
//! Hostname canonicalization is not performed: a final pass runs only when the configuration
//! contains `Match final`.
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

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
// -- modules
mod default_algorithms;
mod host;
mod match_clause;
mod params;
mod parser;
mod serializer;

// -- export
pub use self::default_algorithms::{
    DefaultAlgorithms, default_algorithms as default_openssh_algorithms,
};
pub use self::host::{Host, HostClause};
pub use self::match_clause::{MatchClause, MatchContext, MatchCriterion};
use self::match_clause::{
    MatchHook, MatchState, clauses_match, expand_host_name, normalize_numeric_host,
};
#[doc(inline)]
pub use self::params::{
    AddKeysToAgent, AddressFamily, Algorithms, CanonicalizeHostname, ControlMaster, ControlPersist,
    EscapeChar, FingerprintHash, ForwardAgent, ForwardDestination, ForwardListen, HostParams,
    IpQos, LocalForward, LogFacility, LogLevel, ObscureKeystrokeTiming, PubkeyAuthentication,
    RekeyLimit, RemoteForward, RequestTty, SessionType, SetEnv, StreamLocalBindMask,
    StrictHostKeyChecking, TcpKeepAlive, Tunnel, TunnelDevice, TunnelId, WarnWeakCrypto, YesNoAsk,
};
pub use self::parser::{ParseRule, SshParserError, SshParserResult};

/// Describes a host query: the host to connect to, and the users `Match` blocks may check.
///
/// # Examples
///
/// ```rust
/// use ssh2_config::HostQuery;
///
/// let query = HostQuery::new("web1").user("deploy").local_user("alice");
/// assert_eq!(query, HostQuery::new("web1").user("deploy").local_user("alice"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostQuery {
    host: String,
    user: Option<String>,
    local_user: Option<String>,
}

impl HostQuery {
    /// Creates a query for the host name given on the command line.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ssh2_config::HostQuery;
    ///
    /// let query = HostQuery::new("web1");
    /// ```
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            user: None,
            local_user: None,
        }
    }

    /// Sets the remote user, like the one in `ssh alice@host`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ssh2_config::HostQuery;
    ///
    /// let query = HostQuery::new("web1").user("deploy");
    /// ```
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = Some(user.into());

        self
    }

    /// Sets the local user name, checked by `Match localuser`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ssh2_config::HostQuery;
    ///
    /// let query = HostQuery::new("web1").local_user("alice");
    /// ```
    pub fn local_user(mut self, local_user: impl Into<String>) -> Self {
        self.local_user = Some(local_user.into());

        self
    }
}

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
    /// How each host rule relates to the rules around it.
    rule_origins: Vec<RuleOrigin>,
    /// Last global section or its continuation, used to inherit IgnoreUnknown across readers.
    global_index: Option<usize>,
    /// Top-level file Include directives, keyed by their parent rule, with the index
    /// where that block continues after the expanded rules.
    includes: BTreeMap<usize, (String, usize)>,
    /// Decides the `Match` criteria the library cannot check.
    match_hook: Option<MatchHook>,
}

/// Describes when a host rule is considered, besides its own selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleOrigin {
    /// The rule applies when its own selector matches.
    TopLevel,
    /// The rule comes from an `Include` and applies when the rule at the index applied
    /// and its own selector matches.
    IncludedBy(usize),
    /// The rule is the remainder of a block after an `Include` and applies exactly when
    /// the rule at the index applied.
    Continues(usize),
}

/// Compares parsed configurations, ignoring the home directory used to parse them and the match hook.
impl PartialEq for SshConfig {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            default_algorithms,
            home_dir: _,
            hosts,
            rule_origins,
            global_index: _,
            includes: _,
            match_hook: _,
        } = self;
        let Self {
            default_algorithms: other_default_algorithms,
            home_dir: _,
            hosts: other_hosts,
            rule_origins: other_rule_origins,
            global_index: _,
            includes: _,
            match_hook: _,
        } = other;
        default_algorithms == other_default_algorithms
            && hosts == other_hosts
            && rule_origins == other_rule_origins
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
            rule_origins: vec![RuleOrigin::TopLevel; hosts.len()],
            global_index: hosts
                .first()
                .is_some_and(|host| {
                    host.criteria.is_none()
                        && host.pattern == [HostClause::new(String::from("*"), false)]
                })
                .then_some(0),
            includes: BTreeMap::new(),
            match_hook: None,
            hosts,
        }
    }

    /// Appends a host rule with its origin and returns its index.
    pub(crate) fn append_host(&mut self, host: Host, origin: RuleOrigin) -> usize {
        self.hosts.push(host);
        self.rule_origins.push(origin);
        self.hosts.len() - 1
    }

    /// Returns whether the configuration contains a non-negated `Match final`.
    fn requests_final_pass(&self) -> bool {
        self.hosts
            .iter()
            .filter_map(|host| host.criteria.as_deref())
            .flatten()
            .any(|clause| clause.criterion == MatchCriterion::Final && !clause.negated)
    }

    /// Walks the rules once, merging into `params` those that apply and were not
    /// already applied in `applied`. Replays ordered `SendEnv` entries on both passes.
    /// Returns, for each rule in order, whether it applies.
    ///
    /// `final_host` is the target host of the final pass, or `None` in the first pass.
    fn run_pass(
        &self,
        query: &HostQuery,
        params: &mut HostParams,
        final_host: Option<&str>,
        applied: &[bool],
    ) -> Vec<bool> {
        let mut active: Vec<bool> = Vec::with_capacity(self.hosts.len());
        for (index, rule) in self.hosts.iter().enumerate() {
            let origin = self
                .rule_origins
                .get(index)
                .copied()
                .unwrap_or(RuleOrigin::TopLevel);
            let flag = match origin {
                RuleOrigin::Continues(previous) => active[previous],
                RuleOrigin::TopLevel | RuleOrigin::IncludedBy(_) => {
                    let selector = match rule.criteria.as_deref() {
                        None => rule.intersects(final_host.unwrap_or(&query.host)),
                        Some(clauses) => {
                            let host = match (final_host, params.host_name.as_deref()) {
                                (Some(host), _) => Cow::Borrowed(host),
                                (None, Some(name)) => expand_host_name(name, &query.host),
                                (None, None) => Cow::Borrowed(query.host.as_str()),
                            };
                            let state = MatchState {
                                host: &host,
                                original_host: &query.host,
                                user: query
                                    .user
                                    .as_deref()
                                    .or(params.user.as_deref())
                                    .or(query.local_user.as_deref()),
                                local_user: query.local_user.as_deref(),
                                final_pass: final_host.is_some(),
                                hook: self.match_hook.as_ref(),
                            };
                            clauses_match(clauses, &state)
                        }
                    };
                    match origin {
                        RuleOrigin::IncludedBy(parent) => active[parent] && selector,
                        _ => selector,
                    }
                }
            };
            active.push(flag);
            if !flag {
                continue;
            }
            if applied.get(index).copied().unwrap_or(false) {
                params.apply_send_env(&rule.params.send_env);
            } else {
                debug!(
                    "Merging params for host: {:?} into params {params:?}",
                    rule.pattern
                );
                params.overwrite_if_none(&rule.params);
                trace!("Params after merge: {params:?}");
            }
        }
        active
    }

    /// Resolves the parameters for a query, and returns them with whether each rule applied.
    fn evaluate(&self, query: &HostQuery) -> (HostParams, Vec<bool>) {
        let mut params = HostParams::new(&self.default_algorithms);
        let mut active = self.run_pass(query, &mut params, None, &[]);
        if self.requests_final_pass() {
            let host_name = params.host_name.take();
            let mut final_host = host_name.as_deref().map_or_else(
                || Cow::Borrowed(query.host.as_str()),
                |name| expand_host_name(name, &query.host),
            );
            if let Some(normalized) = normalize_numeric_host(&final_host, params.address_family) {
                if !normalized.eq_ignore_ascii_case(&final_host) {
                    final_host = Cow::Owned(normalized);
                }
            } else if !final_host.contains(':')
                && final_host.bytes().any(|byte| byte.is_ascii_uppercase())
            {
                final_host.to_mut().make_ascii_lowercase();
            }
            let final_active = self.run_pass(query, &mut params, Some(&final_host), &active);
            params.host_name = host_name;
            for (flag, final_flag) in active.iter_mut().zip(final_active) {
                *flag |= final_flag;
            }
        }
        (params, active)
    }

    /// Query params for a certain host. Returns [`HostParams`] for the host.
    ///
    /// `Match user` uses the first applicable `User` setting obtained so far. The local
    /// user is unknown, so `Match localuser` blocks are skipped. Use [`SshConfig::query_with`]
    /// to supply either user explicitly.
    pub fn query<S: AsRef<str>>(&self, pattern: S) -> HostParams {
        self.query_with(&HostQuery::new(pattern.as_ref()))
    }

    /// Query params for a host, evaluating `Match` blocks like OpenSSH does.
    ///
    /// Rules are walked top-down and the first obtained value of each parameter wins. A `Match`
    /// block applies when all its criteria hold, evaluated against what was obtained so far:
    ///
    /// - `host` checks the `HostName` of earlier blocks, with `%h` expanded, or the queried host
    ///   when none was set. A `HostName` declared after the `Match` line does not count.
    /// - `originalhost` checks the queried host.
    /// - `user` checks the user of [`HostQuery::user`], else the `User` of earlier blocks, else
    ///   [`HostQuery::local_user`]. When none is known, the block never applies.
    /// - `localuser` checks [`HostQuery::local_user`]. When it is not set, the block never applies.
    /// - `all` always holds.
    /// - `canonical` and `final` hold only in the final pass.
    ///
    /// When the configuration contains a non-negated `Match final`, a second, final pass runs
    /// after the first one, like in `ssh`. It fixes the target host to the `HostName` of the
    /// first pass, or to the queried host, and keeps the values already obtained.
    ///
    /// The criteria the library cannot check, which are `exec`, `localnetwork`, `tagged`,
    /// `command`, `version` and `sessiontype`, are decided by the hook set with
    /// [`SshConfig::match_hook`]. Without a hook, or when it answers `None`, the whole block
    /// does not apply, negated or not. The library never runs commands or reads the network.
    ///
    /// [`HostParams::host_name`] is returned as written, with `%h` unexpanded.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ssh2_config::{HostQuery, ParseRule, SshConfig};
    ///
    /// let mut reader = "Match host *.example.com user deploy\n    Port 2222\n".as_bytes();
    /// let config = SshConfig::default()
    ///     .parse(&mut reader, ParseRule::STRICT)
    ///     .expect("Failed to parse configuration");
    ///
    /// let query = HostQuery::new("www.example.com").user("deploy");
    /// assert_eq!(config.query_with(&query).port, Some(2222));
    /// assert_eq!(config.query("www.example.com").port, None);
    /// ```
    pub fn query_with(&self, query: &HostQuery) -> HostParams {
        self.evaluate(query).0
    }

    /// Get an iterator over the [`Host`]s which intersect with the given host pattern
    ///
    /// `Match` blocks are evaluated as in [`SshConfig::query`].
    pub fn intersecting_hosts(&self, pattern: &str) -> impl Iterator<Item = &'_ Host> {
        let (_, active) = self.evaluate(&HostQuery::new(pattern));
        self.hosts
            .iter()
            .zip(active)
            .filter(|(_, active)| *active)
            .map(|(host, _)| host)
    }

    /// Set default algorithms for ssh.
    ///
    /// If you want to use the default algorithms from the system, you can use the `Default::default()` method.
    pub fn default_algorithms(mut self, algos: DefaultAlgorithms) -> Self {
        self.default_algorithms = algos;

        self
    }

    /// Sets the hook that decides the `Match` criteria the library cannot check.
    ///
    /// The hook gets the `exec`, `localnetwork`, `tagged`, `command`, `version` and
    /// `sessiontype` criteria, with the query context, and answers `Some(true)` or
    /// `Some(false)` for the criterion before negation: `Match !exec foo` applies when the hook
    /// answers `Some(false)` for `foo`. When it answers `None`, or no hook is set, the whole
    /// block does not apply.
    ///
    /// The hook may run several times per query: once per pass, and again from
    /// [`SshConfig::intersecting_hosts`]. It is not called after an earlier criterion of the
    /// same block failed, like OpenSSH skips `exec` then. `exec` arguments arrive as written,
    /// with OpenSSH `TOKENS` such as `%h` unexpanded. The hook can be set before or after
    /// parsing, and does not take part in comparing configurations.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use ssh2_config::{MatchCriterion, ParseRule, SshConfig};
    ///
    /// let mut reader = "Match exec \"test -f /etc/office\"\n    Port 2222\n".as_bytes();
    /// let config = SshConfig::default()
    ///     .parse(&mut reader, ParseRule::STRICT)
    ///     .expect("Failed to parse configuration")
    ///     .match_hook(|context| match context.criterion {
    ///         MatchCriterion::Exec(command) => Some(command == "test -f /etc/office"),
    ///         _ => None,
    ///     });
    ///
    /// assert_eq!(config.query("any").port, Some(2222));
    /// ```
    pub fn match_hook(
        mut self,
        hook: impl Fn(&MatchContext<'_>) -> Option<bool> + Send + Sync + 'static,
    ) -> Self {
        self.match_hook = Some(MatchHook::new(hook));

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

    use std::sync::{Arc, Mutex};
    use std::time::Duration;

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

    fn parse_config(input: &str) -> SshConfig {
        SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut input.as_bytes(), ParseRule::STRICT)
            .expect("Failed to parse configuration")
    }

    #[test]
    fn should_match_host_against_target_host_name() {
        let config = parse_config("Match host web*\n    User www\n");
        assert_eq!(config.query("web1").user.as_deref(), Some("www"));
        assert_eq!(config.query("db1").user, None);
    }

    #[test]
    fn should_match_host_against_host_name_from_earlier_block() {
        let config = parse_config(concat!(
            "Host alias\n    HostName web1.example.com\n",
            "Match host web1.example.com\n    User www\n",
            "Match originalhost web1.example.com\n    Port 2222\n",
            "Match originalhost alias\n    Compression yes\n",
        ));
        let params = config.query("alias");
        assert_eq!(params.user.as_deref(), Some("www"));
        assert_eq!(params.port, None);
        assert_eq!(params.compression, Some(true));
    }

    #[test]
    fn should_ignore_host_name_declared_after_match_block() {
        let config = parse_config(concat!(
            "Match host web1.example.com\n    User www\n",
            "Host alias\n    HostName web1.example.com\n",
        ));
        let params = config.query("alias");
        assert_eq!(params.host_name.as_deref(), Some("web1.example.com"));
        assert_eq!(params.user, None);
    }

    #[test]
    fn should_expand_host_token_before_matching_host() {
        let config = parse_config(
            "Host db\n    HostName %h.internal\nMatch host db.internal\n    Port 5432\n",
        );
        let params = config.query("db");
        assert_eq!(params.port, Some(5432));
        assert_eq!(params.host_name.as_deref(), Some("%h.internal"));
    }

    #[test]
    fn should_match_host_case_insensitively_and_user_case_sensitively() {
        let config = parse_config(concat!(
            "Match host WEB1.Example.com\n    Port 2222\n",
            "Match user Alice\n    Compression yes\n",
        ));
        let params = config.query_with(&HostQuery::new("web1.example.COM").user("alice"));
        assert_eq!(params.port, Some(2222));
        assert_eq!(params.compression, None);
    }

    #[test]
    fn should_apply_openssh_pattern_list_negation() {
        let config = parse_config(concat!(
            "Match host *.example.com,!secret.example.com\n    User www\n",
            "Match host !secret.example.com\n    Port 2222\n",
            "Match !host *.example.com\n    Compression yes\n",
        ));

        let www = config.query("www.example.com");
        assert_eq!(www.user.as_deref(), Some("www"));
        assert_eq!(www.port, None);
        assert_eq!(www.compression, None);

        let secret = config.query("secret.example.com");
        assert_eq!(secret.user, None);
        assert_eq!(secret.port, None);
        assert_eq!(secret.compression, None);

        let other = config.query("other.net");
        assert_eq!(other.user, None);
        assert_eq!(other.port, None);
        assert_eq!(other.compression, Some(true));
    }

    #[test]
    fn should_require_every_criterion_of_a_match_block() {
        let config = parse_config("Match host *.example.com user deploy\n    Port 2222\n");
        let query =
            |host: &str, user: &str| config.query_with(&HostQuery::new(host).user(user)).port;
        assert_eq!(query("www.example.com", "deploy"), Some(2222));
        assert_eq!(query("www.example.com", "alice"), None);
        assert_eq!(query("www.example.net", "deploy"), None);
    }

    #[test]
    fn should_resolve_match_user_like_openssh() {
        let config = parse_config(concat!(
            "Host configured\n    User bob\n",
            "Match user alice\n    Port 2222\n",
            "Match user bob\n    Compression yes\n",
        ));

        // The query user wins over `User`, like `ssh alice@configured`.
        let explicit = config.query_with(
            &HostQuery::new("configured")
                .user("alice")
                .local_user("carol"),
        );
        assert_eq!(explicit.port, Some(2222));
        assert_eq!(explicit.compression, None);

        // Without one, the `User` of an earlier block counts.
        let from_config = config.query_with(&HostQuery::new("configured").local_user("alice"));
        assert_eq!(from_config.port, None);
        assert_eq!(from_config.compression, Some(true));

        // Without either, the local user counts.
        let local = config.query_with(&HostQuery::new("other").local_user("alice"));
        assert_eq!(local.port, Some(2222));
        assert_eq!(local.compression, None);
    }

    #[test]
    fn should_match_users_only_when_known() {
        let config = parse_config(concat!(
            "Match localuser alice\n    Port 2222\n",
            "Match !localuser alice\n    Compression yes\n",
            "Match user *\n    User fallback\n",
            "Match !user root\n    ConnectTimeout 5\n",
        ));

        let alice = config.query_with(&HostQuery::new("h").local_user("alice"));
        assert_eq!(alice.port, Some(2222));
        assert_eq!(alice.compression, None);
        assert_eq!(alice.user.as_deref(), Some("fallback"));
        assert_eq!(alice.connect_timeout, Some(Duration::from_secs(5)));

        let bob = config.query_with(&HostQuery::new("h").local_user("bob"));
        assert_eq!(bob.port, None);
        assert_eq!(bob.compression, Some(true));
        assert_eq!(bob.user.as_deref(), Some("fallback"));

        let unknown = config.query("h");
        assert_eq!(unknown.port, None);
        assert_eq!(unknown.compression, None);
        assert_eq!(unknown.user, None);
        assert_eq!(unknown.connect_timeout, None);
    }

    #[test]
    fn should_match_all_criterion() {
        let config = parse_config(concat!(
            "Match !all\n    Port 1\n",
            "Match host web all\n    User www\n",
            "Match all\n    Compression yes\n",
        ));

        let web = config.query("web");
        assert_eq!(web.port, None);
        assert_eq!(web.user.as_deref(), Some("www"));
        assert_eq!(web.compression, Some(true));

        let db = config.query("db");
        assert_eq!(db.port, None);
        assert_eq!(db.user, None);
        assert_eq!(db.compression, Some(true));
    }

    #[test]
    fn should_evaluate_canonical_and_final_outside_the_final_pass() {
        let config = parse_config(concat!(
            "Match canonical\n    Port 1\n",
            "Match !canonical\n    User first\n",
            "Match !final\n    Compression yes\n",
        ));
        let params = config.query("h");
        assert_eq!(params.port, None);
        assert_eq!(params.user.as_deref(), Some("first"));
        assert_eq!(params.compression, Some(true));
    }

    #[test]
    fn should_never_apply_unchecked_criteria_without_a_hook() {
        for criteria in [
            "exec true",
            "!exec false",
            "localnetwork 0.0.0.0/0",
            "!localnetwork 10.0.0.0/8",
            r#"tagged """#,
            "!tagged prod",
            r#"command """#,
            "!command sftp",
            "version *",
            "!version OpenSSH_1.0",
            "sessiontype shell",
            "!sessiontype none",
            "host * exec true",
        ] {
            let config = parse_config(&format!("Match {criteria}\n    Port 2222\n"));
            let params = config.query_with(&HostQuery::new("h").user("u").local_user("l"));
            assert_eq!(params.port, None, "Match {criteria}");
        }
    }

    #[test]
    fn should_list_matching_match_blocks_as_intersecting_hosts() {
        let config = parse_config(concat!(
            "Host web\n    User www\n",
            "Match host web\n    Port 2222\n",
            "Match host db\n    Port 5432\n",
        ));
        let ports: Vec<_> = config
            .intersecting_hosts("web")
            .map(|host| host.params.port)
            .collect();
        assert_eq!(ports, vec![None, None, Some(2222)]);
    }

    #[test]
    fn should_run_final_pass_when_match_final_is_present() {
        let config = parse_config(concat!(
            "Match canonical\n    User canonical\n",
            "Match final\n    Port 2222\n",
            "Match !final\n    Compression yes\n",
        ));
        let params = config.query("h");
        assert_eq!(params.user.as_deref(), Some("canonical"));
        assert_eq!(params.port, Some(2222));
        assert_eq!(params.compression, Some(true));
        assert_eq!(
            config
                .intersecting_hosts("h")
                .filter(|host| host.criteria.is_some())
                .count(),
            3
        );
    }

    #[test]
    fn should_keep_first_obtained_values_across_final_pass() {
        let config =
            parse_config("Host *\n    Port 22\nMatch final\n    Port 2222\n    User final\n");
        let params = config.query("h");
        assert_eq!(params.port, Some(22));
        assert_eq!(params.user.as_deref(), Some("final"));
    }

    #[test]
    fn should_keep_implicit_destination_in_final_pass() {
        let config = parse_config("Match final\n    HostName alternate.example\n    Port 2222\n");
        let params = config.query("demo");
        assert_eq!(params.host_name, None);
        assert_eq!(params.port, Some(2222));
    }

    #[test]
    fn should_reapply_send_env_in_order_in_final_pass() {
        let config = parse_config(concat!(
            "Match final\n    SendEnv FOO KEEP\n",
            "Host *\n    SendEnv -FOO BAR\n",
        ));
        assert_eq!(config.query("demo").send_env, ["BAR", "KEEP", "BAR"]);
    }

    #[test]
    fn should_match_host_name_declared_later_in_final_pass() {
        let config = parse_config(concat!(
            "Match final host web1.example.com\n    User www\n",
            "Host Alias\n    HostName Web1.Example.COM\n",
            "Host web1.example.com\n    Port 2200\n",
            "Match final originalhost Alias\n    Compression yes\n",
        ));
        assert_eq!(config.query("Alias").port, Some(2200));
        assert_eq!(config.query("Alias").compression, Some(true));
        assert_eq!(config.query("Alias").user.as_deref(), Some("www"));
        assert_eq!(config.query("other").user, None);
    }

    #[test]
    fn should_normalize_ipv4_target_in_final_pass() {
        for original in ["127.1", "2130706433", "0x7f000001"] {
            let config = parse_config(&format!(
                "CanonicalizeHostname no\nMatch final host 127.0.0.1 originalhost {original}\n    Port 2222\n"
            ));
            assert_eq!(config.query(original).port, Some(2222), "{original}");
        }
        let ipv6_only =
            parse_config("AddressFamily inet6\nMatch final host 127.0.0.1\n    Port 2222\n");
        assert_eq!(ipv6_only.query("127.1").port, None);
    }

    #[test]
    fn should_normalize_ipv6_target_in_final_pass() {
        let config = parse_config(concat!(
            "CanonicalizeHostname no\n",
            "Host demo\n    HostName 0:0:0:0:0:0:0:1\n",
            "Match final host ::1 originalhost demo,0:0:0:0:0:0:0:1\n    Port 2222\n",
        ));
        assert_eq!(config.query("demo").port, Some(2222));
        assert_eq!(config.query("0:0:0:0:0:0:0:1").port, Some(2222));

        let ipv4_only = parse_config(concat!(
            "AddressFamily inet\n",
            "Match final host ::1\n    Port 2222\n",
            "Match final host 0:0:0:0:0:0:0:1\n    Port 2200\n",
        ));
        assert_eq!(ipv4_only.query("0:0:0:0:0:0:0:1").port, Some(2200));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn should_format_ipv6_scope_in_final_pass() {
        let interface = if cfg!(target_os = "linux") {
            c"lo"
        } else {
            c"lo0"
        };
        // SAFETY: the string literal is NUL-terminated and lives throughout the call.
        let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
        assert_ne!(index, 0);
        let interface = interface.to_str().unwrap();
        let scoped = parse_config(&format!(
            "Match final host fe80::1%{interface}\n    Port 2200\n"
        ));
        assert_eq!(
            scoped.query(format!("fe80:0:0:0:0:0:0:1%{index}")).port,
            Some(2200)
        );
    }

    #[test]
    fn should_not_repeat_list_values_in_final_pass() {
        let config = parse_config(concat!(
            "Host h\n    IdentityFile /keys/a\n    RemoteForward 8080\n",
            "Match final\n    IdentityFile /keys/b\n",
        ));
        let params = config.query("h");
        assert_eq!(
            params.identity_file,
            Some(vec![PathBuf::from("/keys/a"), PathBuf::from("/keys/b")])
        );
        assert_eq!(
            params.remote_forward,
            vec![RemoteForward::new(ForwardListen::Port(8080), None)]
        );
    }

    #[test]
    fn should_ask_the_match_hook_for_unchecked_criteria() {
        let input = concat!(
            "Match exec true\n    Port 2222\n",
            "Match !exec false\n    User www\n",
            "Match exec unknown\n    Compression yes\n",
            "Match !exec unknown\n    ForwardAgent yes\n",
            "Match localnetwork 10.0.0.0/8\n    ConnectTimeout 5\n",
        );
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .match_hook(|context| match context.criterion {
                MatchCriterion::Exec(command) if command == "true" => Some(true),
                MatchCriterion::Exec(command) if command == "false" => Some(false),
                MatchCriterion::LocalNetwork(_) => Some(true),
                _ => None,
            })
            .parse(&mut input.as_bytes(), ParseRule::STRICT)
            .expect("Failed to parse configuration");

        let params = config.clone().query("h");
        assert_eq!(params.port, Some(2222));
        assert_eq!(params.user.as_deref(), Some("www"));
        assert_eq!(params.compression, None);
        assert_eq!(params.forward_agent, None);
        assert_eq!(params.connect_timeout, Some(Duration::from_secs(5)));

        assert_eq!(config, parse_config(input));
        assert_eq!(parse_config(input).query("h").port, None);
    }

    #[test]
    fn should_pass_query_context_to_the_match_hook() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let config = parse_config(concat!(
            "Host alias\n    HostName real.example.com\n    User deploy\n",
            "Match tagged prod\n    Port 2222\n",
        ))
        .match_hook(move |context| {
            recorder.lock().unwrap().push((
                context.criterion.clone(),
                context.host.to_string(),
                context.original_host.to_string(),
                context.user.map(str::to_string),
                context.local_user.map(str::to_string),
                context.final_pass,
            ));
            Some(true)
        });

        let params = config.query_with(&HostQuery::new("alias").local_user("alice"));
        assert_eq!(params.port, Some(2222));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(
                MatchCriterion::Tagged("prod".to_string()),
                "real.example.com".to_string(),
                "alias".to_string(),
                Some("deploy".to_string()),
                Some("alice".to_string()),
                false,
            )]
        );
    }

    #[test]
    fn should_not_call_the_match_hook_after_a_failed_criterion() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&calls);
        let config = parse_config(concat!(
            "Match host other exec a\n    Port 1\n",
            "Match exec b exec c\n    Port 2\n",
        ))
        .match_hook(move |context| {
            let MatchCriterion::Exec(command) = context.criterion else {
                return None;
            };
            recorder.lock().unwrap().push(command.clone());
            Some(command != "b")
        });

        assert_eq!(config.query("h").port, None);
        assert_eq!(*calls.lock().unwrap(), vec!["b".to_string()]);
    }

    #[test]
    fn should_call_the_match_hook_in_the_final_pass() {
        let passes = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&passes);
        let config =
            parse_config("Match final exec check\n    Port 2222\n").match_hook(move |context| {
                recorder.lock().unwrap().push(context.final_pass);
                Some(context.final_pass)
            });

        assert_eq!(config.query("h").port, Some(2222));
        assert_eq!(*passes.lock().unwrap(), vec![true]);
    }
}
