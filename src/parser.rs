//! # parser
//!
//! Ssh config parser

use std::borrow::Cow;
use std::fs::File;
use std::io::{BufRead, BufReader, Error as IoError};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use bitflags::bitflags;
use glob::{Pattern, glob};
use thiserror::Error;

use super::{Host, HostClause, HostParams, RuleOrigin, SshConfig};
use crate::match_clause::validate_local_network;
use crate::params::AlgorithmsRule;
use crate::{
    DefaultAlgorithms, ForwardDestination, ForwardListen, MatchClause, MatchCriterion,
    RemoteForward,
};

// modules
mod field;
mod value;
pub(crate) use field::Field;

pub type SshParserResult<T> = Result<T, SshParserError>;

/// State shared by a parse and every file it includes.
pub(crate) struct IncludeContext {
    /// Resolved home directory used to expand `~` and relative `Include` paths.
    home: Option<PathBuf>,
    /// Canonical paths of the files currently being included.
    stack: Vec<PathBuf>,
}

impl IncludeContext {
    /// Creates a context with the given home directory and no file being included.
    pub(crate) fn new(home: Option<PathBuf>) -> Self {
        Self {
            home,
            stack: Vec::new(),
        }
    }
}

/// Ssh config parser error
#[derive(Debug, Error)]
pub enum SshParserError {
    #[error("expected boolean value ('yes', 'no')")]
    ExpectedBoolean,
    #[error("expected port number")]
    ExpectedPort,
    #[error("expected unsigned value")]
    ExpectedUnsigned,
    #[error("expected time value")]
    ExpectedTime,
    #[error("expected algorithms")]
    ExpectedAlgorithms,
    #[error("expected path")]
    ExpectedPath,
    /// A `~` or relative path needs a home directory, and none is available.
    ///
    /// The string is the argument that needed the home directory.
    #[error("home directory not found for argument: {0}")]
    HomeNotFound(String),
    /// An `Include` chain reached a file that is already being included.
    ///
    /// The path is the canonical path of the file that closes the loop.
    #[error("include cycle detected: {path}", path = .0.display())]
    IncludeCycle(PathBuf),
    #[error("IO error: {0}")]
    Io(#[from] IoError),
    #[error("glob error: {0}")]
    Glob(#[from] glob::GlobError),
    #[error("invalid quotes")]
    InvalidQuotes,
    /// Invalid arguments for `LocalForward`, `DynamicForward`, or `RemoteForward`.
    #[error("invalid forward arguments: {0:?}")]
    InvalidForward(Vec<String>),
    #[error("missing argument")]
    MissingArgument,
    /// A `Match` criterion that needs an argument has none, or has an empty one.
    ///
    /// The string is the criterion as written, such as `host`, `!user` or `user=`.
    #[error("missing argument for Match criterion: {criterion}", criterion = .0)]
    MissingMatchArgument(String),
    /// The `all` criterion must appear alone or as the second and last criterion on a `Match` line.
    #[error("Match criterion 'all' must appear alone or as the second and last criterion")]
    MatchAllNotAlone,
    /// A `Match` line uses a criterion that OpenSSH does not support.
    ///
    /// The string is the criterion as written, such as `bogus` or `!Tag`.
    #[error("unsupported Match criterion: {criterion}", criterion = .0)]
    UnsupportedMatchCriterion(String),
    /// A `Match localnetwork` argument is not a list of valid CIDR networks.
    ///
    /// The string is the list as written, after unquoting.
    #[error("invalid Match localnetwork list: {list}", list = .0)]
    InvalidLocalNetwork(String),
    #[error("pattern error: {0}")]
    PatternError(#[from] glob::PatternError),
    #[error("unknown field: {0}")]
    UnknownField(String, Vec<String>),
    #[error("unsupported value: {0}")]
    UnsupportedValue(String),
}

bitflags! {
    /// The parsing mode
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct ParseRule: u8 {
        /// Don't allow any invalid field or value
        const STRICT = 0b00000000;
        /// Allow unknown field
        const ALLOW_UNKNOWN_FIELDS = 0b00000001;
    }
}

// -- parser

/// Ssh config parser
pub(crate) struct SshConfigParser;

impl SshConfigParser {
    /// Parse reader lines and apply parameters to configuration
    ///
    /// `include` holds the home directory used to expand `~` and relative `Include` paths,
    /// and the canonical paths of the files currently being included.
    pub(crate) fn parse(
        config: &mut SshConfig,
        reader: &mut impl BufRead,
        rules: ParseRule,
        ignore_unknown: Option<Vec<String>>,
        include: &mut IncludeContext,
    ) -> SshParserResult<()> {
        // Options preceding the first `Host` section
        // are parsed as command line options;
        // overriding all following host-specific options.
        //
        // See https://github.com/openssh/openssh-portable/blob/master/readconf.c#L1173-L1176
        let mut default_params = HostParams::new(&config.default_algorithms);
        default_params.ignore_unknown = ignore_unknown.or_else(|| {
            config
                .global_index
                .and_then(|index| config.hosts[index].params.ignore_unknown.clone())
        });
        let mut current_host_index = config.append_host(
            Host::new(
                vec![HostClause::new(String::from("*"), false)],
                default_params,
            ),
            RuleOrigin::TopLevel,
        );

        // Includes split the global section into multiple stored rules.
        let mut global_index = current_host_index;
        let mut lines = reader.lines();
        // iter lines
        loop {
            let line = match lines.next() {
                None => break,
                Some(Err(err)) => return Err(SshParserError::Io(err)),
                Some(Ok(line)) => line,
            };
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            // tokenize
            let (field, args) = match Self::tokenize_line(&line) {
                Ok((field, args)) => (field, args),
                Err(SshParserError::UnknownField(field, args))
                    if rules.intersects(ParseRule::ALLOW_UNKNOWN_FIELDS)
                        || config.hosts[current_host_index].params.ignored(&field) =>
                {
                    config.hosts[current_host_index]
                        .params
                        .ignored_fields
                        .insert(field, args);
                    continue;
                }
                Err(SshParserError::UnknownField(field, args)) => {
                    return Err(SshParserError::UnknownField(field, args));
                }
                Err(err) => return Err(err),
            };
            // If field is block, init a new block
            if field == Field::Host {
                // Pass `ignore_unknown` from global overrides down into the tokenizer.
                let mut params = HostParams::new(&config.default_algorithms);
                params.ignore_unknown = config.hosts[global_index].params.ignore_unknown.clone();
                let pattern = Self::parse_host(args)?;
                trace!("Adding new host: {pattern:?}",);

                // Add a new host
                // Update current host index
                current_host_index =
                    config.append_host(Host::new(pattern, params), RuleOrigin::TopLevel);
            } else if field == Field::Match {
                let mut params = HostParams::new(&config.default_algorithms);
                params.ignore_unknown = config.hosts[global_index].params.ignore_unknown.clone();
                let criteria = Self::parse_match(args)?;
                trace!("Adding new match block: {criteria:?}",);

                current_host_index =
                    config.append_host(Host::new_match(criteria, params), RuleOrigin::TopLevel);
            } else if field == Field::Include {
                let (pattern, criteria, ignore_unknown) = {
                    let host = &config.hosts[current_host_index];
                    (
                        host.pattern.clone(),
                        host.criteria.clone(),
                        host.params.ignore_unknown.clone(),
                    )
                };
                let new_hosts = Self::include_files(
                    args,
                    current_host_index,
                    config.hosts.len(),
                    rules,
                    &config.default_algorithms,
                    ignore_unknown.clone(),
                    include,
                )?;
                for (host, origin) in new_hosts {
                    config.append_host(host, origin);
                }

                let mut params = HostParams::new(&config.default_algorithms);
                params.ignore_unknown = ignore_unknown;
                let mut continuation = Host::new(pattern, params);
                continuation.criteria = criteria;
                let parent = current_host_index;
                current_host_index =
                    config.append_host(continuation, RuleOrigin::Continues(parent));
                if parent == global_index {
                    global_index = current_host_index;
                }
                if include.stack.is_empty() {
                    config
                        .includes
                        .insert(parent, (line.trim().to_owned(), current_host_index));
                }
            } else {
                // Update field
                Self::update_host(
                    field,
                    args,
                    &mut config.hosts[current_host_index],
                    include.home.as_deref(),
                )?;
            }
        }

        config.global_index = Some(global_index);
        Ok(())
    }

    /// Strip comments from line (quote-aware)
    fn strip_comments(s: &str) -> String {
        let mut in_quotes = false;
        let mut result = String::new();

        for c in s.chars() {
            match c {
                '"' => {
                    in_quotes = !in_quotes;
                    result.push(c);
                }
                '#' if !in_quotes => {
                    // Found a comment outside quotes, stop here
                    break;
                }
                _ => {
                    result.push(c);
                }
            }
        }

        result
    }

    /// Split an argument string by whitespace while keeping quoted spans (`"..."`) as part of
    /// the same token. Backslash escapes inside quotes (`\"`, `\\`) are preserved verbatim so
    /// the caller can decide whether to unescape. Tokens may mix quoted and unquoted parts
    /// (e.g. `KEY="value with spaces"`).
    fn split_args_respecting_quotes(s: &str) -> Vec<String> {
        let mut result = Vec::new();
        let mut current = String::new();
        let mut has_token = false;
        let mut in_quotes = false;
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if in_quotes {
                current.push(c);
                if c == '\\' {
                    if let Some(&nc) = chars.peek() {
                        current.push(nc);
                        chars.next();
                    }
                } else if c == '"' {
                    in_quotes = false;
                }
            } else if c.is_whitespace() {
                if has_token {
                    result.push(std::mem::take(&mut current));
                    has_token = false;
                }
            } else if c == '"' {
                current.push(c);
                in_quotes = true;
                has_token = true;
            } else {
                current.push(c);
                has_token = true;
            }
        }
        if has_token {
            result.push(current);
        }
        result
    }

    /// Count unescaped double quotes in a string.
    /// A quote is considered escaped if preceded by a backslash that is not itself escaped.
    fn count_unescaped_quotes(s: &str) -> usize {
        let mut count = 0;
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '\\' && i + 1 < chars.len() {
                // Skip the escaped character
                i += 2;
            } else if chars[i] == '"' {
                count += 1;
                i += 1;
            } else {
                i += 1;
            }
        }
        count
    }

    /// Check if a string ends with an unescaped double quote.
    fn ends_with_unescaped_quote(s: &str) -> bool {
        if !s.ends_with('"') {
            return false;
        }
        // Count trailing backslashes before the final quote
        let chars: Vec<char> = s.chars().collect();
        let mut backslash_count = 0;
        for i in (0..chars.len() - 1).rev() {
            if chars[i] == '\\' {
                backslash_count += 1;
            } else {
                break;
            }
        }
        // If even number of backslashes, the quote is unescaped
        backslash_count % 2 == 0
    }

    /// Process escape sequences in a string.
    /// Handles: \" -> ", \\ -> \, \' -> '
    /// Unrecognized escapes preserve the backslash.
    fn unescape_string(s: &str) -> String {
        let mut result = String::with_capacity(s.len());
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '\\' && i + 1 < chars.len() {
                let next = chars[i + 1];
                match next {
                    '"' | '\\' | '\'' => {
                        // Recognized escape sequence: skip backslash, add the character
                        result.push(next);
                        i += 2;
                    }
                    _ => {
                        // Unrecognized escape: preserve the backslash
                        result.push(chars[i]);
                        i += 1;
                    }
                }
            } else {
                result.push(chars[i]);
                i += 1;
            }
        }
        result
    }

    /// Update current given host with field argument
    fn update_host(
        field: Field,
        args: Vec<String>,
        host: &mut Host,
        home: Option<&Path>,
    ) -> SshParserResult<()> {
        trace!("parsing field {field:?} with args {args:?}",);
        host.params.update(field, args, home)
    }

    /// Resolve the include path for a given path match.
    ///
    /// Absolute paths are returned as-is. `~` and `~` plus a path separator are expanded against `home`,
    /// other `~`-prefixed paths, such as `~user/...`, are kept as-is, like [`Self::parse_path_arg`] does,
    /// and any other relative path is resolved against `home/.ssh`.
    ///
    /// The result is a glob pattern: `home` is escaped, so only `path_match` carries pattern syntax.
    fn resolve_include_path(path_match: &str, home: Option<&Path>) -> SshParserResult<String> {
        #[cfg(windows)]
        const PATH_SEPARATOR: &str = "\\";
        #[cfg(unix)]
        const PATH_SEPARATOR: &str = "/";

        let escaped_home =
            |home: &Path| PathBuf::from(Pattern::escape(&home.display().to_string()));

        if path_match.starts_with(PATH_SEPARATOR) {
            Ok(path_match.to_string())
        } else if let Some((home, rest)) = Self::split_home_prefix(path_match, home)? {
            Ok(Self::join_home(&escaped_home(home), rest)
                .display()
                .to_string())
        } else if path_match.starts_with('~') {
            Ok(path_match.to_string())
        } else {
            let home = home.ok_or_else(|| SshParserError::HomeNotFound(path_match.to_string()))?;
            Ok(escaped_home(home)
                .join(".ssh")
                .join(path_match)
                .display()
                .to_string())
        }
    }

    /// Include every file matched by each path argument, in order, and return its ordered host rules with their origins.
    ///
    /// `parent` is the index of the rule holding the `Include` and `first_index` the index the first returned rule will get,
    /// so the origins of the returned rules point at final indices.
    ///
    /// `include.stack` holds the canonical paths of the files currently being included,
    /// so an include that reaches one of them fails with [`SshParserError::IncludeCycle`].
    fn include_files(
        args: Vec<String>,
        parent: usize,
        first_index: usize,
        rules: ParseRule,
        default_algos: &DefaultAlgorithms,
        ignore_unknown: Option<Vec<String>>,
        include: &mut IncludeContext,
    ) -> SshParserResult<Vec<(Host, RuleOrigin)>> {
        if args.is_empty() {
            return Err(SshParserError::MissingArgument);
        }

        let mut new_hosts = vec![];

        for arg in args {
            let path_match = Self::resolve_include_path(&arg, include.home.as_deref())?;

            trace!("include files: {path_match}",);
            let files = glob(&path_match)?;

            for file in files {
                let file = file?;
                let canonical = file.canonicalize()?;
                if include.stack.contains(&canonical) {
                    return Err(SshParserError::IncludeCycle(canonical));
                }
                trace!("including file: {}", file.display());
                let mut reader = BufReader::new(File::open(file)?);
                let mut sub_config = SshConfig::default().default_algorithms(default_algos.clone());
                include.stack.push(canonical);
                let parsed = Self::parse(
                    &mut sub_config,
                    &mut reader,
                    rules,
                    ignore_unknown.clone(),
                    include,
                );
                include.stack.pop();
                parsed?;

                let SshConfig {
                    hosts: sub_hosts,
                    rule_origins: sub_origins,
                    ..
                } = sub_config;
                let offset = first_index + new_hosts.len();
                for (sub_host, sub_origin) in sub_hosts.into_iter().zip(sub_origins) {
                    trace!("adding sub-host: {sub_host:?}",);
                    let origin = match sub_origin {
                        RuleOrigin::TopLevel => RuleOrigin::IncludedBy(parent),
                        RuleOrigin::IncludedBy(index) => RuleOrigin::IncludedBy(index + offset),
                        RuleOrigin::Continues(index) => RuleOrigin::Continues(index + offset),
                    };
                    new_hosts.push((sub_host, origin));
                }
            }
        }

        Ok(new_hosts)
    }

    /// Read one keyword token using OpenSSH's `strdelim` separators and double quotes.
    fn keyword_token(line: &str) -> Option<(Cow<'_, str>, &str)> {
        const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
        let Some(index) = line.find(|c| SPACE.contains(&c) || matches!(c, '=' | '"')) else {
            return Some((Cow::Borrowed(line), ""));
        };
        let (prefix, rest) = line.split_at(index);
        if let Some(quoted) = rest.strip_prefix('"') {
            let (suffix, args) = quoted.split_once('"')?;
            return Some((
                Cow::Owned(format!("{prefix}{suffix}")),
                args.trim_start_matches(SPACE),
            ));
        }
        let rest = rest.trim_start_matches(SPACE);
        let args = rest
            .strip_prefix('=')
            .unwrap_or(rest)
            .trim_start_matches(SPACE);
        Some((Cow::Borrowed(prefix), args))
    }

    /// Tokenize line if possible. Returns [`Field`] name and args as a [`Vec`] of [`String`].
    ///
    /// All of these lines are valid for tokenization
    ///
    /// ```txt
    /// IgnoreUnknown=Pippo,Pluto
    /// ConnectTimeout = 15
    /// Ciphers "Pepperoni Pizza,Margherita Pizza,Hawaiian Pizza"
    /// Macs="Pasta Carbonara,Pasta con tonno"
    /// ```
    ///
    /// So lines have syntax `field args...`, `field=args...`, `field "args"`, `field="args"`
    fn tokenize_line(line: &str) -> SshParserResult<(Field, Vec<String>)> {
        let match_line = line.trim_end_matches([' ', '\t', '\r', '\n', '\x0c']);
        let openssh_keyword = Self::keyword_token(match_line).and_then(|(keyword, args)| {
            if keyword.is_empty() {
                Self::keyword_token(args)
            } else {
                Some((keyword, args))
            }
        });
        if let Some((keyword, args)) = &openssh_keyword
            && keyword.eq_ignore_ascii_case("Match")
        {
            return Ok((Field::Match, Self::split_match_args(args)?));
        }

        let trimmed_line = line.trim();
        let (keyword, other_tokens) = trimmed_line
            .split_once(|c: char| c == '=' || c.is_whitespace())
            .ok_or(SshParserError::MissingArgument)?;
        // Other fields retain their existing whitespace rules. Those rules may also split
        // a longer OpenSSH keyword (for example one containing a form feed) at "Match".
        let (field, other_tokens) = if keyword.eq_ignore_ascii_case("Match") {
            let (name, args) = openssh_keyword.ok_or(SshParserError::InvalidQuotes)?;
            (Err(name.into_owned()), args)
        } else {
            (Field::from_str(keyword), other_tokens)
        };

        let other_tokens = other_tokens.trim().trim_start_matches('=').trim();
        trace!("tokenized line '{line}' - field '{field:?}' with args '{other_tokens}'");

        let field = match field {
            Ok(field) if field.takes_command() => {
                let command = if field == Field::VersionAddendum {
                    other_tokens
                        .split('#')
                        .next()
                        .unwrap_or_default()
                        .trim_end()
                } else {
                    other_tokens
                };
                if command.is_empty() {
                    return Err(SshParserError::MissingArgument);
                }
                return Ok((field, vec![command.to_string()]));
            }
            field => field,
        };
        let other_tokens = Self::strip_comments(other_tokens);
        let other_tokens = other_tokens.trim_end();

        // Validate quotes - count unescaped quotes (not preceded by backslash)
        let unescaped_quote_count = Self::count_unescaped_quotes(other_tokens);
        if unescaped_quote_count % 2 != 0 {
            return Err(SshParserError::InvalidQuotes);
        }

        // split arguments while respecting quoted spans (whitespace inside quotes is preserved)
        let raw_tokens = Self::split_args_respecting_quotes(other_tokens);

        let args = raw_tokens
            .iter()
            .map(|arg| Self::unquote_argument(arg))
            .collect();

        match field {
            Ok(field) => Ok((field, args)),
            Err(name) => Err(SshParserError::UnknownField(name, args)),
        }
    }

    // -- value parsers

    fn one_arg(args: &[String]) -> SshParserResult<&String> {
        match args {
            [value] => Ok(value),
            [] => Err(SshParserError::MissingArgument),
            [_, extra, ..] => Err(SshParserError::UnsupportedValue(extra.clone())),
        }
    }

    /// Parse boolean value.
    ///
    /// Like OpenSSH, accepts `yes`/`true` and `no`/`false`, case-insensitively.
    pub(crate) fn parse_boolean(args: Vec<String>) -> SshParserResult<bool> {
        let value = Self::one_arg(&args)?;

        if value.eq_ignore_ascii_case("yes") || value.eq_ignore_ascii_case("true") {
            Ok(true)
        } else if value.eq_ignore_ascii_case("no") || value.eq_ignore_ascii_case("false") {
            Ok(false)
        } else {
            Err(SshParserError::ExpectedBoolean)
        }
    }

    /// Parse algorithms argument
    pub(crate) fn parse_algos(args: Vec<String>) -> SshParserResult<AlgorithmsRule> {
        let first = Self::one_arg(&args)?;

        AlgorithmsRule::from_str(first)
    }

    /// Parse comma separated list arguments
    pub(crate) fn parse_comma_separated_list(args: Vec<String>) -> SshParserResult<Vec<String>> {
        Ok(Self::one_arg(&args)?
            .split(',')
            .map(str::to_string)
            .collect())
    }

    /// Parse a time argument like OpenSSH's `parse_time` in `readconf.c`.
    ///
    /// Accepts `none`, which returns `None`, or the OpenSSH time format, such as `90` or `1h30m`.
    pub(crate) fn parse_time(args: Vec<String>) -> SshParserResult<Option<Duration>> {
        let value = Self::one_arg(&args)?;
        if value == "none" {
            return Ok(None);
        }
        Self::convert_time(value)
            .map(|secs| Some(Duration::from_secs(secs)))
            .ok_or(SshParserError::ExpectedTime)
    }

    /// Convert an OpenSSH time string to whole seconds, like `convtime()` in OpenSSH's `misc.c`.
    ///
    /// The string is a sequence of components, each made of digits and an optional unit
    /// (`s`, `m`, `h`, `d`, `w`, in any case). Only seconds, written with `s` or no unit,
    /// may have a fraction, and only one component may be in seconds.
    fn convert_time(s: &str) -> Option<u64> {
        let mut rest = s;
        let mut total = 0f64;
        let mut seen_seconds = false;

        if rest.is_empty() {
            return None;
        }
        while !rest.is_empty() {
            let digits_len = rest
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(rest.len());
            let (number, tail) = rest.split_at(digits_len);
            if number.is_empty() {
                return None;
            }
            let value = number.parse::<f64>().ok()?;
            let mut chars = tail.chars();
            let multiplier = match chars.next() {
                None | Some('s' | 'S') => {
                    if std::mem::replace(&mut seen_seconds, true) {
                        return None;
                    }
                    1.0
                }
                Some('m' | 'M') => 60.0,
                Some('h' | 'H') => 3600.0,
                Some('d' | 'D') => 86_400.0,
                Some('w' | 'W') => 604_800.0,
                Some(_) => return None,
            };
            if number.contains('.') && (multiplier > 1.0 || number.ends_with('.')) {
                return None;
            }
            total += value * multiplier;
            rest = chars.as_str();
        }

        (total <= f64::from(i32::MAX)).then_some(total as u64)
    }

    /// Parse a multistate argument into `T`, such as an enum generated from a `multistate_*` table.
    pub(crate) fn parse_multistate<T: FromStr>(args: Vec<String>) -> SshParserResult<T> {
        let value = Self::one_arg(&args)?;
        T::from_str(value).map_err(|_| SshParserError::UnsupportedValue(value.clone()))
    }

    /// Parse nonempty list arguments. OpenSSH requires `none` to appear alone.
    pub(crate) fn parse_string_list(args: Vec<String>) -> SshParserResult<Vec<String>> {
        if args.is_empty() {
            return Err(SshParserError::MissingArgument);
        }
        if let Some(invalid) = args
            .iter()
            .find(|arg| arg.is_empty() || (args.len() > 1 && arg.eq_ignore_ascii_case("none")))
        {
            return Err(SshParserError::UnsupportedValue(invalid.clone()));
        }
        Ok(args)
    }

    /// Parse host argument.
    /// A leading `!` indicates a negated pattern. Any `!` characters after the first position
    /// are treated as literal characters in the pattern.
    fn parse_host(args: Vec<String>) -> SshParserResult<Vec<HostClause>> {
        if args.is_empty() {
            return Err(SshParserError::MissingArgument);
        }
        // Collect hosts
        Ok(args
            .into_iter()
            .map(|x| {
                if let Some(pattern) = x.strip_prefix('!') {
                    HostClause::new(pattern.to_string(), true)
                } else {
                    HostClause::new(x, false)
                }
            })
            .collect())
    }

    /// Parse the criteria of a `Match` line, like OpenSSH `match_cfg_line`.
    ///
    /// `all` stops the parsing. Every other criterion takes the next token as its argument,
    /// or its own `criterion=argument` form for the criteria OpenSSH accepts it for.
    fn parse_match(args: Vec<String>) -> SshParserResult<Vec<MatchClause>> {
        const KEY_VALUE_CRITERIA: [&str; 9] = [
            "host",
            "originalhost",
            "user",
            "localuser",
            "localnetwork",
            "version",
            "tagged",
            "command",
            "exec",
        ];

        let mut tokens = args.into_iter();
        let mut clauses = Vec::new();
        let mut criteria = 0;
        while let Some(token) = tokens.next() {
            if token.starts_with('#') {
                break;
            }
            let (negated, name) = match token.strip_prefix('!') {
                Some(name) => (true, name),
                None => (false, token.as_str()),
            };
            if name.eq_ignore_ascii_case("all") {
                let extra = match tokens.next() {
                    None => false,
                    Some(arg) if arg.starts_with('#') => false,
                    Some(arg) => !arg.is_empty() || tokens.next().is_some(),
                };
                if criteria > 1 || extra {
                    return Err(SshParserError::MatchAllNotAlone);
                }
                clauses.push(MatchClause::new(MatchCriterion::All, negated));
                break;
            }
            criteria += 1;
            if name.eq_ignore_ascii_case("canonical") {
                clauses.push(MatchClause::new(MatchCriterion::Canonical, negated));
                continue;
            }
            if name.eq_ignore_ascii_case("final") {
                clauses.push(MatchClause::new(MatchCriterion::Final, negated));
                continue;
            }

            let key_value = name.split_once('=').filter(|(key, _)| {
                KEY_VALUE_CRITERIA
                    .iter()
                    .any(|criterion| key.eq_ignore_ascii_case(criterion))
            });
            let (name, argument) = match key_value {
                Some((key, argument)) => (key, argument.to_string()),
                None => {
                    let argument = tokens
                        .next()
                        .ok_or_else(|| SshParserError::MissingMatchArgument(token.clone()))?;
                    (name, argument)
                }
            };
            let name = name.to_ascii_lowercase();
            if argument.starts_with('#')
                || (argument.is_empty() && name != "tagged" && name != "command")
            {
                return Err(SshParserError::MissingMatchArgument(token));
            }
            let criterion = match name.as_str() {
                "host" => MatchCriterion::Host(argument),
                "originalhost" => MatchCriterion::OriginalHost(argument),
                "user" => MatchCriterion::User(argument),
                "localuser" => MatchCriterion::LocalUser(argument),
                "localnetwork" if validate_local_network(&argument) => {
                    MatchCriterion::LocalNetwork(argument)
                }
                "localnetwork" => return Err(SshParserError::InvalidLocalNetwork(argument)),
                "version" => MatchCriterion::Version(argument),
                "tagged" => MatchCriterion::Tagged(argument),
                "command" => MatchCriterion::Command(argument),
                "sessiontype" => MatchCriterion::SessionType(argument),
                "exec" => MatchCriterion::Exec(argument),
                _ => return Err(SshParserError::UnsupportedMatchCriterion(token)),
            };
            clauses.push(MatchClause::new(criterion, negated));
        }

        if clauses.is_empty() {
            return Err(SshParserError::MissingArgument);
        }
        Ok(clauses)
    }

    /// Split Match arguments using the quote, escape and comment rules of OpenSSH `argv_split`.
    fn split_match_args(input: &str) -> SshParserResult<Vec<String>> {
        let mut args = Vec::new();
        let mut chars = input.chars().peekable();
        while let Some(&first) = chars.peek() {
            if matches!(first, ' ' | '\t') {
                chars.next();
                continue;
            }
            if first == '#' {
                break;
            }
            let mut arg = String::new();
            let mut quote = None;
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        let escaped = chars.next_if(|next| {
                            matches!(next, '\'' | '"' | '\\') || (quote.is_none() && *next == ' ')
                        });
                        arg.push(escaped.unwrap_or(c));
                    }
                    ' ' | '\t' if quote.is_none() => break,
                    '\'' | '"' if quote.is_none() => quote = Some(c),
                    _ if quote == Some(c) => quote = None,
                    _ => arg.push(c),
                }
            }
            if quote.is_some() {
                return Err(SshParserError::InvalidQuotes);
            }
            args.push(arg);
        }
        Ok(args)
    }

    /// Parse a list of paths
    pub(crate) fn parse_path_list(
        args: Vec<String>,
        home: Option<&Path>,
    ) -> SshParserResult<Vec<PathBuf>> {
        if args.is_empty() {
            return Err(SshParserError::MissingArgument);
        }
        args.iter()
            .map(|x| Self::parse_path_arg(x.as_str(), home))
            .collect()
    }

    /// Parse path argument, expanding a leading `~` or `~` plus a path separator against `home`
    ///
    /// Other `~`-prefixed arguments, such as `~user/...`, are kept as-is.
    fn parse_path_arg(s: &str, home: Option<&Path>) -> SshParserResult<PathBuf> {
        Ok(match Self::split_home_prefix(s, home)? {
            Some((home, rest)) => Self::join_home(home, rest),
            None => PathBuf::from(s),
        })
    }

    /// Split `s` into the home directory and the part after a leading `~` that refers to it.
    ///
    /// Returns `None` when `s` does not start with a bare `~` or `~` plus a path separator,
    /// and fails with [`SshParserError::HomeNotFound`] when it does but `home` is `None`.
    fn split_home_prefix<'a>(
        s: &'a str,
        home: Option<&'a Path>,
    ) -> SshParserResult<Option<(&'a Path, &'a str)>> {
        match Self::strip_home_prefix(s) {
            Some(rest) => {
                let home = home.ok_or_else(|| SshParserError::HomeNotFound(s.to_string()))?;
                Ok(Some((home, rest)))
            }
            None => Ok(None),
        }
    }

    /// Join `rest` to `home`, returning `home` itself when `rest` is empty.
    fn join_home(home: &Path, rest: &str) -> PathBuf {
        if rest.is_empty() {
            home.to_path_buf()
        } else {
            home.join(rest)
        }
    }

    /// Return the part of `s` after a leading `~` that refers to the home directory.
    ///
    /// Matches a bare `~` or `~` followed by a path separator, and returns `None`
    /// for any other argument, including `~user/...`.
    fn strip_home_prefix(s: &str) -> Option<&str> {
        let rest = s.strip_prefix('~')?;
        if rest.is_empty() {
            Some(rest)
        } else if rest.starts_with(std::path::is_separator) {
            Some(rest.trim_start_matches(std::path::is_separator))
        } else {
            None
        }
    }

    /// Parse port number argument
    pub(crate) fn parse_port(args: Vec<String>) -> SshParserResult<u16> {
        Self::one_arg(&args)?
            .parse()
            .map_err(|_| SshParserError::ExpectedPort)
    }

    /// Parse a complete remote forwarding specification.
    pub(crate) fn parse_remote_forward(args: Vec<String>) -> SshParserResult<RemoteForward> {
        if !(1..=2).contains(&args.len()) {
            return Err(SshParserError::InvalidForward(args));
        }

        let Some(listen) = Self::parse_forward_listen(&args[0]) else {
            return Err(SshParserError::InvalidForward(args));
        };
        let destination = match args.get(1) {
            Some(argument) => match Self::parse_forward_destination(argument) {
                Some(destination) => Some(destination),
                None => return Err(SshParserError::InvalidForward(args)),
            },
            None => None,
        };

        Ok(RemoteForward::new(listen, destination))
    }

    /// Parse the listening side of a forwarding specification.
    pub(super) fn parse_forward_listen(argument: &str) -> Option<ForwardListen> {
        let argument = Self::unquote_argument(argument);
        if argument.contains('/') {
            Some(ForwardListen::UnixSocket(PathBuf::from(argument)))
        } else if let Ok(port) = u16::from_str(&argument) {
            Some(ForwardListen::Port(port))
        } else {
            let (host, port) = Self::parse_forward_host(&argument, true)?;
            Some(ForwardListen::Host { host, port })
        }
    }

    /// Parse the destination side of a forwarding specification.
    pub(super) fn parse_forward_destination(argument: &str) -> Option<ForwardDestination> {
        let argument = Self::unquote_argument(argument);
        if argument.contains('/') {
            Some(ForwardDestination::UnixSocket(PathBuf::from(argument)))
        } else {
            let (host, port) = Self::parse_forward_host(&argument, false)?;
            Some(ForwardDestination::Host { host, port })
        }
    }

    /// Remove optional quotes and supported escapes from an argument.
    pub(super) fn unquote_argument(argument: &str) -> String {
        if argument.starts_with('"')
            && argument.len() >= 2
            && Self::ends_with_unescaped_quote(argument)
        {
            Self::unescape_string(&argument[1..argument.len() - 1])
        } else {
            argument.to_string()
        }
    }

    /// Parse an OpenSSH host and port pair.
    fn parse_forward_host(value: &str, allow_empty_host: bool) -> Option<(String, u16)> {
        let (host, port) = if let Some(value) = value.strip_prefix('[') {
            let (host, port) = value.split_once("]:")?;
            if host.is_empty() || host.contains(['[', ']']) {
                return None;
            }
            (host, port)
        } else {
            let (host, port) = value.rsplit_once(':')?;
            if host.contains([':', '[', ']']) {
                return None;
            }
            (host, port)
        };

        if !allow_empty_host && host.is_empty() {
            return None;
        }

        Some((host.to_string(), u16::from_str(port).ok()?))
    }

    /// Parse string argument
    pub(crate) fn parse_string(mut args: Vec<String>) -> SshParserResult<String> {
        Self::one_arg(&args)?;
        args.pop().ok_or(SshParserError::MissingArgument)
    }

    /// Parse unsigned argument
    pub(crate) fn parse_unsigned(args: Vec<String>) -> SshParserResult<usize> {
        Self::one_arg(&args)?
            .parse::<usize>()
            .ok()
            .filter(|value| *value <= i32::MAX as usize)
            .ok_or(SshParserError::ExpectedUnsigned)
    }
}

#[cfg(test)]
mod tests {

    use std::fs::File;
    use std::io::{BufReader, Write};
    use std::path::{Path, PathBuf};

    use pretty_assertions::assert_eq;
    use tempfile::NamedTempFile;

    use super::*;
    use crate::{DefaultAlgorithms, ForwardDestination, ForwardListen, HostQuery, RemoteForward};

    #[test]
    fn should_parse_remote_forward_listeners() -> Result<(), SshParserError> {
        let cases = [
            (
                vec!["8080"],
                RemoteForward::new(ForwardListen::Port(8080), None),
            ),
            (
                vec!["localhost:8080"],
                RemoteForward::new(
                    ForwardListen::Host {
                        host: "localhost".to_string(),
                        port: 8080,
                    },
                    None,
                ),
            ),
            (
                vec!["0.0.0.0:8080"],
                RemoteForward::new(
                    ForwardListen::Host {
                        host: "0.0.0.0".to_string(),
                        port: 8080,
                    },
                    None,
                ),
            ),
            (
                vec!["*:8080"],
                RemoteForward::new(
                    ForwardListen::Host {
                        host: "*".to_string(),
                        port: 8080,
                    },
                    None,
                ),
            ),
            (
                vec![":8080"],
                RemoteForward::new(
                    ForwardListen::Host {
                        host: String::new(),
                        port: 8080,
                    },
                    None,
                ),
            ),
            (
                vec!["[::1]:8080"],
                RemoteForward::new(
                    ForwardListen::Host {
                        host: "::1".to_string(),
                        port: 8080,
                    },
                    None,
                ),
            ),
            (
                vec!["/tmp/remote.sock"],
                RemoteForward::new(
                    ForwardListen::UnixSocket(PathBuf::from("/tmp/remote.sock")),
                    None,
                ),
            ),
        ];

        for (args, expected) in cases {
            let args = args.into_iter().map(str::to_string).collect();
            assert_eq!(SshConfigParser::parse_remote_forward(args)?, expected);
        }
        Ok(())
    }

    #[test]
    fn should_parse_remote_forward_destinations() -> Result<(), SshParserError> {
        let cases = [
            (
                vec!["8080", "localhost:80"],
                RemoteForward::new(
                    ForwardListen::Port(8080),
                    Some(ForwardDestination::Host {
                        host: "localhost".to_string(),
                        port: 80,
                    }),
                ),
            ),
            (
                vec!["/tmp/remote.sock", "/tmp/local.sock"],
                RemoteForward::new(
                    ForwardListen::UnixSocket(PathBuf::from("/tmp/remote.sock")),
                    Some(ForwardDestination::UnixSocket(PathBuf::from(
                        "/tmp/local.sock",
                    ))),
                ),
            ),
            (
                vec!["\"/tmp/remote socket\"", "[2001:db8::1]:443"],
                RemoteForward::new(
                    ForwardListen::UnixSocket(PathBuf::from("/tmp/remote socket")),
                    Some(ForwardDestination::Host {
                        host: "2001:db8::1".to_string(),
                        port: 443,
                    }),
                ),
            ),
        ];

        for (args, expected) in cases {
            let args = args.into_iter().map(str::to_string).collect();
            assert_eq!(SshConfigParser::parse_remote_forward(args)?, expected);
        }
        Ok(())
    }

    #[test]
    fn should_reject_invalid_remote_forward() {
        for args in [
            vec![],
            vec!["localhost"],
            vec!["[::1:8080"],
            vec!["70000"],
            vec!["localhost:70000"],
            vec!["8080", "80"],
            vec!["8080", "localhost:80", "unexpected"],
        ] {
            let args = args.into_iter().map(str::to_string).collect();
            assert!(matches!(
                SshConfigParser::parse_remote_forward(args),
                Err(SshParserError::InvalidForward(_))
            ));
        }
    }

    #[test]
    fn should_parse_configuration() -> Result<(), SshParserError> {
        crate::test_log();
        let temp = create_ssh_config();
        let file = File::open(temp.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms {
                ca_signature_algorithms: vec![],
                ciphers: vec![],
                host_key_algorithms: vec![],
                kex_algorithms: vec![],
                mac: vec![],
                pubkey_accepted_algorithms: vec!["omar-crypt".to_string()],
            })
            .parse(&mut reader, ParseRule::STRICT)?;

        // Query openssh cmdline overrides (options preceding the first `Host` section,
        // overriding all following options)
        let params = config.query("*");
        assert_eq!(
            params.ignore_unknown.as_deref().unwrap(),
            &["Pippo", "Pluto"]
        );
        assert_eq!(params.compression.unwrap(), true);
        assert_eq!(params.connection_attempts.unwrap(), 10);
        assert_eq!(params.connect_timeout.unwrap(), Duration::from_secs(60));
        assert_eq!(
            params.server_alive_interval.unwrap(),
            Duration::from_secs(40)
        );
        assert_eq!(params.tcp_keep_alive, Some(crate::TcpKeepAlive::Yes));
        assert_eq!(params.ciphers.algorithms(), &["a-manella", "blowfish"]);
        assert_eq!(
            params.pubkey_accepted_algorithms.algorithms(),
            &["desu", "omar-crypt", "fast-omar-crypt"]
        );

        // Query explicit all-hosts fallback options (`Host *`)
        assert_eq!(params.ca_signature_algorithms.algorithms(), &["random"]);
        assert_eq!(
            params.host_key_algorithms.algorithms(),
            &["luigi", "mario",]
        );
        assert_eq!(params.kex_algorithms.algorithms(), &["desu", "gigi",]);
        assert_eq!(params.mac.algorithms(), &["concorde"]);
        assert!(params.bind_address.is_none());

        // Query 172.26.104.4, yielding cmdline overrides,
        // explicit `Host 192.168.*.* 172.26.*.* !192.168.1.30` options,
        // and all-hosts fallback options.
        let params_172_26_104_4 = config.query("172.26.104.4");

        // cmdline overrides
        assert_eq!(
            params_172_26_104_4.add_keys_to_agent,
            Some(crate::AddKeysToAgent::Yes { lifetime: None })
        );
        assert_eq!(params_172_26_104_4.compression.unwrap(), true);
        assert_eq!(params_172_26_104_4.connection_attempts.unwrap(), 10);
        assert_eq!(
            params_172_26_104_4.connect_timeout.unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            params_172_26_104_4.tcp_keep_alive,
            Some(crate::TcpKeepAlive::Yes)
        );

        // all-hosts fallback options, merged with host-specific options
        assert_eq!(
            params_172_26_104_4.ca_signature_algorithms.algorithms(),
            &["random"]
        );
        assert_eq!(
            params_172_26_104_4.ciphers.algorithms(),
            &["a-manella", "blowfish",]
        );
        assert_eq!(params_172_26_104_4.mac.algorithms(), &["spyro", "deoxys"]); // use subconfig; defined before * macs
        assert_eq!(
            params_172_26_104_4.proxy_jump.unwrap(),
            &["jump.example.com"]
        ); // use subconfig; defined before * macs
        assert_eq!(
            params_172_26_104_4
                .pubkey_accepted_algorithms
                .algorithms()
                .is_empty(), // should have removed omar-crypt
            true
        );
        assert_eq!(
            params_172_26_104_4.bind_address.as_deref().unwrap(),
            "10.8.0.10"
        );
        assert_eq!(
            params_172_26_104_4.bind_interface.as_deref().unwrap(),
            "tun0"
        );
        assert_eq!(params_172_26_104_4.port.unwrap(), 2222);
        assert_eq!(
            params_172_26_104_4.identity_file.as_deref().unwrap(),
            vec![
                Path::new("/home/root/.ssh/pippo.key"),
                Path::new("/home/root/.ssh/pluto.key")
            ]
        );
        assert_eq!(params_172_26_104_4.user.as_deref().unwrap(), "omar");

        // Query tostapane
        let params_tostapane = config.query("tostapane");
        assert_eq!(params_tostapane.compression.unwrap(), true); // it takes the first value defined, which is `yes`
        assert_eq!(params_tostapane.connection_attempts.unwrap(), 10);
        assert_eq!(
            params_tostapane.connect_timeout.unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            params_tostapane.tcp_keep_alive,
            Some(crate::TcpKeepAlive::Yes)
        );
        assert_eq!(
            params_tostapane.remote_forward,
            vec![RemoteForward::new(ForwardListen::Port(88), None)]
        );
        assert_eq!(params_tostapane.user.as_deref().unwrap(), "ciro-esposito");

        // all-hosts fallback options
        assert_eq!(
            params_tostapane.ca_signature_algorithms.algorithms(),
            &["random"]
        );
        assert_eq!(
            params_tostapane.ciphers.algorithms(),
            &["a-manella", "blowfish",]
        );
        assert_eq!(
            params_tostapane.mac.algorithms(),
            vec!["spyro".to_string(), "deoxys".to_string(),]
        );
        assert_eq!(
            params_tostapane.proxy_jump.unwrap(),
            vec![
                "jump1.example.com".to_string(),
                "jump2.example.com".to_string(),
            ]
        );
        assert_eq!(
            params_tostapane.pubkey_accepted_algorithms.algorithms(),
            &["desu", "omar-crypt", "fast-omar-crypt"]
        );

        // query 192.168.1.30
        let params_192_168_1_30 = config.query("192.168.1.30");

        // host-specific options
        assert_eq!(params_192_168_1_30.user.as_deref().unwrap(), "nutellaro");
        assert_eq!(
            params_192_168_1_30.remote_forward,
            vec![RemoteForward::new(ForwardListen::Port(123), None)]
        );

        // cmdline overrides
        assert_eq!(params_192_168_1_30.compression.unwrap(), true);
        assert_eq!(params_192_168_1_30.connection_attempts.unwrap(), 10);
        assert_eq!(
            params_192_168_1_30.connect_timeout.unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            params_192_168_1_30.tcp_keep_alive,
            Some(crate::TcpKeepAlive::Yes)
        );

        // all-hosts fallback options
        assert_eq!(
            params_192_168_1_30.ca_signature_algorithms.algorithms(),
            &["random"]
        );
        assert_eq!(
            params_192_168_1_30.ciphers.algorithms(),
            &["a-manella", "blowfish"]
        );
        assert_eq!(params_192_168_1_30.mac.algorithms(), &["concorde"]);
        assert_eq!(
            params_192_168_1_30.pubkey_accepted_algorithms.algorithms(),
            &["desu", "omar-crypt", "fast-omar-crypt"]
        );

        Ok(())
    }

    #[test]
    fn should_allow_unknown_field() -> Result<(), SshParserError> {
        crate::test_log();
        let temp = create_ssh_config_with_unknown_fields();
        let file = File::open(temp.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);
        let _config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::ALLOW_UNKNOWN_FIELDS)?;

        Ok(())
    }

    #[test]
    fn should_not_allow_unknown_field() {
        crate::test_log();
        let temp = create_ssh_config_with_unknown_fields();
        let file = File::open(temp.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);
        assert!(matches!(
            SshConfig::default()
                .default_algorithms(DefaultAlgorithms::empty())
                .parse(&mut reader, ParseRule::STRICT)
                .unwrap_err(),
            SshParserError::UnknownField(..)
        ));
    }

    #[test]
    fn should_store_unknown_fields() {
        crate::test_log();
        let temp = create_ssh_config_with_unknown_fields();
        let file = File::open(temp.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::ALLOW_UNKNOWN_FIELDS)
            .unwrap();

        let host = config.query("cross-platform");
        assert_eq!(
            host.ignored_fields.get("Piropero").unwrap(),
            &vec![String::from("yes")]
        );
    }

    #[test]
    fn should_parse_inversed_ssh_config() {
        crate::test_log();
        let temp = create_inverted_ssh_config();
        let file = File::open(temp.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .unwrap();

        let home_dir = dirs::home_dir()
            .expect("home directory must exist")
            .to_string_lossy()
            .to_string();

        let remote_host = config.query("remote-host");

        // From `*-host`
        assert_eq!(
            remote_host.identity_file.unwrap()[0].as_path(),
            Path::new(format!("{home_dir}/.ssh/id_rsa_good").as_str()) // because it's the first in the file
        );

        // From `remote-*`
        assert_eq!(remote_host.host_name.unwrap(), "hostname.com");
        assert_eq!(remote_host.user.unwrap(), "user");

        // From `*`
        assert_eq!(
            remote_host.connect_timeout.unwrap(),
            Duration::from_secs(15)
        );
    }

    #[test]
    fn should_parse_configuration_with_hosts() {
        crate::test_log();
        let temp = create_ssh_config_with_comments();

        let file = File::open(temp.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .unwrap();

        let hostname = config.query("cross-platform").host_name.unwrap();
        assert_eq!(&hostname, "hostname.com");

        assert!(config.query("this").host_name.is_none());
    }

    #[test]
    fn should_update_host_bind_address() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::BindAddress,
            vec![String::from("127.0.0.1")],
            &mut host,
            None,
        )?;
        assert_eq!(host.params.bind_address.as_deref().unwrap(), "127.0.0.1");
        Ok(())
    }

    #[test]
    fn should_update_host_bind_interface() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::BindInterface,
            vec![String::from("aaa")],
            &mut host,
            None,
        )?;
        assert_eq!(host.params.bind_interface.as_deref().unwrap(), "aaa");
        Ok(())
    }

    #[test]
    fn should_update_host_ca_signature_algos() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::CASignatureAlgorithms,
            vec![String::from("a,b,c")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.ca_signature_algorithms.algorithms(),
            &["a", "b", "c"]
        );
        Ok(())
    }

    #[test]
    fn should_update_host_certificate_file() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::CertificateFile,
            vec![String::from("/tmp/a.crt")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.certificate_file,
            Some(vec![PathBuf::from("/tmp/a.crt")])
        );
        Ok(())
    }

    #[test]
    fn should_update_host_ciphers() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(Field::Ciphers, vec![String::from("a,b,c")], &mut host, None)?;
        assert_eq!(host.params.ciphers.algorithms(), &["a", "b", "c"]);
        Ok(())
    }

    #[test]
    fn should_update_host_compression() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::Compression,
            vec![String::from("yes")],
            &mut host,
            None,
        )?;
        assert_eq!(host.params.compression.unwrap(), true);
        Ok(())
    }

    #[test]
    fn should_update_host_connection_attempts() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::ConnectionAttempts,
            vec![String::from("4")],
            &mut host,
            None,
        )?;
        assert_eq!(host.params.connection_attempts.unwrap(), 4);
        Ok(())
    }

    #[test]
    fn should_update_host_connection_timeout() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::ConnectTimeout,
            vec![String::from("10")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.connect_timeout.unwrap(),
            Duration::from_secs(10)
        );
        Ok(())
    }

    #[test]
    fn should_update_host_key_algorithms() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::HostKeyAlgorithms,
            vec![String::from("a,b,c")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.host_key_algorithms.algorithms(),
            &["a", "b", "c"]
        );
        Ok(())
    }

    #[test]
    fn should_update_host_host_name() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::Hostname,
            vec![String::from("192.168.1.1")],
            &mut host,
            None,
        )?;
        assert_eq!(host.params.host_name.as_deref().unwrap(), "192.168.1.1");
        Ok(())
    }

    #[test]
    fn should_update_host_ignore_unknown() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::IgnoreUnknown,
            vec![String::from("a,b,c")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.ignore_unknown.as_deref().unwrap(),
            &["a", "b", "c"]
        );
        Ok(())
    }

    #[test]
    fn should_update_kex_algorithms() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::KexAlgorithms,
            vec![String::from("a,b,c")],
            &mut host,
            None,
        )?;
        assert_eq!(host.params.kex_algorithms.algorithms(), &["a", "b", "c"]);
        Ok(())
    }

    #[test]
    fn should_update_host_mac() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(Field::Macs, vec![String::from("a,b,c")], &mut host, None)?;
        assert_eq!(host.params.mac.algorithms(), &["a", "b", "c"]);
        Ok(())
    }

    #[test]
    fn should_update_host_port() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(Field::Port, vec![String::from("2222")], &mut host, None)?;
        assert_eq!(host.params.port.unwrap(), 2222);
        Ok(())
    }

    #[test]
    fn should_update_host_pubkey_accepted_algos() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::PubkeyAcceptedAlgorithms,
            vec![String::from("a,b,c")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.pubkey_accepted_algorithms.algorithms(),
            &["a", "b", "c"]
        );
        Ok(())
    }

    #[test]
    fn should_update_host_pubkey_authentication() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::PubkeyAuthentication,
            vec![String::from("yes")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.pubkey_authentication,
            Some(crate::PubkeyAuthentication::Yes)
        );
        Ok(())
    }

    #[test]
    fn should_update_host_remote_forward() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::RemoteForward,
            vec![String::from("3005"), String::from("localhost:80")],
            &mut host,
            None,
        )?;
        SshConfigParser::update_host(
            Field::RemoteForward,
            vec![String::from("/tmp/remote.sock")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.remote_forward,
            vec![
                RemoteForward::new(
                    ForwardListen::Port(3005),
                    Some(ForwardDestination::Host {
                        host: "localhost".to_string(),
                        port: 80,
                    }),
                ),
                RemoteForward::new(
                    ForwardListen::UnixSocket(PathBuf::from("/tmp/remote.sock")),
                    None,
                ),
            ]
        );
        Ok(())
    }

    #[test]
    fn should_accumulate_remote_forwards_from_matching_hosts() -> Result<(), SshParserError> {
        let config = r#"
Host test
    RemoteForward 8080 localhost:80

Host *
    RemoteForward "/tmp/remote socket" "/tmp/local socket"
"#;
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(
            config.query("test").remote_forward,
            vec![
                RemoteForward::new(
                    ForwardListen::Port(8080),
                    Some(ForwardDestination::Host {
                        host: "localhost".to_string(),
                        port: 80,
                    }),
                ),
                RemoteForward::new(
                    ForwardListen::UnixSocket(PathBuf::from("/tmp/remote socket")),
                    Some(ForwardDestination::UnixSocket(PathBuf::from(
                        "/tmp/local socket",
                    ))),
                ),
            ]
        );
        Ok(())
    }

    #[test]
    fn should_update_host_server_alive_interval() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::ServerAliveInterval,
            vec![String::from("40")],
            &mut host,
            None,
        )?;
        assert_eq!(
            host.params.server_alive_interval.unwrap(),
            Duration::from_secs(40)
        );
        Ok(())
    }

    #[test]
    fn should_update_host_tcp_keep_alive() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::TCPKeepAlive,
            vec![String::from("no")],
            &mut host,
            None,
        )?;
        assert_eq!(host.params.tcp_keep_alive, Some(crate::TcpKeepAlive::No));
        Ok(())
    }

    #[test]
    fn should_update_host_user() -> Result<(), SshParserError> {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(Field::User, vec![String::from("pippo")], &mut host, None)?;
        assert_eq!(host.params.user.as_deref().unwrap(), "pippo");
        Ok(())
    }

    #[test]
    fn should_tokenize_line() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::tokenize_line("HostName 192.168.*.* 172.26.*.*")?,
            (
                Field::Hostname,
                vec![String::from("192.168.*.*"), String::from("172.26.*.*")]
            )
        );
        // Tokenize line with spaces
        assert_eq!(
            SshConfigParser::tokenize_line(
                "      HostName        192.168.*.*        172.26.*.*        "
            )?,
            (
                Field::Hostname,
                vec![String::from("192.168.*.*"), String::from("172.26.*.*")]
            )
        );
        Ok(())
    }

    #[test]
    fn should_not_tokenize_line() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::tokenize_line("Omar     yes").unwrap_err(),
            SshParserError::UnknownField(..)
        ));
    }

    #[test]
    fn should_fail_parsing_field() {
        crate::test_log();

        assert!(matches!(
            SshConfigParser::tokenize_line("                  ").unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_fail_on_mismatched_quotes() {
        crate::test_log();

        // Unclosed opening quote
        assert!(matches!(
            SshConfigParser::tokenize_line(r#"Hostname "example.com"#).unwrap_err(),
            SshParserError::InvalidQuotes
        ));
        // Unexpected closing quote (no opening)
        assert!(matches!(
            SshConfigParser::tokenize_line(r#"Hostname example.com""#).unwrap_err(),
            SshParserError::InvalidQuotes
        ));
        // Quote in middle, unclosed
        assert!(matches!(
            SshConfigParser::tokenize_line(r#"Hostname foo "bar"#).unwrap_err(),
            SshParserError::InvalidQuotes
        ));
    }

    #[test]
    fn should_parse_boolean() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::parse_boolean(vec![String::from("yes")])?,
            true
        );
        assert_eq!(
            SshConfigParser::parse_boolean(vec![String::from("no")])?,
            false
        );
        Ok(())
    }

    #[test]
    fn should_parse_boolean_true_false_case_insensitive() -> Result<(), SshParserError> {
        crate::test_log();
        for value in ["true", "True", "YES", "Yes"] {
            assert!(SshConfigParser::parse_boolean(vec![value.to_string()])?);
        }
        for value in ["false", "False", "NO", "No"] {
            assert!(!SshConfigParser::parse_boolean(vec![value.to_string()])?);
        }
        Ok(())
    }

    #[test]
    fn should_fail_parsing_boolean() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_boolean(vec!["boh".to_string()]).unwrap_err(),
            SshParserError::ExpectedBoolean
        ));
        assert!(matches!(
            SshConfigParser::parse_boolean(vec![]).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_parse_algos() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::parse_algos(vec![String::from("a,b,c,d")])?,
            AlgorithmsRule::Set(vec![
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string(),
            ])
        );

        assert_eq!(
            SshConfigParser::parse_algos(vec![String::from("a")])?,
            AlgorithmsRule::Set(vec!["a".to_string()])
        );

        assert_eq!(
            SshConfigParser::parse_algos(vec![String::from("+a,b")])?,
            AlgorithmsRule::Append(vec!["a".to_string(), "b".to_string()])
        );

        Ok(())
    }

    #[test]
    fn should_parse_comma_separated_list() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::parse_comma_separated_list(vec![String::from("a,b,c,d")])?,
            vec![
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string(),
            ]
        );
        assert_eq!(
            SshConfigParser::parse_comma_separated_list(vec![String::from("a")])?,
            vec!["a".to_string()]
        );
        Ok(())
    }

    #[test]
    fn should_fail_parsing_comma_separated_list() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_comma_separated_list(vec![]).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_parse_time() -> Result<(), SshParserError> {
        crate::test_log();
        let cases = [
            ("0", Some(0)),
            ("90", Some(90)),
            ("1h30m", Some(5400)),
            ("1W", Some(604_800)),
            ("1h30", Some(3630)),
            ("2.9", Some(2)),
            ("none", None),
        ];
        for (input, expected) in cases {
            assert_eq!(
                SshConfigParser::parse_time(vec![input.to_string()])?,
                expected.map(Duration::from_secs),
                "time {input}"
            );
        }
        Ok(())
    }

    #[test]
    fn should_fail_parsing_time() {
        crate::test_log();
        for input in ["5x", "m", "1.5m", "-1", "2147483648", "NONE"] {
            assert!(
                matches!(
                    SshConfigParser::parse_time(vec![input.to_string()]),
                    Err(SshParserError::ExpectedTime)
                ),
                "time {input}"
            );
        }
        assert!(matches!(
            SshConfigParser::parse_time(vec![]),
            Err(SshParserError::MissingArgument)
        ));
    }

    #[test]
    fn should_parse_multistate_command_and_list() -> Result<(), SshParserError> {
        crate::test_log();
        let args = |s: &[&str]| s.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        assert_eq!(SshConfigParser::parse_multistate::<u8>(args(&["7"]))?, 7);
        assert!(matches!(
            SshConfigParser::parse_multistate::<u8>(args(&["seven"])),
            Err(SshParserError::UnsupportedValue(value)) if value == "seven"
        ));
        assert_eq!(
            SshConfigParser::parse_string_list(args(&["a", "b"]))?,
            vec!["a".to_string(), "b".to_string()]
        );
        for result in [
            SshConfigParser::parse_multistate::<u8>(vec![]).map(|_| ()),
            SshConfigParser::parse_string_list(vec![]).map(|_| ()),
        ] {
            assert!(matches!(result, Err(SshParserError::MissingArgument)));
        }
        Ok(())
    }

    #[test]
    fn should_parse_host() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::parse_host(vec![
                String::from("192.168.*.*"),
                String::from("!192.168.1.1"),
                String::from("172.26.104.*"),
                String::from("!172.26.104.10"),
            ])?,
            vec![
                HostClause::new(String::from("192.168.*.*"), false),
                HostClause::new(String::from("192.168.1.1"), true),
                HostClause::new(String::from("172.26.104.*"), false),
                HostClause::new(String::from("172.26.104.10"), true),
            ]
        );
        Ok(())
    }

    #[test]
    fn should_fail_parsing_host() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_host(vec![]).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_parse_path_list() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::parse_path_list(
                vec![String::from("/tmp/a.txt"), String::from("/tmp/b.txt")],
                None
            )?,
            vec![PathBuf::from("/tmp/a.txt"), PathBuf::from("/tmp/b.txt")]
        );
        Ok(())
    }

    #[test]
    fn should_fail_parse_path_list() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_path_list(vec![], None).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_parse_port() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(SshConfigParser::parse_port(vec![String::from("22")])?, 22);
        Ok(())
    }

    #[test]
    fn should_fail_parsing_port() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_port(vec![String::from("1234567")]).unwrap_err(),
            SshParserError::ExpectedPort
        ));
        assert!(matches!(
            SshConfigParser::parse_port(vec![]).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_parse_string() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::parse_string(vec![String::from("foobar")])?,
            String::from("foobar")
        );
        Ok(())
    }

    #[test]
    fn should_fail_parsing_string() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_string(vec![]).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_parse_unsigned() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::parse_unsigned(vec![String::from("43")])?,
            43
        );
        Ok(())
    }

    #[test]
    fn should_fail_parsing_unsigned() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_unsigned(vec![String::from("abc")]).unwrap_err(),
            SshParserError::ExpectedUnsigned
        ));
        assert!(matches!(
            SshConfigParser::parse_unsigned(vec![]).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_strip_comments() {
        crate::test_log();

        assert_eq!(
            SshConfigParser::strip_comments("host my_host # this is my fav host").as_str(),
            "host my_host "
        );
        assert_eq!(
            SshConfigParser::strip_comments("# this is a comment").as_str(),
            ""
        );
    }

    #[test]
    fn should_preserve_hash_inside_quoted_strings() {
        crate::test_log();

        // Hash inside quotes should NOT be treated as a comment
        assert_eq!(
            SshConfigParser::strip_comments(r#"Ciphers "aes256-ctr # not a comment""#).as_str(),
            r#"Ciphers "aes256-ctr # not a comment""#
        );
        // Hash after closing quote should be treated as a comment
        assert_eq!(
            SshConfigParser::strip_comments(r#"Ciphers "aes256-ctr" # this is a comment"#).as_str(),
            r#"Ciphers "aes256-ctr" "#
        );
        // Multiple quoted sections
        assert_eq!(
            SshConfigParser::strip_comments(r#"ProxyCommand "ssh # hop" -W "dest # host""#)
                .as_str(),
            r#"ProxyCommand "ssh # hop" -W "dest # host""#
        );
        // Comment after multiple quoted sections
        assert_eq!(
            SshConfigParser::strip_comments(r#"Key "val1" "val2" # comment"#).as_str(),
            r#"Key "val1" "val2" "#
        );
    }

    #[test]
    fn test_should_parse_config_with_quotes_and_eq() {
        crate::test_log();

        let config = create_ssh_config_with_quotes_and_eq();
        let file = File::open(config.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);

        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .expect("Failed to parse config");

        let params = config.query("foo");

        // connect timeout is 15
        assert_eq!(
            params.connect_timeout.expect("unspec connect timeout"),
            Duration::from_secs(15)
        );
        assert_eq!(
            params
                .ignore_unknown
                .as_deref()
                .expect("unspec ignore unknown"),
            &["Pippo", "Pluto"]
        );
        assert_eq!(
            params
                .ciphers
                .algorithms()
                .iter()
                .map(|x| x.as_str())
                .collect::<Vec<&str>>(),
            &["Pepperoni Pizza", "Margherita Pizza", "Hawaiian Pizza"]
        );
        assert_eq!(
            params
                .mac
                .algorithms()
                .iter()
                .map(|x| x.as_str())
                .collect::<Vec<&str>>(),
            &["Pasta Carbonara", "Pasta con tonno"]
        );
    }

    #[test]
    fn test_should_resolve_absolute_include_path() {
        crate::test_log();

        let expected = PathBuf::from("/tmp/config.local");

        let s = "/tmp/config.local";
        let resolved = PathBuf::from(
            SshConfigParser::resolve_include_path(s, None).expect("absolute path resolves"),
        );
        assert_eq!(resolved, expected);
    }

    #[test]
    fn should_fail_resolving_home_relative_paths_without_home() {
        crate::test_log();
        type Resolve = fn(&str) -> SshParserResult<()>;
        let parse_path: Resolve = |s| SshConfigParser::parse_path_arg(s, None).map(drop);
        let resolve_include: Resolve = |s| SshConfigParser::resolve_include_path(s, None).map(drop);
        let cases: [(&str, &str, Resolve); 5] = [
            ("parse_path_arg", "~/.ssh/id_rsa", parse_path),
            ("parse_path_arg", "~", parse_path),
            (
                "resolve_include_path",
                "~/.ssh/config.local",
                resolve_include,
            ),
            ("resolve_include_path", "config.d/*", resolve_include),
            ("resolve_include_path", "~", resolve_include),
        ];
        for (name, input, resolve) in cases {
            assert!(
                matches!(resolve(input), Err(SshParserError::HomeNotFound(ref arg)) if arg == input),
                "{name}({input})"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn should_expand_tilde_followed_by_windows_separator() -> Result<(), SshParserError> {
        crate::test_log();
        let home = Path::new("/home/alice");
        assert_eq!(
            SshConfigParser::parse_path_arg("~\\.ssh\\id_rsa", Some(home))?,
            home.join(".ssh").join("id_rsa")
        );
        Ok(())
    }

    #[test]
    fn should_resolve_path_arguments_against_home() {
        crate::test_log();

        let home = Some(Path::new("/home/alice"));
        // (input, expected `parse_path_arg`, expected `resolve_include_path`)
        let cases: [(&str, &str, &str); 6] = [
            ("~", "/home/alice", "/home/alice"),
            ("~/", "/home/alice", "/home/alice"),
            ("~//x", "/home/alice/x", "/home/alice/x"),
            (
                "~/.ssh/id_dsa",
                "/home/alice/.ssh/id_dsa",
                "/home/alice/.ssh/id_dsa",
            ),
            (
                "config.local",
                "config.local",
                "/home/alice/.ssh/config.local",
            ),
            ("~bob/config", "~bob/config", "~bob/config"),
        ];
        for (input, expected_path, expected_include) in cases {
            assert_eq!(
                SshConfigParser::parse_path_arg(input, home).expect("path argument parses"),
                PathBuf::from(expected_path),
                "parse_path_arg({input})"
            );
            assert_eq!(
                PathBuf::from(
                    SshConfigParser::resolve_include_path(input, home)
                        .expect("include path resolves")
                ),
                PathBuf::from(expected_include),
                "resolve_include_path({input})"
            );
        }
    }

    #[test]
    fn should_resolve_paths_against_configured_home() -> Result<(), SshParserError> {
        crate::test_log();
        let home = tempfile::tempdir()?;
        let ssh_dir = home.path().join(".ssh");
        std::fs::create_dir_all(ssh_dir.join("conf.d"))?;
        std::fs::write(
            ssh_dir.join("conf.d").join("a.conf"),
            "Include nested.conf\nHost foo\n    IdentityFile ~/.ssh/foo_key\n",
        )?;
        std::fs::write(
            ssh_dir.join("nested.conf"),
            "Host bar\n    CertificateFile ~/.ssh/bar-cert.pub\n",
        )?;

        let mut reader = BufReader::new("Include conf.d/*.conf\n".as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .home_dir(home.path())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(
            config.query("foo").identity_file,
            Some(vec![ssh_dir.join("foo_key")])
        );
        assert_eq!(
            config.query("bar").certificate_file,
            Some(vec![ssh_dir.join("bar-cert.pub")])
        );
        Ok(())
    }

    #[test]
    fn should_escape_glob_metacharacters_in_home() -> Result<(), SshParserError> {
        crate::test_log();
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("user[1]");
        let ssh_dir = home.join(".ssh");
        std::fs::create_dir_all(&ssh_dir)?;
        std::fs::write(ssh_dir.join("extra.conf"), "Host foo\n    User bob\n")?;

        for include in ["Include extra.conf\n", "Include ~/.ssh/extra.conf\n"] {
            let mut reader = BufReader::new(include.as_bytes());
            let config = SshConfig::default()
                .default_algorithms(DefaultAlgorithms::empty())
                .home_dir(&home)
                .parse(&mut reader, ParseRule::STRICT)?;
            assert_eq!(
                config.query("foo").user.as_deref(),
                Some("bob"),
                "{include}"
            );
        }
        Ok(())
    }

    #[test]
    fn should_reject_include_cycle() -> Result<(), SshParserError> {
        crate::test_log();
        // A file is written as `{prefix}Include {includes}`, with each include resolved in the tempdir.
        type IncludeFile = (&'static str, &'static str, &'static [&'static str]);

        // Each case lists the files to write, the entry file, and the file closing the loop.
        let cases: [(&[IncludeFile], &str, &str); 2] = [
            (
                &[("self.conf", "", &["self.conf"])],
                "self.conf",
                "self.conf",
            ),
            (
                &[
                    ("a.conf", "Host a\n    ", &["b.conf"]),
                    ("b.conf", "", &["a.conf"]),
                ],
                "a.conf",
                "a.conf",
            ),
        ];

        for (files, entry, expected) in cases {
            let dir = tempfile::tempdir()?;
            for (name, prefix, includes) in files {
                let includes = includes
                    .iter()
                    .map(|include| dir.path().join(include).display().to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                std::fs::write(
                    dir.path().join(name),
                    format!("{prefix}Include {includes}\n"),
                )?;
            }

            let config = format!(
                "Include {entry}\n",
                entry = dir.path().join(entry).display()
            );
            let mut reader = BufReader::new(config.as_bytes());
            let err = SshConfig::default()
                .default_algorithms(DefaultAlgorithms::empty())
                .parse(&mut reader, ParseRule::STRICT)
                .unwrap_err();

            let expected = dir.path().join(expected).canonicalize()?;
            assert_eq!(
                err.to_string(),
                format!("include cycle detected: {path}", path = expected.display())
            );
            assert!(matches!(err, SshParserError::IncludeCycle(p) if p == expected));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn should_reject_include_cycle_through_symlink() -> Result<(), SshParserError> {
        crate::test_log();
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real.conf");
        let link = dir.path().join("link.conf");
        std::os::unix::fs::symlink(&real, &link)?;
        std::fs::write(&real, format!("Include {link}\n", link = link.display()))?;

        let config = format!("Include {real}\n", real = real.display());
        let mut reader = BufReader::new(config.as_bytes());
        let err = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .unwrap_err();

        assert!(matches!(err, SshParserError::IncludeCycle(p) if p == real.canonicalize()?));
        Ok(())
    }

    #[test]
    fn should_allow_non_cyclic_repeated_include() -> Result<(), SshParserError> {
        crate::test_log();
        let dir = tempfile::tempdir()?;
        let shared = dir.path().join("shared.conf");
        std::fs::write(&shared, "Host shared\n    HostName shared.internal\n")?;
        let left = dir.path().join("left.conf");
        let right = dir.path().join("right.conf");
        std::fs::write(
            &left,
            format!("Include {shared}\n", shared = shared.display()),
        )?;
        std::fs::write(
            &right,
            format!("Include {shared}\n", shared = shared.display()),
        )?;

        let config = format!(
            "Include {left} {right}\n",
            left = left.display(),
            right = right.display()
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(
            config.query("shared").host_name.as_deref(),
            Some("shared.internal")
        );
        Ok(())
    }

    #[test]
    fn should_fail_parsing_algos_missing_arg() {
        crate::test_log();
        assert!(matches!(
            SshConfigParser::parse_algos(vec![]).unwrap_err(),
            SshParserError::MissingArgument
        ));
    }

    #[test]
    fn should_parse_port_boundary() {
        crate::test_log();
        // Minimum valid port
        assert_eq!(
            SshConfigParser::parse_port(vec![String::from("1")]).unwrap(),
            1
        );
        // Maximum valid port
        assert_eq!(
            SshConfigParser::parse_port(vec![String::from("65535")]).unwrap(),
            65535
        );
    }

    #[test]
    fn should_update_host_add_keys_to_agent() {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::AddKeysToAgent,
            vec![String::from("yes")],
            &mut host,
            None,
        )
        .unwrap();
        assert_eq!(
            host.params.add_keys_to_agent,
            Some(crate::AddKeysToAgent::Yes { lifetime: None })
        );

        let mut host2 = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::AddKeysToAgent,
            vec![String::from("no")],
            &mut host2,
            None,
        )
        .unwrap();
        assert_eq!(
            host2.params.add_keys_to_agent,
            Some(crate::AddKeysToAgent::No)
        );
    }

    #[test]
    fn should_update_host_forward_agent() {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::ForwardAgent,
            vec![String::from("yes")],
            &mut host,
            None,
        )
        .unwrap();
        assert_eq!(host.params.forward_agent, Some(crate::ForwardAgent::Yes));
    }

    #[test]
    fn should_update_host_proxy_jump() {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::ProxyJump,
            vec![String::from("jump1,jump2,jump3")],
            &mut host,
            None,
        )
        .unwrap();
        assert_eq!(
            host.params.proxy_jump.unwrap(),
            vec![
                "jump1".to_string(),
                "jump2".to_string(),
                "jump3".to_string()
            ]
        );
    }

    #[test]
    fn should_update_host_identity_file() {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::IdentityFile,
            vec![String::from("/path/to/key1"), String::from("/path/to/key2")],
            &mut host,
            None,
        )
        .unwrap();
        assert_eq!(
            host.params.identity_file.unwrap(),
            vec![
                PathBuf::from("/path/to/key1"),
                PathBuf::from("/path/to/key2")
            ]
        );
    }

    #[test]
    fn test_should_allow_and_append_multiple_identity_files_directives() {
        crate::test_log();
        let config = r##"
Host test
    IdentityFile /path/to/key1 /path/to/key2
    IdentityFile /path/to/key3
"##;
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .expect("Failed to parse config");

        let params = config.query("test");
        assert_eq!(
            params.identity_file.as_ref().unwrap(),
            &vec![
                PathBuf::from("/path/to/key1"),
                PathBuf::from("/path/to/key2"),
                PathBuf::from("/path/to/key3"),
            ]
        );
    }

    #[test]
    fn test_should_accumulate_identity_files_across_host_blocks() {
        crate::test_log();
        let config = r##"
Host test
    IdentityFile /path/to/specific_key

Host *
    IdentityFile /path/to/default_key
"##;
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .expect("Failed to parse config");

        let params = config.query("test");
        // Both identity files should be present: specific first, then default
        assert_eq!(
            params.identity_file.as_ref().unwrap(),
            &vec![
                PathBuf::from("/path/to/specific_key"),
                PathBuf::from("/path/to/default_key"),
            ]
        );
    }

    #[test]
    fn should_parse_warn_weak_crypto() {
        crate::test_log();
        // Regression for #69.
        let config = parse_strict(
            "Host test\n    WarnWeakCrypto yes\n",
            DefaultAlgorithms::empty(),
        )
        .unwrap();
        let params = config.query("test");

        assert_eq!(params.warn_weak_crypto, Some(crate::WarnWeakCrypto::Yes));
        assert!(params.unsupported_fields.is_empty());
    }

    #[test]
    fn should_store_deprecated_unsupported_and_ignored_keywords_as_unsupported() {
        crate::test_log();
        let input = "Host test\n    Cipher blowfish\n    CompressionLevel 6\n    Protocol 2\n";
        let config = parse_strict(input, DefaultAlgorithms::empty()).unwrap();
        let unsupported = &config.query("test").unsupported_fields;
        assert_eq!(
            unsupported.get("cipher"),
            Some(&vec![String::from("blowfish")])
        );
        assert_eq!(
            unsupported.get("compressionlevel"),
            Some(&vec![String::from("6")])
        );
        assert_eq!(unsupported.get("protocol"), Some(&vec![String::from("2")]));
    }

    fn parse_strict(input: &str, defaults: DefaultAlgorithms) -> SshParserResult<SshConfig> {
        SshConfig::default()
            .default_algorithms(defaults)
            .parse(&mut BufReader::new(input.as_bytes()), ParseRule::STRICT)
    }

    #[test]
    fn should_parse_every_keyword() {
        crate::test_log();
        let empty = HostParams::new(&DefaultAlgorithms::empty());
        for (keyword, sample) in field::openssh::KEYWORD_SAMPLES {
            let value = sample.unwrap_or("value");
            let config = parse_strict(
                &format!("Host test\n    {keyword} {value}\n"),
                DefaultAlgorithms::empty(),
            )
            .unwrap_or_else(|err| panic!("keyword {keyword}: {err}"));
            let params = config.query("test");
            assert!(params.ignored_fields.is_empty(), "keyword {keyword}");
            match sample {
                Some(_) => {
                    assert!(params.unsupported_fields.is_empty(), "keyword {keyword}");
                    assert_ne!(params, empty, "keyword {keyword} set no value");
                }
                None => assert_eq!(
                    params.unsupported_fields.get(*keyword),
                    Some(&vec![value.to_string()]),
                    "keyword {keyword}"
                ),
            }
        }
    }

    #[test]
    fn should_serialize_and_reparse_every_option() {
        crate::test_log();
        let mut input = String::from("Host test\n");
        for (keyword, sample) in field::openssh::KEYWORD_SAMPLES {
            if let Some(sample) = sample {
                input.push_str(&format!("    {keyword} {sample}\n"));
            }
        }
        let parsed = parse_strict(&input, DefaultAlgorithms::empty()).unwrap();
        let reparsed = parse_strict(&parsed.to_string(), DefaultAlgorithms::empty()).unwrap();
        assert_eq!(reparsed.query("test"), parsed.query("test"));
    }

    #[test]
    fn should_parse_every_value_kind() {
        crate::test_log();
        let input = r#"
Host test
    ForwardX11 yes
    StrictHostKeyChecking Accept-New
    TCPKeepAlive all
    ForwardX11Timeout 1h30m
    ConnectTimeout none
    NumberOfPasswordPrompts 3
    ControlPath "/tmp/ssh %C"
    ProxyCommand ssh -W %h:%p bastion
    UserKnownHostsFile ~/.ssh/known_hosts /etc/ssh/known_hosts2
    SendEnv LANG
    CertificateFile /tmp/first-cert.pub
    LocalForward 8080 localhost:80
    HostbasedAcceptedAlgorithms -ssh-rsa
    HostbasedKeyTypes ssh-dss

Host *
    ForwardX11 no
    ConnectTimeout 10
    SendEnv LC_*
    CertificateFile /tmp/second-cert.pub
    LocalForward 9090 localhost:90
"#;
        let defaults = DefaultAlgorithms {
            pubkey_accepted_algorithms: vec!["ssh-ed25519".to_string(), "ssh-rsa".to_string()],
            ..DefaultAlgorithms::empty()
        };
        let params = parse_strict(input, defaults).unwrap().query("test");

        assert_eq!(params.forward_x11, Some(true));
        assert_eq!(
            params.strict_host_key_checking,
            Some(crate::StrictHostKeyChecking::AcceptNew)
        );
        assert_eq!(params.tcp_keep_alive, Some(crate::TcpKeepAlive::All));
        assert_eq!(params.forward_x11_timeout, Some(Duration::from_secs(5400)));
        assert_eq!(params.connect_timeout, Some(Duration::from_secs(10)));
        assert_eq!(params.number_of_password_prompts, Some(3));
        assert_eq!(params.control_path.as_deref(), Some("/tmp/ssh %C"));
        assert_eq!(
            params.proxy_command.as_deref(),
            Some("ssh -W %h:%p bastion")
        );
        assert_eq!(
            params.user_known_hosts_file,
            Some(vec![
                "~/.ssh/known_hosts".to_string(),
                "/etc/ssh/known_hosts2".to_string()
            ])
        );
        assert_eq!(
            params.send_env,
            vec!["LANG".to_string(), "LC_*".to_string()]
        );
        assert_eq!(
            params.certificate_file,
            Some(vec![
                PathBuf::from("/tmp/first-cert.pub"),
                PathBuf::from("/tmp/second-cert.pub")
            ])
        );
        assert_eq!(
            params
                .local_forward
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["8080 localhost:80", "9090 localhost:90"]
        );
        // the alias shares the option, so the first value in the block wins
        assert_eq!(
            params.hostbased_accepted_algorithms.algorithms(),
            &["ssh-ed25519"]
        );
    }

    #[test]
    fn should_reject_invalid_values_by_kind() {
        crate::test_log();
        type Check = fn(&SshParserError) -> bool;
        let cases: [(&str, Check); 5] = [
            ("ForwardX11 maybe", |e| {
                matches!(e, SshParserError::ExpectedBoolean)
            }),
            (
                "StrictHostKeyChecking sometimes",
                |e| matches!(e, SshParserError::UnsupportedValue(v) if v == "sometimes"),
            ),
            ("ForwardX11Timeout 5x", |e| {
                matches!(e, SshParserError::ExpectedTime)
            }),
            ("NumberOfPasswordPrompts -1", |e| {
                matches!(e, SshParserError::ExpectedUnsigned)
            }),
            ("LocalForward 8080", |e| {
                matches!(e, SshParserError::InvalidForward(_))
            }),
        ];
        for (line, expected) in cases {
            let err = parse_strict(
                &format!("Host test\n    {line}\n"),
                DefaultAlgorithms::empty(),
            )
            .expect_err(line);
            assert!(expected(&err), "{line}: {err:?}");
        }
    }

    #[test]
    fn scalar_alias_keeps_first_setting() {
        for input in [
            "KeepAlive no\nTCPKeepAlive yes",
            "TCPKeepAlive no\nKeepAlive yes",
        ] {
            let config = parse_strict(input, DefaultAlgorithms::empty()).unwrap();
            assert_eq!(
                config.query("test").tcp_keep_alive,
                Some(crate::TcpKeepAlive::No)
            );
        }
        assert!(
            parse_strict(
                "KeepAlive no\nTCPKeepAlive invalid",
                DefaultAlgorithms::empty()
            )
            .is_err()
        );
    }

    #[test]
    fn typed_options_reject_trailing_arguments() {
        for line in [
            "ForwardX11 yes trailing",
            "TCPKeepAlive yes trailing",
            "EscapeChar ^A trailing",
            "RekeyLimit 1G 1h extra",
        ] {
            assert!(
                parse_strict(line, DefaultAlgorithms::empty()).is_err(),
                "{line}"
            );
        }
    }

    #[test]
    fn list_options_validate_their_own_grammar() {
        for line in [
            "ChannelTimeout bogus",
            "CanonicalDomains none example.com",
            "CanonicalDomains bad..domain",
            "CanonicalizePermittedCNAMEs bogus",
            "PermitRemoteOpen bogus",
            "LogVerbose none foo",
            "RevokedHostKeys foo none",
        ] {
            assert!(
                parse_strict(line, DefaultAlgorithms::empty()).is_err(),
                "{line}"
            );
        }
    }

    #[test]
    fn known_hosts_file_decodes_each_path_once() {
        let config =
            parse_strict(r#"UserKnownHostsFile "a b" c"#, DefaultAlgorithms::empty()).unwrap();
        let paths = Some(vec!["a b".to_string(), "c".to_string()]);
        assert_eq!(config.query("test").user_known_hosts_file, paths);
        let reparsed = parse_strict(&config.to_string(), DefaultAlgorithms::empty()).unwrap();
        assert_eq!(reparsed.query("test").user_known_hosts_file, paths);
    }

    #[test]
    fn local_command_preserves_shell_quoting() {
        let command = r#""/path with spaces/program""#;
        let config = parse_strict(
            &format!("LocalCommand {command}"),
            DefaultAlgorithms::empty(),
        )
        .unwrap();
        assert_eq!(config.query("test").local_command.as_deref(), Some(command));
        assert!(config.to_string().contains(command));
    }

    #[test]
    fn send_env_removes_prior_matching_entries() {
        let config = parse_strict(
            "SendEnv LANG LC_TIME\nHost test\nSendEnv -L* OTHER LANG\nHost other\nSendEnv EXTRA",
            DefaultAlgorithms::empty(),
        )
        .unwrap();
        assert_eq!(config.query("test").send_env, ["OTHER", "LANG"]);
        assert_eq!(config.query("other").send_env, ["LANG", "LC_TIME", "EXTRA"]);
        let reparsed = parse_strict(&config.to_string(), DefaultAlgorithms::empty()).unwrap();
        assert_eq!(reparsed.query("test").send_env, ["OTHER", "LANG"]);
    }

    #[test]
    fn integer_options_enforce_openssh_range() {
        assert!(
            parse_strict(
                "NumberOfPasswordPrompts 2147483648",
                DefaultAlgorithms::empty()
            )
            .is_err()
        );
        assert_eq!(
            parse_strict(
                "NumberOfPasswordPrompts 2147483647",
                DefaultAlgorithms::empty()
            )
            .unwrap()
            .query("test")
            .number_of_password_prompts,
            Some(2147483647)
        );
    }

    #[test]
    fn should_apply_aliases_to_canonical_fields() {
        crate::test_log();
        let input = "Host test\n    KeepAlive no\n    IdentityFile2 /tmp/alias_key\n    DSAAuthentication no\n    PubkeyAcceptedKeyTypes ssh-ed25519\n";
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut BufReader::new(input.as_bytes()), ParseRule::STRICT)
            .unwrap();

        let params = config.query("test");
        assert_eq!(params.tcp_keep_alive, Some(crate::TcpKeepAlive::No));
        assert_eq!(
            params.identity_file,
            Some(vec![PathBuf::from("/tmp/alias_key")])
        );
        assert_eq!(
            params.pubkey_authentication,
            Some(crate::PubkeyAuthentication::No)
        );
        assert_eq!(
            params.pubkey_accepted_algorithms.algorithms(),
            &["ssh-ed25519"]
        );
    }

    #[test]
    fn should_tokenize_line_with_equals_separator() {
        crate::test_log();
        let (field, args) = SshConfigParser::tokenize_line("HostName=example.com").unwrap();
        assert_eq!(field, Field::Hostname);
        assert_eq!(args, vec!["example.com".to_string()]);
    }

    #[test]
    fn should_tokenize_line_with_quoted_args() {
        crate::test_log();
        let (field, args) =
            SshConfigParser::tokenize_line("Ciphers \"aes256-ctr,aes128-ctr\"").unwrap();
        assert_eq!(field, Field::Ciphers);
        assert_eq!(args, vec!["aes256-ctr,aes128-ctr".to_string()]);
    }

    #[test]
    fn should_tokenize_line_with_equals_and_quoted_args() {
        crate::test_log();
        let (field, args) =
            SshConfigParser::tokenize_line("Ciphers=\"aes256-ctr,aes128-ctr\"").unwrap();
        assert_eq!(field, Field::Ciphers);
        assert_eq!(args, vec!["aes256-ctr,aes128-ctr".to_string()]);
    }

    #[test]
    fn should_unescape_quoted_args() {
        crate::test_log();

        // Test escaped double quote: \" -> "
        let (field, args) =
            SshConfigParser::tokenize_line(r#"HostName "gateway\"server""#).unwrap();
        assert_eq!(field, Field::Hostname);
        assert_eq!(args, vec![r#"gateway"server"#.to_string()]);

        // Test escaped backslash: \\ -> \
        let (field, args) = SshConfigParser::tokenize_line(r#"HostName "path\\to\\host""#).unwrap();
        assert_eq!(field, Field::Hostname);
        assert_eq!(args, vec![r#"path\to\host"#.to_string()]);

        // Test escaped single quote: \' -> '
        let (field, args) = SshConfigParser::tokenize_line(r#"HostName "it\'s a test""#).unwrap();
        assert_eq!(field, Field::Hostname);
        assert_eq!(args, vec!["it's a test".to_string()]);

        // Test multiple escape sequences combined
        let (field, args) =
            SshConfigParser::tokenize_line(r#"HostName "say \"hello\" and \\go""#).unwrap();
        assert_eq!(field, Field::Hostname);
        assert_eq!(args, vec![r#"say "hello" and \go"#.to_string()]);

        // Test unrecognized escape sequence (backslash preserved)
        let (field, args) = SshConfigParser::tokenize_line(r#"HostName "test\nvalue""#).unwrap();
        assert_eq!(field, Field::Hostname);
        assert_eq!(args, vec![r#"test\nvalue"#.to_string()]);
    }

    #[test]
    fn should_tokenize_line_setenv() -> Result<(), SshParserError> {
        crate::test_log();
        assert_eq!(
            SshConfigParser::tokenize_line(
                r#"SetEnv TEST_1=Test1 TEST_2="Test 2" TEST_3="Test \"3\"" TEST_4=Test"4""#
            )?,
            (
                Field::SetEnv,
                vec![
                    r#"TEST_1=Test1"#.to_owned(),
                    r#"TEST_2="Test 2""#.to_owned(),
                    r#"TEST_3="Test \"3\"""#.to_owned(),
                    r#"TEST_4=Test"4""#.to_owned(),
                ]
            )
        );
        Ok(())
    }

    #[test]
    fn should_count_unescaped_quotes() {
        crate::test_log();

        // No quotes
        assert_eq!(SshConfigParser::count_unescaped_quotes("hello"), 0);

        // Simple unescaped quotes
        assert_eq!(SshConfigParser::count_unescaped_quotes(r#""hello""#), 2);

        // Escaped quotes should not be counted
        assert_eq!(SshConfigParser::count_unescaped_quotes(r#"\"hello\""#), 0);

        // Mixed escaped and unescaped
        assert_eq!(
            SshConfigParser::count_unescaped_quotes(r#""hello\"world""#),
            2
        );

        // Escaped backslash before quote (quote is unescaped)
        assert_eq!(SshConfigParser::count_unescaped_quotes(r#"\\""#), 1);

        // Empty string
        assert_eq!(SshConfigParser::count_unescaped_quotes(""), 0);

        // Only escaped quote
        assert_eq!(SshConfigParser::count_unescaped_quotes(r#"\""#), 0);
    }

    #[test]
    fn should_detect_ends_with_unescaped_quote() {
        crate::test_log();

        // Ends with unescaped quote
        assert!(SshConfigParser::ends_with_unescaped_quote(r#""hello""#));

        // Ends with escaped quote (odd backslashes)
        assert!(!SshConfigParser::ends_with_unescaped_quote(r#""hello\""#));

        // Ends with escaped backslash then unescaped quote
        assert!(SshConfigParser::ends_with_unescaped_quote(r#""hello\\""#));

        // Ends with three backslashes then quote (escaped)
        assert!(!SshConfigParser::ends_with_unescaped_quote(r#""hello\\\""#));

        // Doesn't end with quote at all
        assert!(!SshConfigParser::ends_with_unescaped_quote("hello"));

        // Single quote
        assert!(SshConfigParser::ends_with_unescaped_quote(r#"""#));

        // Single escaped quote
        assert!(!SshConfigParser::ends_with_unescaped_quote(r#"\""#));
    }

    #[test]
    fn should_unescape_string() {
        crate::test_log();

        // Escaped double quote
        assert_eq!(
            SshConfigParser::unescape_string(r#"hello\"world"#),
            r#"hello"world"#
        );

        // Escaped backslash
        assert_eq!(
            SshConfigParser::unescape_string(r#"path\\to\\file"#),
            r#"path\to\file"#
        );

        // Escaped single quote
        assert_eq!(SshConfigParser::unescape_string(r#"it\'s"#), "it's");

        // Multiple escape sequences
        assert_eq!(
            SshConfigParser::unescape_string(r#"say \"hi\" and \\go"#),
            r#"say "hi" and \go"#
        );

        // Unrecognized escape (backslash preserved)
        assert_eq!(
            SshConfigParser::unescape_string(r#"test\nvalue"#),
            r#"test\nvalue"#
        );

        // No escapes
        assert_eq!(SshConfigParser::unescape_string("plain text"), "plain text");

        // Empty string
        assert_eq!(SshConfigParser::unescape_string(""), "");

        // Trailing backslash (no char to escape)
        assert_eq!(SshConfigParser::unescape_string(r#"test\"#), r#"test\"#);

        // Double escaped backslash
        assert_eq!(SshConfigParser::unescape_string(r#"\\\\"#), r#"\\"#);
    }

    #[test]
    fn should_parse_host_with_single_pattern() {
        crate::test_log();
        let result = SshConfigParser::parse_host(vec![String::from("example.com")]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].pattern, "example.com");
        assert!(!result[0].negated);
    }

    #[test]
    fn should_parse_host_with_exclamation_in_pattern() {
        crate::test_log();

        // Pattern with ! in the middle should be treated as literal (non-negated)
        let result = SshConfigParser::parse_host(vec![String::from("host!name")]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].pattern, "host!name");
        assert!(!result[0].negated);

        // Negated pattern with ! in the pattern itself
        let result = SshConfigParser::parse_host(vec![String::from("!host!name")]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].pattern, "host!name");
        assert!(result[0].negated);

        // Multiple ! after the negation prefix should be preserved
        let result = SshConfigParser::parse_host(vec![String::from("!a!b!c")]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].pattern, "a!b!c");
        assert!(result[0].negated);

        // Only leading ! is negation, rest is literal
        let result = SshConfigParser::parse_host(vec![String::from("a!b")]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].pattern, "a!b");
        assert!(!result[0].negated);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn should_update_host_use_keychain() {
        crate::test_log();
        let mut host = Host::new(vec![], HostParams::new(&DefaultAlgorithms::empty()));
        SshConfigParser::update_host(
            Field::UseKeychain,
            vec![String::from("yes")],
            &mut host,
            None,
        )
        .unwrap();
        assert_eq!(host.params.use_keychain.unwrap(), true);
    }

    fn create_ssh_config_with_quotes_and_eq() -> NamedTempFile {
        let mut tmpfile: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let config = r##"
# ssh config
# written by veeso


# I put a comment here just to annoy

IgnoreUnknown=Pippo,Pluto
ConnectTimeout = 15
Ciphers "Pepperoni Pizza,Margherita Pizza,Hawaiian Pizza"
Macs="Pasta Carbonara,Pasta con tonno"
"##;
        tmpfile.write_all(config.as_bytes()).unwrap();
        tmpfile
    }

    fn create_ssh_config() -> NamedTempFile {
        let mut tmpfile: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let config = r##"
# ssh config
# written by veeso


        # I put a comment here just to annoy

IgnoreUnknown Pippo,Pluto

Compression yes
ConnectionAttempts          10
ConnectTimeout 60
ServerAliveInterval 40
TcpKeepAlive    yes
Ciphers     +a-manella,blowfish

# Let's start defining some hosts

Host 192.168.*.*    172.26.*.*      !192.168.1.30
    User    omar
    # ForwardX11 is parsed into HostParams::forward_x11
    ForwardX11    yes
    BindAddress     10.8.0.10
    BindInterface   tun0
    AddKeysToAgent yes
    Ciphers     +coi-piedi,cazdecan,triestin-stretto
    IdentityFile    /home/root/.ssh/pippo.key /home/root/.ssh/pluto.key
    Macs     spyro,deoxys
    Port 2222
    PubkeyAcceptedAlgorithms    -omar-crypt
    ProxyJump jump.example.com

Host tostapane
    User    ciro-esposito
    HostName    192.168.24.32
    RemoteForward   88
    Compression no
    Pippo yes
    Pluto 56
    ProxyJump jump1.example.com,jump2.example.com
    Macs +spyro,deoxys

Host    192.168.1.30
    User    nutellaro
    RemoteForward   123

Host *
    CaSignatureAlgorithms   random
    HostKeyAlgorithms   luigi,mario
    KexAlgorithms   desu,gigi
    Macs     concorde
    PubkeyAcceptedAlgorithms    desu,omar-crypt,fast-omar-crypt
"##;
        tmpfile.write_all(config.as_bytes()).unwrap();
        tmpfile
    }

    fn create_inverted_ssh_config() -> NamedTempFile {
        let mut tmpfile: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let config = r##"
Host *-host
    IdentityFile ~/.ssh/id_rsa_good

Host remote-*
    HostName hostname.com
    User user
    IdentityFile ~/.ssh/id_rsa_bad

Host *
    ConnectTimeout 15
    IdentityFile ~/.ssh/id_rsa_ugly
    "##;
        tmpfile.write_all(config.as_bytes()).unwrap();
        tmpfile
    }

    fn create_ssh_config_with_comments() -> NamedTempFile {
        let mut tmpfile: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let config = r##"
Host cross-platform # this is my fav host
    HostName hostname.com
    User user
    IdentityFile ~/.ssh/id_rsa_good

Host *
    AddKeysToAgent yes
    IdentityFile ~/.ssh/id_rsa_bad
    "##;
        tmpfile.write_all(config.as_bytes()).unwrap();
        tmpfile
    }

    fn create_ssh_config_with_unknown_fields() -> NamedTempFile {
        let mut tmpfile: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let config = r##"
Host cross-platform # this is my fav host
    HostName hostname.com
    User user
    IdentityFile ~/.ssh/id_rsa_good
    Piropero yes

Host *
    AddKeysToAgent yes
    IdentityFile ~/.ssh/id_rsa_bad
    "##;
        tmpfile.write_all(config.as_bytes()).unwrap();
        tmpfile
    }

    #[test]
    fn test_should_parse_config_with_include() {
        crate::test_log();

        let config = create_include_config();
        let file = File::open(config.config.path()).expect("Failed to open tempfile");
        let mut reader = BufReader::new(file);

        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .expect("Failed to parse config");

        let default_params = config.query("unknown-host");
        // verify default params
        assert_eq!(
            default_params.connect_timeout.unwrap(),
            Duration::from_secs(60) // first read
        );
        assert_eq!(
            default_params.server_alive_interval.unwrap(),
            Duration::from_secs(40) // first read
        );
        assert_eq!(
            default_params.tcp_keep_alive,
            Some(crate::TcpKeepAlive::Yes)
        );
        assert_eq!(default_params.ciphers.algorithms().is_empty(), true);
        assert_eq!(
            default_params.ignore_unknown.as_deref().unwrap(),
            &["Pippo", "Pluto"]
        );
        assert_eq!(default_params.compression.unwrap(), true);
        assert_eq!(default_params.connection_attempts.unwrap(), 10);
        assert_eq!(default_params.port, Some(345));

        // verify include 1 overwrites the default value
        let glob_params = config.query("192.168.1.1");
        assert_eq!(
            glob_params.connect_timeout.unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            glob_params.server_alive_interval.unwrap(),
            Duration::from_secs(40) // first read
        );
        assert_eq!(glob_params.tcp_keep_alive, Some(crate::TcpKeepAlive::Yes));
        assert_eq!(glob_params.ciphers.algorithms().is_empty(), true);

        // verify tostapane
        let tostapane_params = config.query("tostapane");
        assert_eq!(
            tostapane_params.connect_timeout.unwrap(),
            Duration::from_secs(60) // first read
        );
        assert_eq!(
            tostapane_params.server_alive_interval.unwrap(),
            Duration::from_secs(40) // first read
        );
        assert_eq!(
            tostapane_params.tcp_keep_alive,
            Some(crate::TcpKeepAlive::Yes)
        );
        // verify ciphers
        assert_eq!(
            tostapane_params.ciphers.algorithms(),
            &[
                "a-manella",
                "blowfish",
                "coi-piedi",
                "cazdecan",
                "triestin-stretto"
            ]
        );

        // verify included host (microwave)
        let microwave_params = config.query("microwave");
        assert_eq!(
            microwave_params.connect_timeout.unwrap(),
            Duration::from_secs(60) // (not) updated in inc4
        );
        assert_eq!(
            microwave_params.server_alive_interval.unwrap(),
            Duration::from_secs(40) // (not) updated in inc4
        );
        assert_eq!(
            microwave_params.port.unwrap(),
            345 // updated in inc4
        );
        assert_eq!(
            microwave_params.tcp_keep_alive,
            Some(crate::TcpKeepAlive::Yes)
        );
        assert_eq!(microwave_params.ciphers.algorithms().is_empty(), true);
        assert_eq!(microwave_params.user.as_deref().unwrap(), "mario-rossi");
        assert_eq!(
            microwave_params.host_name.as_deref().unwrap(),
            "192.168.24.33"
        );
        assert_eq!(
            microwave_params.remote_forward,
            vec![RemoteForward::new(ForwardListen::Port(88), None)]
        );
        assert_eq!(microwave_params.compression.unwrap(), true);

        // verify included host (fridge)
        let fridge_params = config.query("fridge");
        assert_eq!(
            fridge_params.connect_timeout.unwrap(),
            Duration::from_secs(60)
        ); // default
        assert_eq!(
            fridge_params.server_alive_interval.unwrap(),
            Duration::from_secs(40)
        ); // default
        assert_eq!(fridge_params.tcp_keep_alive, Some(crate::TcpKeepAlive::Yes));
        assert_eq!(fridge_params.ciphers.algorithms().is_empty(), true);
        assert_eq!(fridge_params.user.as_deref().unwrap(), "luigi-verdi");
        assert_eq!(fridge_params.host_name.as_deref().unwrap(), "192.168.24.34");
    }

    #[test]
    fn should_restore_parent_scope_after_include() -> Result<(), SshParserError> {
        let mut included = NamedTempFile::new().expect("Failed to create included file");
        included.write_all(b"Host foo\n    HostName foo.example\n")?;

        let config = format!(
            "Include {included}\nUser alice\n",
            included = included.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        let default = config.query("github.com");
        assert_eq!(default.user.as_deref(), Some("alice"));
        assert!(default.host_name.is_none());

        let foo = config.query("foo");
        assert_eq!(foo.user.as_deref(), Some("alice"));
        assert_eq!(foo.host_name.as_deref(), Some("foo.example"));

        Ok(())
    }

    #[test]
    fn should_keep_included_values_before_parent_fallbacks() -> Result<(), SshParserError> {
        let mut included = NamedTempFile::new().expect("Failed to create included file");
        included.write_all(b"Host foo\n    User bob\n")?;

        let config = format!(
            "Include {included}\nUser alice\n",
            included = included.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(config.query("foo").user.as_deref(), Some("bob"));
        assert_eq!(config.query("github.com").user.as_deref(), Some("alice"));

        Ok(())
    }

    #[test]
    fn should_require_enclosing_and_included_host_scopes() -> Result<(), SshParserError> {
        let mut included = NamedTempFile::new().expect("Failed to create included file");
        included.write_all(b"Host app*\n    HostName included.internal\n")?;

        let config = format!(
            concat!(
                "Host *.example.com !app-blocked.example.com\n",
                "    Include {included}\n",
                "    Port 2222\n",
                "Host *\n",
                "    User fallback\n",
            ),
            included = included.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        let allowed = config.query("app1.example.com");
        assert_eq!(allowed.host_name.as_deref(), Some("included.internal"));
        assert_eq!(allowed.port, Some(2222));
        assert_eq!(allowed.user.as_deref(), Some("fallback"));

        let negated = config.query("app-blocked.example.com");
        assert!(negated.host_name.is_none());
        assert!(negated.port.is_none());
        assert_eq!(negated.user.as_deref(), Some("fallback"));

        let outside = config.query("app1.example.net");
        assert!(outside.host_name.is_none());
        assert!(outside.port.is_none());
        assert_eq!(outside.user.as_deref(), Some("fallback"));

        assert!(
            config
                .intersecting_hosts("app-blocked.example.com")
                .all(|host| host.params.host_name.as_deref() != Some("included.internal"))
        );

        Ok(())
    }

    #[test]
    fn should_restore_scope_between_consecutive_includes() -> Result<(), SshParserError> {
        let mut first = NamedTempFile::new().expect("Failed to create first include");
        first.write_all(b"Host bar\n    HostName bar.internal\n")?;
        let mut second = NamedTempFile::new().expect("Failed to create second include");
        second.write_all(b"Port 2222\n")?;

        let config = format!(
            concat!(
                "Host foo\n",
                "    Include {first}\n",
                "    Include {second}\n",
                "    User alice\n",
            ),
            first = first.path().display(),
            second = second.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        let foo = config.query("foo");
        assert_eq!(foo.port, Some(2222));
        assert_eq!(foo.user.as_deref(), Some("alice"));

        let bar = config.query("bar");
        assert!(bar.host_name.is_none());
        assert!(bar.port.is_none());
        assert!(bar.user.is_none());

        Ok(())
    }

    #[test]
    fn should_preserve_all_nested_include_scopes() -> Result<(), SshParserError> {
        let mut inner = NamedTempFile::new().expect("Failed to create inner include");
        inner.write_all(b"User nested\n")?;

        let mut outer = NamedTempFile::new().expect("Failed to create outer include");
        writeln!(
            outer,
            "Host app*\n    Include {inner}",
            inner = inner.path().display(),
        )?;

        let config = format!(
            "Host *.example.com\n    Include {outer}\n",
            outer = outer.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(
            config.query("app1.example.com").user.as_deref(),
            Some("nested")
        );
        assert!(config.query("app1.example.net").user.is_none());
        assert!(config.query("other.example.com").user.is_none());

        Ok(())
    }

    #[test]
    fn should_include_every_path_argument() -> Result<(), SshParserError> {
        let mut first = NamedTempFile::new().expect("Failed to create first include");
        first.write_all(b"Host foo\n    HostName foo.internal\n")?;
        let mut second = NamedTempFile::new().expect("Failed to create second include");
        second.write_all(b"Host bar\n    HostName bar.internal\n")?;

        let config = format!(
            "Include {first} {second}\n",
            first = first.path().display(),
            second = second.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(
            config.query("foo").host_name.as_deref(),
            Some("foo.internal")
        );
        assert_eq!(
            config.query("bar").host_name.as_deref(),
            Some("bar.internal")
        );

        Ok(())
    }

    #[test]
    fn should_take_first_obtained_value_across_include_arguments() -> Result<(), SshParserError> {
        let mut first = NamedTempFile::new().expect("Failed to create first include");
        first.write_all(b"Host foo\n    User first\n")?;
        let mut second = NamedTempFile::new().expect("Failed to create second include");
        second.write_all(b"Host foo\n    User second\n    Port 2222\n")?;

        let config = format!(
            "Include {first} {second}\n",
            first = first.path().display(),
            second = second.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(config.query("foo").user.as_deref(), Some("first"));
        assert_eq!(config.query("foo").port, Some(2222));

        let config = format!(
            "Include {second} {first}\n",
            first = first.path().display(),
            second = second.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(config.query("foo").user.as_deref(), Some("second"));

        Ok(())
    }

    #[test]
    fn should_expand_glob_in_each_include_argument() -> Result<(), SshParserError> {
        let conf_dir = tempfile::tempdir()?;
        std::fs::write(
            conf_dir.path().join("10-a.conf"),
            "Host foo\n    User glob-a\n",
        )?;
        std::fs::write(
            conf_dir.path().join("20-b.conf"),
            "Host foo\n    User glob-b\n    HostName b.internal\n",
        )?;
        std::fs::write(
            conf_dir.path().join("other.txt"),
            "Host foo\n    Port 9999\n",
        )?;
        let extra_dir = tempfile::tempdir()?;
        std::fs::write(
            extra_dir.path().join("x.conf"),
            "Host bar\n    HostName bar.internal\n",
        )?;

        let config = format!(
            "Include {conf}/*.conf {extra}/*.conf\n",
            conf = conf_dir.path().display(),
            extra = extra_dir.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(config.query("foo").user.as_deref(), Some("glob-a"));
        assert_eq!(config.query("foo").host_name.as_deref(), Some("b.internal"));
        assert!(config.query("foo").port.is_none());
        assert_eq!(
            config.query("bar").host_name.as_deref(),
            Some("bar.internal")
        );

        Ok(())
    }

    #[test]
    fn should_skip_unmatched_include_arguments() -> Result<(), SshParserError> {
        let missing_dir = tempfile::tempdir()?;
        let missing = missing_dir.path().join("absent").join("*.conf");
        let mut present = NamedTempFile::new().expect("Failed to create include");
        present.write_all(b"Host foo\n    HostName foo.internal\n")?;

        let config = format!(
            "Include {missing} {present} {missing}\n",
            missing = missing.display(),
            present = present.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        assert_eq!(
            config.query("foo").host_name.as_deref(),
            Some("foo.internal")
        );

        Ok(())
    }

    #[test]
    fn should_scope_every_include_argument_to_enclosing_host() -> Result<(), SshParserError> {
        let mut first = NamedTempFile::new().expect("Failed to create first include");
        first.write_all(b"Host app*\n    HostName first.internal\n")?;
        let mut second = NamedTempFile::new().expect("Failed to create second include");
        second.write_all(b"Port 2222\nHost db*\n    HostName second.internal\n")?;

        let config = format!(
            "Host *.example.com\n    Include {first} {second}\n    User alice\nHost *\n    User fallback\n",
            first = first.path().display(),
            second = second.path().display(),
        );
        let mut reader = BufReader::new(config.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)?;

        let app = config.query("app1.example.com");
        assert_eq!(app.host_name.as_deref(), Some("first.internal"));
        assert_eq!(app.port, Some(2222));
        assert_eq!(app.user.as_deref(), Some("alice"));

        let db = config.query("db1.example.com");
        assert_eq!(db.host_name.as_deref(), Some("second.internal"));
        assert_eq!(db.port, Some(2222));
        assert_eq!(db.user.as_deref(), Some("alice"));

        let outside = config.query("db1.example.net");
        assert!(outside.host_name.is_none());
        assert!(outside.port.is_none());
        assert_eq!(outside.user.as_deref(), Some("fallback"));

        Ok(())
    }

    #[allow(dead_code)]
    struct ConfigWithInclude {
        config: NamedTempFile,
        inc1: NamedTempFile,
        inc2: NamedTempFile,
        inc3: NamedTempFile,
        inc4: NamedTempFile,
    }

    fn create_include_config() -> ConfigWithInclude {
        let mut config_file: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let mut inc1_file: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let mut inc2_file: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let mut inc3_file: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");
        let mut inc4_file: tempfile::NamedTempFile =
            tempfile::NamedTempFile::new().expect("Failed to create tempfile");

        let config = format!(
            r##"
# ssh config
# written by veeso


        # I put a comment here just to annoy

IgnoreUnknown Pippo,Pluto

Compression yes
ConnectionAttempts          10
ConnectTimeout 60
ServerAliveInterval 40
Include {inc1}

# Let's start defining some hosts

Host tostapane
    User    ciro-esposito
    HostName    192.168.24.32
    RemoteForward   88
    Compression no
    # Ignore unknown fields should be inherited from the global section
    Pippo yes
    Pluto 56
    Include {inc2}

Host *
Include {inc3}
Include {inc4}
"##,
            inc1 = inc1_file.path().display(),
            inc2 = inc2_file.path().display(),
            inc3 = inc3_file.path().display(),
            inc4 = inc4_file.path().display(),
        );
        config_file.write_all(config.as_bytes()).unwrap();

        // write include 1
        let inc1 = r##"
        ConnectTimeout 60
        ServerAliveInterval 60
        TcpKeepAlive    yes
        "##;
        inc1_file.write_all(inc1.as_bytes()).unwrap();

        // write include 2
        let inc2 = r##"
        ConnectTimeout 180
        ServerAliveInterval 180
        Ciphers     +a-manella,blowfish,coi-piedi,cazdecan,triestin-stretto
        "##;
        inc2_file.write_all(inc2.as_bytes()).unwrap();

        // write include 3 with host directive
        let inc3 = r##"
Host microwave
    User    mario-rossi
    HostName    192.168.24.33
    RemoteForward   88
    Compression no
    # Ignore unknown fields should be inherited from the global section
    Pippo yes
    Pluto 56
"##;
        inc3_file.write_all(inc3.as_bytes()).unwrap();

        // write include 4 which updates a param from microwave and then create a new host
        let inc4 = r##"
    # Update microwave
    ServerAliveInterval 30
    Port 345

# Force microwave update (it won't work)
Host microwave
    ConnectTimeout 30

Host fridge
    User    luigi-verdi
    HostName    192.168.24.34
    RemoteForward   88
    Compression no
"##;
        inc4_file.write_all(inc4.as_bytes()).unwrap();

        ConfigWithInclude {
            config: config_file,
            inc1: inc1_file,
            inc2: inc2_file,
            inc3: inc3_file,
            inc4: inc4_file,
        }
    }

    fn parse_match_line(line: &str) -> SshParserResult<Vec<MatchClause>> {
        let (field, args) = SshConfigParser::tokenize_line(line)?;
        assert_eq!(field, Field::Match);
        SshConfigParser::parse_match(args)
    }

    fn clause(criterion: MatchCriterion, negated: bool) -> MatchClause {
        MatchClause::new(criterion, negated)
    }

    #[test]
    fn should_parse_every_match_criterion() -> Result<(), SshParserError> {
        let cases = [
            ("Match all", clause(MatchCriterion::All, false)),
            ("Match=all", clause(MatchCriterion::All, false)),
            ("Match = all", clause(MatchCriterion::All, false)),
            (
                "Match host demo\u{a0}",
                clause(MatchCriterion::Host("demo\u{a0}".to_string()), false),
            ),
            ("Match canonical", clause(MatchCriterion::Canonical, false)),
            ("Match final", clause(MatchCriterion::Final, false)),
            (
                "Match exec true",
                clause(MatchCriterion::Exec("true".to_string()), false),
            ),
            (
                "Match localnetwork 10.0/8,fe80::/10",
                clause(
                    MatchCriterion::LocalNetwork("10.0/8,fe80::/10".to_string()),
                    false,
                ),
            ),
            (
                "Match host *.example.com,!secret.example.com",
                clause(
                    MatchCriterion::Host("*.example.com,!secret.example.com".to_string()),
                    false,
                ),
            ),
            (
                "Match originalhost alias",
                clause(MatchCriterion::OriginalHost("alias".to_string()), false),
            ),
            (
                "Match tagged prod",
                clause(MatchCriterion::Tagged("prod".to_string()), false),
            ),
            (
                "Match command sftp",
                clause(MatchCriterion::Command("sftp".to_string()), false),
            ),
            (
                "Match user deploy",
                clause(MatchCriterion::User("deploy".to_string()), false),
            ),
            (
                "Match localuser alice",
                clause(MatchCriterion::LocalUser("alice".to_string()), false),
            ),
            (
                "Match version OpenSSH_10*",
                clause(MatchCriterion::Version("OpenSSH_10*".to_string()), false),
            ),
            (
                "Match sessiontype subsystem",
                clause(MatchCriterion::SessionType("subsystem".to_string()), false),
            ),
        ];
        for (line, expected) in cases {
            assert_eq!(parse_match_line(line)?, vec![expected], "{line}");
        }
        Ok(())
    }

    #[test]
    fn should_parse_match_keywords_case_insensitively() -> Result<(), SshParserError> {
        assert_eq!(
            parse_match_line("MATCH ALL")?,
            vec![clause(MatchCriterion::All, false)]
        );
        assert_eq!(
            parse_match_line("match Canonical HOST Web* LocalUser Alice")?,
            vec![
                clause(MatchCriterion::Canonical, false),
                clause(MatchCriterion::Host("Web*".to_string()), false),
                clause(MatchCriterion::LocalUser("Alice".to_string()), false),
            ]
        );
        Ok(())
    }

    #[test]
    fn should_parse_match_key_value_form() -> Result<(), SshParserError> {
        assert_eq!(
            parse_match_line(concat!(
                "Match host=web*,db* originalhost=alias USER=deploy localuser=alice ",
                "localnetwork=10.0.0.0/8 version=OpenSSH_10* tagged=prod command=sftp exec=true",
            ))?,
            vec![
                clause(MatchCriterion::Host("web*,db*".to_string()), false),
                clause(MatchCriterion::OriginalHost("alias".to_string()), false),
                clause(MatchCriterion::User("deploy".to_string()), false),
                clause(MatchCriterion::LocalUser("alice".to_string()), false),
                clause(
                    MatchCriterion::LocalNetwork("10.0.0.0/8".to_string()),
                    false
                ),
                clause(MatchCriterion::Version("OpenSSH_10*".to_string()), false),
                clause(MatchCriterion::Tagged("prod".to_string()), false),
                clause(MatchCriterion::Command("sftp".to_string()), false),
                clause(MatchCriterion::Exec("true".to_string()), false),
            ]
        );
        assert_eq!(
            parse_match_line("Match !host=web*")?,
            vec![clause(MatchCriterion::Host("web*".to_string()), true)]
        );
        Ok(())
    }

    #[test]
    fn should_not_accept_key_value_form_for_sessiontype() {
        assert!(matches!(
            parse_match_line("Match sessiontype=shell"),
            Err(SshParserError::MissingMatchArgument(criterion)) if criterion == "sessiontype=shell"
        ));
        assert!(matches!(
            parse_match_line("Match sessiontype=shell user x"),
            Err(SshParserError::UnsupportedMatchCriterion(criterion)) if criterion == "sessiontype=shell"
        ));
    }

    #[test]
    fn should_parse_negated_match_criteria() -> Result<(), SshParserError> {
        assert_eq!(
            parse_match_line("Match !host web* !canonical !final !exec false user !root")?,
            vec![
                clause(MatchCriterion::Host("web*".to_string()), true),
                clause(MatchCriterion::Canonical, true),
                clause(MatchCriterion::Final, true),
                clause(MatchCriterion::Exec("false".to_string()), true),
                clause(MatchCriterion::User("!root".to_string()), false),
            ]
        );
        Ok(())
    }

    #[test]
    fn should_accept_all_alone_or_after_one_criterion() -> Result<(), SshParserError> {
        assert_eq!(
            parse_match_line("Match !all")?,
            vec![clause(MatchCriterion::All, true)]
        );
        assert_eq!(
            parse_match_line("Match canonical all")?,
            vec![
                clause(MatchCriterion::Canonical, false),
                clause(MatchCriterion::All, false),
            ]
        );
        assert_eq!(
            parse_match_line("Match final all")?,
            vec![
                clause(MatchCriterion::Final, false),
                clause(MatchCriterion::All, false),
            ]
        );
        assert_eq!(
            parse_match_line("Match host web all")?,
            vec![
                clause(MatchCriterion::Host("web".to_string()), false),
                clause(MatchCriterion::All, false),
            ]
        );
        assert_eq!(
            parse_match_line(r#"Match all """#)?,
            vec![clause(MatchCriterion::All, false)]
        );
        Ok(())
    }

    #[test]
    fn should_reject_all_combined_with_other_criteria() {
        for line in [
            "Match all host web",
            r#"Match all "" host ignored"#,
            "Match all final",
            "Match all all",
            "Match canonical final all",
            "Match host a user b all",
        ] {
            assert!(
                matches!(
                    parse_match_line(line),
                    Err(SshParserError::MatchAllNotAlone)
                ),
                "{line}"
            );
        }
    }

    #[test]
    fn should_reject_match_criterion_without_argument() {
        let cases = [
            ("Match host", "host"),
            ("Match !user", "!user"),
            (r##"Match user "#site""##, "user"),
            ("Match host=#site", "host=#site"),
            (r#"Match host """#, "host"),
            ("Match user=", "user="),
            ("Match exec", "exec"),
            ("Match bogus", "bogus"),
            ("Match==all", "=all"),
            ("Match = =all", "=all"),
            ("Match host a b", "b"),
        ];
        for (line, expected) in cases {
            assert!(
                matches!(
                    parse_match_line(line),
                    Err(SshParserError::MissingMatchArgument(criterion)) if criterion == expected
                ),
                "{line}"
            );
        }
    }

    #[test]
    fn should_accept_empty_tagged_and_command_arguments() -> Result<(), SshParserError> {
        assert_eq!(
            parse_match_line(r#"Match tagged "" command """#)?,
            vec![
                clause(MatchCriterion::Tagged(String::new()), false),
                clause(MatchCriterion::Command(String::new()), false),
            ]
        );
        assert_eq!(
            parse_match_line("Match !tagged= command=")?,
            vec![
                clause(MatchCriterion::Tagged(String::new()), true),
                clause(MatchCriterion::Command(String::new()), false),
            ]
        );
        Ok(())
    }

    #[test]
    fn should_reject_unsupported_match_criteria() {
        let cases = [
            ("Match bogus x", "bogus"),
            ("Match \u{a0}host demo", "\u{a0}host"),
            ("Match host a b c", "b"),
            ("Match !Tag prod", "!Tag"),
            ("Match address 10.0.0.1", "address"),
        ];
        for (line, expected) in cases {
            assert!(
                matches!(
                    parse_match_line(line),
                    Err(SshParserError::UnsupportedMatchCriterion(criterion)) if criterion == expected
                ),
                "{line}"
            );
        }
    }

    #[test]
    fn should_unquote_match_arguments() -> Result<(), SshParserError> {
        assert_eq!(
            parse_match_line(r#"Match exec "test -f /tmp/x" host "web*""#)?,
            vec![
                clause(MatchCriterion::Exec("test -f /tmp/x".to_string()), false),
                clause(MatchCriterion::Host("web*".to_string()), false),
            ]
        );
        assert_eq!(
            parse_match_line(r#"Match exec "say \"hi\"" user="deploy""#)?,
            vec![
                clause(MatchCriterion::Exec(r#"say "hi""#.to_string()), false),
                clause(MatchCriterion::User("deploy".to_string()), false),
            ]
        );
        Ok(())
    }

    #[test]
    fn should_reject_invalid_localnetwork_lists() {
        assert!(matches!(
            parse_match_line("Match localnetwork 192.168.1.1/24"),
            Err(SshParserError::InvalidLocalNetwork(list)) if list == "192.168.1.1/24"
        ));
        assert!(matches!(
            parse_match_line("Match !localnetwork=10.0.0.0/8,example.com"),
            Err(SshParserError::InvalidLocalNetwork(list)) if list == "10.0.0.0/8,example.com"
        ));
    }

    #[test]
    fn should_reject_match_without_criteria() {
        for input in ["Match\n", "Match=\n", "=Match\n", r#"""Match"#] {
            let result = SshConfig::default()
                .default_algorithms(DefaultAlgorithms::empty())
                .parse(&mut input.as_bytes(), ParseRule::STRICT);
            assert!(
                matches!(result, Err(SshParserError::MissingArgument)),
                "{input:?}"
            );
        }
    }

    #[test]
    fn should_parse_match_blocks_in_strict_mode() -> Result<(), SshParserError> {
        let input = concat!(
            "Host web\n    User alice\n",
            "Match host web user alice\x0c\n    Port\u{a0}2222\n",
            "Match all\n    Compression yes\n",
        );
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut input.as_bytes(), ParseRule::STRICT)?;

        let hosts = config.get_hosts();
        assert_eq!(hosts.len(), 4);
        assert_eq!(
            hosts[1].pattern,
            vec![HostClause::new(String::from("web"), false)]
        );
        assert_eq!(hosts[1].criteria, None);
        assert_eq!(hosts[1].params.port, None);
        assert!(hosts[2].pattern.is_empty());
        assert_eq!(
            hosts[2].criteria,
            Some(vec![
                clause(MatchCriterion::Host("web".to_string()), false),
                clause(MatchCriterion::User("alice".to_string()), false),
            ])
        );
        assert_eq!(hosts[2].params.port, Some(2222));
        assert_eq!(hosts[2].params.compression, None);
        assert_eq!(
            hosts[3].criteria,
            Some(vec![clause(MatchCriterion::All, false)])
        );
        assert_eq!(hosts[3].params.compression, Some(true));

        Ok(())
    }

    #[test]
    fn should_keep_match_settings_out_of_the_previous_block() -> Result<(), SshParserError> {
        let input = concat!(
            "Host a\n    User alice\n",
            "Match host b\n    Port 2222\n    Piropero yes\n    DynamicForward 1080\n",
            "Host c\n    Compression yes\n",
        );
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut input.as_bytes(), ParseRule::ALLOW_UNKNOWN_FIELDS)?;

        let hosts = config.get_hosts();
        assert_eq!(hosts[1].params.port, None);
        assert!(hosts[1].params.ignored_fields.is_empty());
        assert!(hosts[1].params.dynamic_forward.is_empty());
        assert_eq!(hosts[2].params.port, Some(2222));
        assert!(hosts[2].params.ignored_fields.contains_key("Piropero"));
        assert_eq!(
            hosts[2].params.dynamic_forward,
            vec![ForwardListen::Port(1080)]
        );
        assert_eq!(hosts[3].params.port, None);
        assert_eq!(hosts[3].params.compression, Some(true));

        let a = config.query("a");
        assert_eq!(a.user.as_deref(), Some("alice"));
        assert_eq!(a.port, None);
        assert!(a.ignored_fields.is_empty());
        assert_eq!(config.query("c").port, None);

        Ok(())
    }

    #[test]
    fn should_start_a_new_block_for_delimited_match_keywords() -> Result<(), SshParserError> {
        for header in [
            "=Match host new",
            " \t= Match=host new",
            r#"""Match host new"#,
            r#"=Ma"tch"host new"#,
            r#""Match" host new"#,
            r#"Ma"tch"host new"#,
        ] {
            let input = format!("Host old\n{header}\n    Port 2222\n");
            for rules in [ParseRule::STRICT, ParseRule::ALLOW_UNKNOWN_FIELDS] {
                let config = SshConfig::default().parse(&mut input.as_bytes(), rules)?;
                assert_eq!(config.query("old").port, None, "{header}, {rules:?}");
                assert_eq!(config.query("new").port, Some(2222), "{header}, {rules:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn should_skip_only_one_empty_token_before_match() -> Result<(), SshParserError> {
        for header in ["==Match host new", r#"= ""Match host new"#] {
            let input = format!("Host old\n{header}\n    Port 2222\n");
            let config = SshConfig::default()
                .parse(&mut input.as_bytes(), ParseRule::ALLOW_UNKNOWN_FIELDS)?;
            assert_eq!(config.query("old").port, Some(2222), "{header}");
            assert_eq!(config.query("new").port, None, "{header}");
        }
        Ok(())
    }

    #[test]
    fn should_reject_invalid_match_lines_in_every_parse_mode() {
        for rules in [ParseRule::STRICT, ParseRule::ALLOW_UNKNOWN_FIELDS] {
            for (header, expected) in [
                ("Match bogus x", "bogus"),
                ("=Match bogus x", "bogus"),
                (r#"="Match"=host demo"#, "=host"),
                ("Match \x0chost demo", "\x0chost"),
            ] {
                let input = format!("Host a\n    User alice\n{header}\n    Port 2222\n");
                let result = SshConfig::default()
                    .default_algorithms(DefaultAlgorithms::empty())
                    .parse(&mut input.as_bytes(), rules);
                assert!(
                    matches!(
                        result,
                        Err(SshParserError::UnsupportedMatchCriterion(criterion)) if criterion == expected
                    ),
                    "{header:?}, {rules:?}"
                );
            }
            for line in ["Match host 'new", r#"Match host "new"#] {
                assert!(
                    matches!(
                        SshConfig::default().parse(&mut line.as_bytes(), rules),
                        Err(SshParserError::InvalidQuotes)
                    ),
                    "{line}, {rules:?}"
                );
            }
        }
    }

    #[test]
    fn should_inherit_global_ignore_unknown_across_readers_in_match() -> Result<(), SshParserError>
    {
        let included = NamedTempFile::new()?;
        let include = format!("Include {path}\n", path = included.path().display());
        for (first, second) in [
            (String::new(), "IgnoreUnknown FutureOption\n"),
            (
                format!("{include}IgnoreUnknown FutureOption\n"),
                "IgnoreUnknown OtherOption\n",
            ),
        ] {
            let config = parse_strict(&first, DefaultAlgorithms::empty())?;
            let block = "Match host demo\n    FutureOption on\n    Port 2222\n";
            let input = format!("{second}{block}");
            let config = config.parse(&mut input.as_bytes(), ParseRule::STRICT)?;
            assert_eq!(config.query("demo").port, Some(2222));
            let config = config.parse(&mut block.as_bytes(), ParseRule::STRICT)?;
            assert_eq!(config.query("other").port, None);
        }
        Ok(())
    }

    #[test]
    fn should_inherit_global_ignore_unknown_across_includes_in_match() -> Result<(), SshParserError>
    {
        let included = NamedTempFile::new()?;
        let include = format!("Include {path}\n", path = included.path().display());
        for prefix in [
            format!("IgnoreUnknown FutureOption\n{include}"),
            format!("{include}IgnoreUnknown FutureOption\n"),
            format!("{include}IgnoreUnknown FutureOption\n{include}"),
        ] {
            let input = format!("{prefix}Match host demo\n    FutureOption on\n    Port 2222\n");
            let config = parse_strict(&input, DefaultAlgorithms::empty())?;
            assert_eq!(config.query("demo").port, Some(2222));
            assert_eq!(config.query("other").port, None);
        }
        Ok(())
    }

    #[test]
    fn should_include_files_only_under_a_matching_match_block() -> Result<(), SshParserError> {
        let mut included = NamedTempFile::new().expect("Failed to create included file");
        included.write_all(b"User deploy\nHost prod-db\n    Port 5432\n")?;

        let config = format!(
            "Match host prod-*\n    Include {included}\n    Compression yes\n",
            included = included.path().display(),
        );
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut config.as_bytes(), ParseRule::STRICT)?;

        let web = config.query("prod-web");
        assert_eq!(web.user.as_deref(), Some("deploy"));
        assert_eq!(web.port, None);
        assert_eq!(web.compression, Some(true));

        let db = config.query("prod-db");
        assert_eq!(db.user.as_deref(), Some("deploy"));
        assert_eq!(db.port, Some(5432));
        assert_eq!(db.compression, Some(true));

        let dev = config.query("dev");
        assert_eq!(dev.user, None);
        assert_eq!(dev.port, None);
        assert_eq!(dev.compression, None);

        let serialized = config.to_string();
        let reparsed = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut serialized.as_bytes(), ParseRule::STRICT)?;
        for host in ["prod-web", "prod-db", "dev"] {
            assert_eq!(reparsed.query(host), config.query(host), "{host}");
        }

        Ok(())
    }

    #[test]
    fn should_preserve_scoped_user_for_later_match_when_serialized() -> Result<(), SshParserError> {
        let mut included = NamedTempFile::new()?;
        included.write_all(b"User deploy\n")?;
        let input = format!(
            "Host prod\n    Include {included}\nMatch user deploy\n    Port 2222\n",
            included = included.path().display(),
        );
        let config = parse_strict(&input, DefaultAlgorithms::empty())?;
        let reparsed = parse_strict(&config.to_string(), DefaultAlgorithms::empty())?;
        for (host, port) in [("prod", Some(2222)), ("dev", None)] {
            assert_eq!(config.query(host).port, port, "{host}");
            assert_eq!(reparsed.query(host).port, port, "{host}");
        }
        Ok(())
    }

    #[test]
    fn should_keep_match_block_active_after_include_changes_its_inputs()
    -> Result<(), SshParserError> {
        let mut included = NamedTempFile::new().expect("Failed to create included file");
        included.write_all(b"User bob\n")?;

        let config = format!(
            "Match user alice\n    Include {included}\n    Port 2222\n",
            included = included.path().display(),
        );
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut config.as_bytes(), ParseRule::STRICT)?;

        let params = config.query_with(&HostQuery::new("h").local_user("alice"));
        assert_eq!(params.user.as_deref(), Some("bob"));
        assert_eq!(params.port, Some(2222));

        Ok(())
    }

    #[test]
    fn should_ignore_match_blocks_included_under_an_inactive_block() -> Result<(), SshParserError> {
        let mut included = NamedTempFile::new().expect("Failed to create included file");
        included.write_all(b"Match all\n    Port 2222\n")?;

        let config = format!(
            "Host other\n    Include {included}\nMatch all\n    User fallback\n",
            included = included.path().display(),
        );
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut config.as_bytes(), ParseRule::STRICT)?;

        let h = config.query("h");
        assert_eq!(h.port, None);
        assert_eq!(h.user.as_deref(), Some("fallback"));
        assert_eq!(config.query("other").port, Some(2222));

        Ok(())
    }
}
