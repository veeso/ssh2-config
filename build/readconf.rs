use std::collections::{HashMap, HashSet};

use crate::keyword_entry::parse_entry;

/// Keywords of the `keywords[]` table that the library does not generate.
///
/// `Match` is tracked separately.
const EXCLUDED_KEYWORDS: &[&str] = &["match"];

/// Keywords from Apple's OpenSSH that upstream does not have, as `(keyword, opcode, kind, casing)`.
fn apple_keywords() -> Vec<(&'static str, &'static str, ValueKind, &'static str)> {
    vec![(
        "usekeychain",
        "oUseKeychain",
        ValueKind::Flag,
        "UseKeychain",
    )]
}

/// The `DefaultAlgorithms` field each algorithm option starts from.
const ALGORITHM_DEFAULTS: &[(&str, &str)] = &[
    ("oCASignatureAlgorithms", "ca_signature_algorithms"),
    ("oCiphers", "ciphers"),
    ("oHostKeyAlgorithms", "host_key_algorithms"),
    ("oHostbasedAcceptedAlgorithms", "pubkey_accepted_algorithms"),
    ("oKexAlgorithms", "kex_algorithms"),
    ("oMacs", "mac"),
    ("oPubkeyAcceptedAlgorithms", "pubkey_accepted_algorithms"),
];

/// Rust type names for the multistate tables used by fields.
const MULTISTATE_TYPES: &[(&str, &str)] = &[
    ("multistate_addressfamily", "AddressFamily"),
    ("multistate_canonicalizehostname", "CanonicalizeHostname"),
    ("multistate_controlmaster", "ControlMaster"),
    ("multistate_keepalives", "TcpKeepAlive"),
    ("multistate_pubkey_auth", "PubkeyAuthentication"),
    ("multistate_requesttty", "RequestTty"),
    ("multistate_sessiontype", "SessionType"),
    ("multistate_strict_hostkey", "StrictHostKeyChecking"),
    ("multistate_tunnel", "Tunnel"),
    ("multistate_warnweakcrypto", "WarnWeakCrypto"),
    ("multistate_yesnoask", "YesNoAsk"),
];

/// Field names that differ from the snake-case rule, by lower-case keyword.
const FIELD_NAME_OVERRIDES: &[(&str, &str)] = &[
    (
        "canonicalizepermittedcnames",
        "canonicalize_permitted_cnames",
    ),
    ("hostname", "host_name"),
    ("ipqos", "ip_qos"),
    ("macs", "mac"),
];

/// Statements of a `case` block that only prepare a shared value parser.
const SETUP_VARIABLES: &[&str] = &[
    "intptr",
    "charptr",
    "cpptr",
    "uintptr",
    "max_entries",
    "ca_only",
    "multistate_ptr",
];

/// How the library reads and stores the value of an option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueKind {
    /// A boolean.
    Flag,
    /// One of the keys of a `multistate_*` table.
    Multistate(String),
    /// An OpenSSH time, or `none`.
    Time,
    /// An unsigned number.
    Int,
    /// A port number.
    Port,
    /// A string.
    Text,
    /// The rest of the line.
    Command,
    /// A list of strings, written one after the other.
    List,
    /// A space-separated list with option-specific validation.
    CheckedList {
        parse: &'static str,
        sample: &'static str,
    },
    /// A list of strings in one comma-separated argument.
    CommaList,
    /// A list of strings collected from every matching `Host` block.
    AppendList,
    /// A list of paths collected from every matching `Host` block.
    Paths,
    /// An algorithm list that supports `+`, `-`, and `^`.
    Algorithms,
    /// A hand-written type.
    Custom {
        ty: String,
        parse: String,
        sample: String,
    },
    /// A hand-written type collected from every matching `Host` block.
    Repeat {
        ty: String,
        parse: String,
        sample: String,
    },
    /// Handled by the parser itself, or never parsed into a field.
    Structural,
}

fn custom(ty: &str, parse: &str, sample: &str) -> ValueKind {
    ValueKind::Custom {
        ty: ty.to_string(),
        parse: parse.to_string(),
        sample: sample.to_string(),
    }
}

fn repeat(ty: &str, parse: &str, sample: &str) -> ValueKind {
    ValueKind::Repeat {
        ty: ty.to_string(),
        parse: parse.to_string(),
        sample: sample.to_string(),
    }
}

/// Opcodes whose readconf.c case has its own code, with the kind the library uses for them.
fn bespoke_kinds() -> Vec<(&'static str, ValueKind)> {
    use ValueKind::*;
    vec![
        (
            "oAddKeysToAgent",
            custom("AddKeysToAgent", "parse_add_keys_to_agent", "confirm 5m"),
        ),
        (
            "oCanonicalDomains",
            CheckedList {
                parse: "parse_canonical_domains",
                sample: "example.com",
            },
        ),
        (
            "oCanonicalizePermittedCNAMEs",
            CheckedList {
                parse: "parse_permitted_cnames",
                sample: "*.example.com:*.example.net",
            },
        ),
        ("oCertificateFile", Paths),
        (
            "oChannelTimeout",
            CheckedList {
                parse: "parse_channel_timeouts",
                sample: "session=5m",
            },
        ),
        ("oCiphers", Algorithms),
        (
            "oControlPersist",
            custom("ControlPersist", "parse_control_persist", "10m"),
        ),
        (
            "oDynamicForward",
            repeat("ForwardListen", "parse_dynamic_forward", "1080"),
        ),
        (
            "oEscapeChar",
            custom("EscapeChar", "parse_escape_char", "^A"),
        ),
        (
            "oFingerprintHash",
            custom("FingerprintHash", "parse_fingerprint_hash", "sha256"),
        ),
        (
            "oForwardAgent",
            custom("ForwardAgent", "parse_forward_agent", "$SSH_AUTH_SOCK"),
        ),
        ("oHost", Structural),
        ("oIPQoS", custom("IpQos", "parse_ip_qos", "af21 cs1")),
        ("oIdentityAgent", Text),
        ("oIdentityFile", Paths),
        ("oInclude", Structural),
        ("oKexAlgorithms", Algorithms),
        (
            "oLocalForward",
            repeat("LocalForward", "parse_local_forward", "8080 localhost:80"),
        ),
        (
            "oLogFacility",
            custom("LogFacility", "parse_log_facility", "LOCAL3"),
        ),
        ("oLogLevel", custom("LogLevel", "parse_log_level", "DEBUG2")),
        ("oLogVerbose", List),
        ("oMacs", Algorithms),
        (
            "oObscureKeystrokeTiming",
            custom(
                "ObscureKeystrokeTiming",
                "parse_obscure_keystroke_timing",
                "interval:80",
            ),
        ),
        (
            "oPermitRemoteOpen",
            CheckedList {
                parse: "parse_permit_remote_open",
                sample: "localhost:22",
            },
        ),
        ("oPort", Port),
        ("oProxyJump", CommaList),
        ("oRefuseConnection", Text),
        (
            "oRekeyLimit",
            custom("RekeyLimit", "parse_rekey_limit", "1G 1h"),
        ),
        (
            "oRemoteForward",
            repeat("RemoteForward", "parse_remote_forward", "8080 localhost:80"),
        ),
        ("oRevokedHostKeys", List),
        ("oSendEnv", AppendList),
        (
            "oSetEnv",
            custom("SetEnv", "parse_set_env", "FOO=bar BAZ=qux"),
        ),
        (
            "oStreamLocalBindMask",
            custom(
                "StreamLocalBindMask",
                "parse_stream_local_bind_mask",
                "0177",
            ),
        ),
        (
            "oTunnelDevice",
            custom("TunnelDevice", "parse_tunnel_device", "0:any"),
        ),
        ("oVersionAddendum", Command),
    ]
}

/// Inferred opcodes whose library type is narrower than readconf.c's parser.
fn refined_kinds() -> Vec<(&'static str, ValueKind)> {
    // OpenSSH stores IgnoreUnknown as one string and splits it on commas later
    vec![("oIgnoreUnknown", ValueKind::CommaList)]
}

/// A `multistate_*` table of `readconf.c`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Multistate {
    /// Table name, such as `multistate_strict_hostkey`.
    pub table: String,
    /// `(key, value constant)` entries, in order.
    pub entries: Vec<(String, String)>,
}

/// How OpenSSH treats a keyword.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeywordKind {
    /// The keyword has its own opcode.
    Active,
    /// The keyword shares the opcode of `canonical`, the first keyword that used it.
    Alias { canonical: String },
    /// OpenSSH accepts the keyword with a deprecation warning.
    Deprecated,
    /// The keyword is not supported by this OpenSSH build.
    Unsupported,
    /// OpenSSH silently ignores the keyword.
    Ignored,
}

/// A keyword of the `keywords[]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyword {
    /// Lower-case keyword, as written in `readconf.c`.
    pub name: String,
    /// Opcode without its leading `o`, which names the `Field` variant.
    pub variant: String,
    pub kind: KeywordKind,
    /// The keyword only exists on macOS.
    pub macos_only: bool,
    /// How the value is read and stored. An alias has the kind of its canonical keyword.
    pub value: ValueKind,
    /// The keyword as `ssh_config(5)` writes it.
    pub display: String,
}

/// Parse the `keywords[]` table of `readconf.c`.
///
/// `kinds` and `casing` come from [`parse_value_kinds`] and [`parse_man_casing`].
/// Fails when the table or its entries are missing, so a changed layout never
/// generates an empty field list, and when a table of this file is stale.
pub fn parse_keywords(
    readconf: &str,
    kinds: &HashMap<String, ValueKind>,
    casing: &HashMap<String, String>,
) -> anyhow::Result<Vec<Keyword>> {
    let mut in_table = false;
    let mut table_closed = false;
    let mut seen = HashSet::new();
    let mut first_use: HashMap<String, String> = HashMap::new();
    let mut keywords = Vec::new();

    for line in readconf.lines() {
        let line = line.trim();

        if !in_table {
            in_table = line.contains("keywords[] = {");
            continue;
        }
        let line = if let Some((code, comment)) = line.split_once("/*") {
            if !comment
                .strip_suffix("*/")
                .is_some_and(|body| !body.contains("*/"))
            {
                anyhow::bail!("unrecognized comment in keywords[]: {line}");
            }
            code.trim_end()
        } else {
            line
        };
        if line == "};" {
            table_closed = true;
            break;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // OpenSSH terminates the table with a null keyword.
        if line
            .split_ascii_whitespace()
            .collect::<String>()
            .trim_end_matches(',')
            == "{NULL,oBadOption}"
        {
            continue;
        }
        let (name, opcode) = parse_entry(line)
            .ok_or_else(|| anyhow::anyhow!("unrecognized keywords[] initializer: {line}"))?;
        // a keyword can be listed twice behind `#if`: the first branch is the enabled one
        if EXCLUDED_KEYWORDS.contains(&name) || !seen.insert(name.to_string()) {
            continue;
        }

        let kind = match opcode {
            "oIgnore" => KeywordKind::Ignored,
            "oDeprecated" => KeywordKind::Deprecated,
            "oUnsupported" => KeywordKind::Unsupported,
            _ => match first_use.get(opcode) {
                Some(canonical) => KeywordKind::Alias {
                    canonical: canonical.clone(),
                },
                None => {
                    first_use.insert(opcode.to_string(), name.to_string());
                    KeywordKind::Active
                }
            },
        };
        let value = match kind {
            KeywordKind::Active | KeywordKind::Alias { .. } => {
                kinds.get(opcode).cloned().ok_or_else(|| {
                    anyhow::anyhow!(
                        "opcode `{opcode}` of keyword `{name}` is neither inferred from readconf.c nor in `bespoke_kinds()`"
                    )
                })?
            }
            _ => ValueKind::Structural,
        };
        let display = casing.get(name).cloned();
        if kind == KeywordKind::Active && display.is_none() {
            anyhow::bail!("keyword `{name}` has no `.It Cm` entry in ssh_config.5");
        }
        keywords.push(keyword(
            name,
            opcode,
            kind,
            false,
            value,
            display.unwrap_or_else(|| name.to_string()),
        )?);
    }

    if !in_table {
        anyhow::bail!("`keywords[]` table not found in readconf.c");
    }

    if !table_closed || keywords.is_empty() {
        anyhow::bail!("empty or unterminated `keywords[]` table in readconf.c");
    }
    for (name, opcode, value, display) in apple_keywords() {
        if seen.insert(name.to_string()) {
            keywords.push(keyword(
                name,
                opcode,
                KeywordKind::Active,
                true,
                value,
                display.to_string(),
            )?);
        }
    }

    validate(&keywords)?;

    Ok(keywords)
}

/// Fail when one of the tables of this file does not match the keywords.
fn validate(keywords: &[Keyword]) -> anyhow::Result<()> {
    let active: Vec<&Keyword> = keywords
        .iter()
        .filter(|keyword| keyword.kind == KeywordKind::Active)
        .collect();
    let used = |opcode: &str| {
        active
            .iter()
            .any(|keyword| format!("o{variant}", variant = keyword.variant) == opcode)
    };

    for (opcode, _) in bespoke_kinds() {
        if !used(opcode) {
            anyhow::bail!("`bespoke_kinds()` entry `{opcode}` is used by no keyword");
        }
    }
    for (opcode, _) in refined_kinds() {
        if !used(opcode) {
            anyhow::bail!("`refined_kinds()` entry `{opcode}` is used by no keyword");
        }
    }
    for (opcode, _) in ALGORITHM_DEFAULTS {
        if !used(opcode) {
            anyhow::bail!("`ALGORITHM_DEFAULTS` entry `{opcode}` is used by no keyword");
        }
    }

    let mut names = HashSet::new();
    for keyword in active
        .iter()
        .filter(|keyword| keyword.value != ValueKind::Structural)
    {
        match &keyword.value {
            ValueKind::Algorithms => {
                algorithm_default(&keyword.variant)?;
            }
            ValueKind::Multistate(table) => {
                multistate_type(table)?;
            }
            _ => {}
        }
        let field = field_name(keyword);
        if !names.insert(field.clone()) {
            anyhow::bail!("two keywords produce the field `{field}`");
        }
    }

    Ok(())
}

/// The `DefaultAlgorithms` field that the algorithm option with this variant starts from.
pub fn algorithm_default(variant: &str) -> anyhow::Result<&'static str> {
    ALGORITHM_DEFAULTS
        .iter()
        .find(|(opcode, _)| opcode.strip_prefix('o') == Some(variant))
        .map(|(_, field)| *field)
        .ok_or_else(|| anyhow::anyhow!("`ALGORITHM_DEFAULTS` has no entry for `o{variant}`"))
}

/// The Rust type name of a `multistate_*` table.
pub fn multistate_type(table: &str) -> anyhow::Result<&'static str> {
    MULTISTATE_TYPES
        .iter()
        .find(|(name, _)| *name == table)
        .map(|(_, ty)| *ty)
        .ok_or_else(|| anyhow::anyhow!("`MULTISTATE_TYPES` has no entry for `{table}`"))
}

/// The name of the `HostParams` field of an active keyword.
///
/// The snake case of the keyword as `ssh_config(5)` writes it, unless `FIELD_NAME_OVERRIDES` says otherwise.
pub fn field_name(keyword: &Keyword) -> String {
    if let Some((_, field)) = FIELD_NAME_OVERRIDES
        .iter()
        .find(|(name, _)| *name == keyword.name)
    {
        return field.to_string();
    }
    let chars: Vec<char> = keyword.display.chars().collect();
    let mut field = String::new();
    for (index, c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() && index > 0 {
            let prev = chars[index - 1];
            let next_is_lower = chars.get(index + 1).is_some_and(char::is_ascii_lowercase);
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower)
            {
                field.push('_');
            }
        }
        field.push(c.to_ascii_lowercase());
    }
    field
}

/// A value the parser accepts for an option of this kind.
pub fn sample(value: &ValueKind, multistates: &[Multistate]) -> Option<String> {
    Some(match value {
        ValueKind::Flag => "yes".to_string(),
        ValueKind::Multistate(table) => multistates
            .iter()
            .find(|multistate| &multistate.table == table)?
            .entries
            .first()?
            .0
            .clone(),
        ValueKind::Time => "5m".to_string(),
        ValueKind::Int => "3".to_string(),
        ValueKind::Port => "2222".to_string(),
        ValueKind::Text => "value".to_string(),
        ValueKind::Command => "ssh -W %h:%p bastion".to_string(),
        ValueKind::List => "first second".to_string(),
        ValueKind::CheckedList { sample, .. } => sample.to_string(),
        ValueKind::CommaList => "first,second".to_string(),
        ValueKind::AppendList => "FIRST SECOND".to_string(),
        ValueKind::Paths => "/tmp/first".to_string(),
        ValueKind::Algorithms => "ssh-ed25519".to_string(),
        ValueKind::Custom { sample, .. } | ValueKind::Repeat { sample, .. } => sample.clone(),
        ValueKind::Structural => return None,
    })
}

/// Parse every `multistate_*` table of `readconf.c`.
pub fn parse_multistates(readconf: &str) -> anyhow::Result<Vec<Multistate>> {
    let mut multistates = Vec::new();
    let mut current: Option<Multistate> = None;

    for line in readconf.lines() {
        let line = line.trim();

        if let Some(multistate) = current.as_mut() {
            if line.starts_with("};") {
                multistates.extend(current.take());
            } else if let Some(entry) = line.strip_prefix("{ \"") {
                // `{ "key", VALUE },`
                let Some((key, rest)) = entry.split_once('"') else {
                    continue;
                };
                let Some((_, rest)) = rest.split_once(',') else {
                    continue;
                };
                let Some((value, _)) = rest.split_once('}') else {
                    continue;
                };
                multistate
                    .entries
                    .push((key.to_string(), value.trim().to_string()));
            }
        } else if let Some(rest) = line.strip_prefix("static const struct multistate multistate_")
            && let Some(name) = rest.strip_suffix("[] = {")
        {
            current = Some(Multistate {
                table: format!("multistate_{name}"),
                entries: Vec::new(),
            });
        }
    }

    if multistates.is_empty() {
        anyhow::bail!("no `multistate_*` table found in readconf.c");
    }

    Ok(multistates)
}

/// How the `switch` of `process_config_line_depth()` handles a block of `case` labels.
enum Handling {
    /// A shared value parser, which gives the kind.
    Shared(ValueKind),
    /// Code of its own.
    Own,
}

/// A group of `case` labels that share their code.
struct Block {
    opcodes: Vec<String>,
    handling: Option<Handling>,
    /// The table of the last `multistate_ptr = ...;`.
    table: Option<String>,
}

/// Infer the value kind of every opcode from the `switch` in `process_config_line_depth()`.
///
/// An opcode whose case has its own code takes its kind from `bespoke_kinds()`.
pub fn parse_value_kinds(
    readconf: &str,
    multistates: &[Multistate],
) -> anyhow::Result<HashMap<String, ValueKind>> {
    let mut blocks: Vec<Block> = Vec::new();
    let body = readconf
        .lines()
        .skip_while(|line| !line.starts_with("process_config_line_depth(Options"))
        .take_while(|line| line.trim_end() != "\tdefault:");

    for line in body {
        if let Some(rest) = line.strip_prefix("\tcase o") {
            let opcode = format!("o{}", rest.split(':').next().unwrap_or_default().trim());
            match blocks.last_mut() {
                Some(block) if block.handling.is_none() => block.opcodes.push(opcode),
                _ => blocks.push(Block {
                    opcodes: vec![opcode],
                    handling: None,
                    table: None,
                }),
            }
            continue;
        }
        let Some(block) = blocks.last_mut().filter(|block| block.handling.is_none()) else {
            continue;
        };
        let statement = line.trim();
        if statement.is_empty()
            || statement.starts_with("/*")
            || statement.starts_with('*')
            || statement.starts_with("//")
        {
            continue;
        }
        // `intptr = &options->port;` only prepares the shared parser
        if let Some((variable, value)) = statement.split_once('=')
            && SETUP_VARIABLES.contains(&variable.trim())
        {
            if variable.trim() == "multistate_ptr" {
                block.table = Some(value.trim().trim_end_matches(';').trim().to_string());
            }
            continue;
        }
        let label = match statement.strip_prefix("goto ") {
            Some(label) => label.trim_end_matches(';').trim(),
            None => statement.split(':').next().unwrap_or_default().trim(),
        };
        block.handling = Some(if label.starts_with("parse_") {
            Handling::Shared(shared_kind(label, block)?)
        } else {
            Handling::Own
        });
    }

    let bespoke = bespoke_kinds();
    let mut kinds = HashMap::new();
    for block in &blocks {
        for opcode in &block.opcodes {
            match &block.handling {
                Some(Handling::Shared(kind)) => {
                    if bespoke.iter().any(|(bespoke, _)| bespoke == opcode) {
                        anyhow::bail!(
                            "`bespoke_kinds()` entry `{opcode}` is inferred from readconf.c now"
                        );
                    }
                    kinds.entry(opcode.clone()).or_insert_with(|| kind.clone());
                }
                Some(Handling::Own) => {
                    if let Some((_, kind)) = bespoke.iter().find(|(bespoke, _)| bespoke == opcode) {
                        kinds.entry(opcode.clone()).or_insert_with(|| kind.clone());
                    }
                }
                None => {}
            }
        }
    }
    for (opcode, _) in &bespoke {
        if !kinds.contains_key(*opcode) {
            anyhow::bail!(
                "`bespoke_kinds()` entry `{opcode}` has no case with its own code in readconf.c"
            );
        }
    }
    for (opcode, kind) in refined_kinds() {
        let inferred =
            kinds.contains_key(opcode) && !bespoke.iter().any(|(bespoke, _)| *bespoke == opcode);
        if !inferred {
            anyhow::bail!("`refined_kinds()` entry `{opcode}` is not inferred from readconf.c");
        }
        kinds.insert(opcode.to_string(), kind);
    }

    // the multistate tables with two states are flags
    for kind in kinds.values_mut() {
        if let ValueKind::Multistate(table) = kind
            && is_flag_table(multistates, table)
        {
            *kind = ValueKind::Flag;
        }
    }

    Ok(kinds)
}

/// The kind of a shared value parser label.
fn shared_kind(label: &str, block: &Block) -> anyhow::Result<ValueKind> {
    Ok(match label {
        "parse_flag" => ValueKind::Flag,
        "parse_multistate" => ValueKind::Multistate(block.table.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "`{opcodes}` use `parse_multistate` without a `multistate_ptr`",
                opcodes = block.opcodes.join(", ")
            )
        })?),
        "parse_time" => ValueKind::Time,
        "parse_int" => ValueKind::Int,
        "parse_string" => ValueKind::Text,
        "parse_command" => ValueKind::Command,
        "parse_char_array" => ValueKind::List,
        "parse_pubkey_algos" => ValueKind::Algorithms,
        other => anyhow::bail!(
            "readconf.c has a new shared value parser `{other}` that the generator does not know"
        ),
    })
}

/// Whether the table has two states and says yes, no, true, or false: a boolean.
fn is_flag_table(multistates: &[Multistate], table: &str) -> bool {
    let Some(multistate) = multistates
        .iter()
        .find(|multistate| multistate.table == table)
    else {
        return false;
    };
    let values: HashSet<&str> = multistate
        .entries
        .iter()
        .map(|(_, value)| value.as_str())
        .collect();
    values.len() == 2
        && multistate
            .entries
            .iter()
            .all(|(key, _)| matches!(key.as_str(), "yes" | "no" | "true" | "false"))
}

/// Map the keywords of `ssh_config.5` (`.It Cm Keyword`) from lower case to their casing.
pub fn parse_man_casing(ssh_config_5: &str) -> HashMap<String, String> {
    ssh_config_5
        .lines()
        .filter_map(|line| line.strip_prefix(".It Cm "))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(|word| (word.to_lowercase(), word.to_string()))
        .collect()
}

fn keyword(
    name: &str,
    opcode: &str,
    kind: KeywordKind,
    macos_only: bool,
    value: ValueKind,
    display: String,
) -> anyhow::Result<Keyword> {
    let variant = opcode
        .strip_prefix('o')
        .ok_or_else(|| anyhow::anyhow!("unexpected opcode `{opcode}` for keyword `{name}`"))?;

    Ok(Keyword {
        name: name.to_string(),
        variant: variant.to_string(),
        kind,
        macos_only,
        value,
        display,
    })
}
