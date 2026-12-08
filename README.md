# ssh2-config

[![license-mit](https://img.shields.io/crates/l/ssh2-config.svg?logo=rust)](https://opensource.org/licenses/MIT)
[![repo-stars](https://img.shields.io/github/stars/veeso/ssh2-config?style=flat)](https://github.com/veeso/ssh2-config/stargazers)
[![downloads](https://img.shields.io/crates/d/ssh2-config.svg?logo=rust)](https://crates.io/crates/ssh2-config)
[![latest-version](https://img.shields.io/crates/v/ssh2-config.svg?logo=rust)](https://crates.io/crates/ssh2-config)
[![conventional-commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-%23FE5196?logo=conventionalcommits&logoColor=white)](https://conventionalcommits.org)

[![ci](https://github.com/veeso/ssh2-config/actions/workflows/ci.yml/badge.svg)](https://github.com/veeso/ssh2-config/actions/workflows/ci.yml)
[![coveralls](https://coveralls.io/repos/github/veeso/ssh2-config/badge.svg)](https://coveralls.io/github/veeso/ssh2-config)
[![docs](https://docs.rs/ssh2-config/badge.svg)](https://docs.rs/ssh2-config)

---

- [ssh2-config](#ssh2-config)
  - [About ssh2-config](#about-ssh2-config)
    - [Exposed attributes](#exposed-attributes)
    - [Match blocks](#match-blocks)
    - [Missing features](#missing-features)
  - [Get started](#get-started)
    - [Options OpenSSH ignores](#options-openssh-ignores)
  - [How host parameters are resolved](#how-host-parameters-are-resolved)
    - [Resolvers examples](#resolvers-examples)
  - [Configuring default algorithms](#configuring-default-algorithms)
    - [Examples](#examples)
  - [Support the developer ☕](#support-the-developer-)
  - [Contributing and issues 🤝🏻](#contributing-and-issues-)
  - [Changelog ⏳](#changelog-)
  - [License 📃](#license-)

---

## About ssh2-config

ssh2-config a library which provides a parser for the SSH configuration file, to be used in pair with
the [ssh2](https://github.com/alexcrichton/ssh2-rs) crate.

This library provides a method to parse the configuration file and returns the configuration parsed into a structure.
The `SshConfig` structure provides all the attributes which **can** be used to configure the **ssh2 Session** and to
resolve
the host, port and username.

Once the configuration has been parsed you can use the `query(&str)` method to query configuration for a certain host,
based on the configured patterns.

### Exposed attributes

`HostParams` has typed fields for supported host settings, including `host_name`, `forward_x11`,
`strict_host_key_checking`, and `local_forward`. The generator derives the fields from the tracked OpenSSH release's
`readconf.c`. Deprecated, ignored, and unsupported keywords retain their arguments in `unsupported_fields`.
`Host`, `Match`, and `Include` control parsing. Strict parsing rejects unknown keywords by default.

Applications can use these settings when configuring an SSH connection.

- **AddKeysToAgent**: you can use this attribute add keys to the SSH agent
- **BindAddress**: you can use this attribute to bind the socket to a certain address
- **BindInterface**: you can use this attribute to bind the socket to a certain network interface
- **CASignatureAlgorithms**: you can use this attribute to handle CA certificates
- **CertificateFile**: you can use this attribute to parse the certificate files in case is necessary
- **Ciphers**: you can use this attribute to set preferred methods with the session method
  `session.method_pref(MethodType::CryptCs, ...)` and `session.method_pref(MethodType::CryptSc, ...)`
- **Compression**: you can use this attribute to set whether compression is enabled with `session.set_compress(value)`
- **ConnectionAttempts**: you can use this attribute to cycle over connect in order to retry
- **ConnectTimeout**: you can use this attribute to set the connection timeout for the socket
- **ForwardAgent**: you can use this attribute to forward your agent to the remote server
- **HostName**: you can use this attribute to get the real name of the host to connect to
- **IdentityFile**: you can use this attribute to set the keys to try when connecting to remote host.
- **KexAlgorithms**: you can use this attribute to configure Key exchange methods with
  `session.method_pref(MethodType::Kex, algos.to_string().as_str())`
- **MACs**: you can use this attribute to configure the MAC algos with
  `session.method_pref(MethodType::MacCs, algos..to_string().as_str())` and
  `session.method_pref(MethodType::MacSc, algos..to_string().as_str())`
- **Port**: you can use this attribute to resolve the port to connect to
- **ProxyJump**: you can use this attribute to specify hosts to jump via
- **PubkeyAuthentication**: you can use this attribute to set whether to use the pubkey authentication
- **RemoteForward**: exposes every remote listener and optional destination as typed port, host-and-port, or Unix
  socket variants. Repeated directives are preserved in configuration order.
- **ServerAliveInterval**: you can use this method to implement keep alive message interval
- **TcpKeepAlive**: you can use this method to tell whether to send keep alive message
- **UseKeychain**: (macos only) used to tell whether to use keychain to decrypt ssh keys
- **User**: you can use this method to resolve the user to use to log in as

All three forwarding fields preserve repeated directives in configuration order.

- `remote_forward` stores a remote listener and an optional local destination. Omitting the destination enables SOCKS
  proxy mode.
- `local_forward` stores a local listener and a required remote destination.
- `dynamic_forward` stores only the local SOCKS listener.

Options with a fixed set of values are enums, such as `StrictHostKeyChecking` and `TcpKeepAlive`. Options that OpenSSH
collects from every matching `Host` block, such as `IdentityFile` and `CertificateFile`, are appended.
`SendEnv` entries are processed in order. A pattern prefixed with `-` removes matching entries already collected.

### Match blocks

[`Match` blocks](https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Match) are parsed, queried and
serialized. A `Match` line starts a new block, like `Host`, and its settings apply only when all its criteria hold.
When the parsed configuration contains a `Match` block, serialization keeps the `Include` directives from the main
configuration file. To use the output on another machine, make the included files available at the referenced paths.

The criteria `all`, `host`, `originalhost`, `user`, `localuser`, `canonical` and `final` are evaluated the way OpenSSH
does. Pass the remote and local user with `SshConfig::query_with`; a `Match user` or `Match localuser` block never
applies when the user it checks is unknown.

```rust
use ssh2_config::{HostQuery, ParseRule, SshConfig};

let mut reader = "Match host *.example.com user deploy\n    Port 2222\n".as_bytes();
let config = SshConfig::default()
    .parse(&mut reader, ParseRule::STRICT)
    .expect("Failed to parse configuration");

let query = HostQuery::new("www.example.com").user("deploy");
assert_eq!(config.query_with(&query).port, Some(2222));
assert_eq!(config.query("www.example.com").port, None);
```

The criteria `exec`, `localnetwork`, `tagged`, `command`, `version` and `sessiontype` need the system or a later
stage, so the caller decides them with a hook set by `SshConfig::match_hook`. The hook answers `Some(true)`,
`Some(false)` or `None`. Without a hook, or when it answers `None`, the block never applies, negated or not. The
library never runs the command of `Match exec`.

```rust
use ssh2_config::{MatchCriterion, ParseRule, SshConfig};

let mut reader = "Match exec \"test -f /etc/office\"\n    Port 2222\n".as_bytes();
let config = SshConfig::default()
    .match_hook(|context| match context.criterion {
        MatchCriterion::Exec(command) => Some(command == "test -f /etc/office"),
        _ => None,
    })
    .parse(&mut reader, ParseRule::STRICT)
    .expect("Failed to parse configuration");

assert_eq!(config.query("any").port, Some(2222));
```

Hostname canonicalization is not performed: a final pass runs only when the configuration contains `Match final`.

### Missing features

- [Tokens](http://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#TOKENS)

---

## Get started

First of all, add ssh2-config to your dependencies

```toml
[dependencies]
ssh2-config = "0.10"
```

then parse the configuration

```rust
use std::fs::File;
use std::io::BufReader;

use ssh2_config::{ParseRule, SshConfig};

fn main() {
    let mut reader =
        BufReader::new(File::open(config_path).expect("Could not open configuration file"));
    let config = SshConfig::default()
        .parse(&mut reader, ParseRule::STRICT)
        .expect("Failed to parse configuration");

    // Query attributes for a certain host
    let params = config.query("192.168.1.2");
}
```

then you can use the parsed parameters to configure the session:

```rust
use ssh2::Session;
use ssh2_config::{HostParams, TcpKeepAlive};

fn configure_session(session: &mut Session, params: &HostParams) {
    if let Some(compress) = params.compression {
        session.set_compress(compress);
    }
    if matches!(
        params.tcp_keep_alive,
        Some(TcpKeepAlive::Yes | TcpKeepAlive::All)
    ) && params.server_alive_interval.is_some()
    {
        let interval = params.server_alive_interval.unwrap().as_secs() as u32;
        session.set_keepalive(true, interval);
    }
    // KEX
    if let Err(err) = session.method_pref(
        MethodType::Kex,
        params.kex_algorithms.algorithms().join(",").as_str(),
    ) {
        panic!("Could not set KEX algorithms: {}", err);
    }

    // host key
    if let Err(err) = session.method_pref(
        MethodType::HostKey,
        params.host_key_algorithms.algorithms().join(",").as_str(),
    ) {
        panic!("Could not set host key algorithms: {}", err);
    }

    // ciphers
    if let Err(err) = session.method_pref(
        MethodType::CryptCs,
        params.ciphers.algorithms().join(",").as_str(),
    ) {
        panic!("Could not set crypt algorithms (client-server): {}", err);
    }
    if let Err(err) = session.method_pref(
        MethodType::CryptSc,
        params.ciphers.algorithms().join(",").as_str(),
    ) {
        panic!("Could not set crypt algorithms (server-client): {}", err);
    }

    // mac
    if let Err(err) = session.method_pref(
        MethodType::MacCs,
        params.mac.algorithms().join(",").as_str(),
    ) {
        panic!("Could not set MAC algorithms (client-server): {}", err);
    }
    if let Err(err) = session.method_pref(
        MethodType::MacSc,
        params.mac.algorithms().join(",").as_str(),
    ) {
        panic!("Could not set MAC algorithms (server-client): {}", err);
    }
}

fn auth_with_rsakey(
    session: &mut Session,
    params: &HostParams,
    username: &str,
    password: Option<&str>,
) {
    for identity_file in params.identity_file.unwrap_or_default().iter() {
        if let Ok(_) = session.userauth_pubkey_file(username, None, identity_file, password) {
            break;
        }
    }
}
```

### Options OpenSSH ignores

OpenSSH accepts some keywords and ignores them, such as the deprecated ones. ssh2-config parses them too, and keeps
their arguments in the `unsupported_fields` field of `HostParams`, so they never fail parsing:

```rust
use std::fs::File;
use std::io::BufReader;

use ssh2_config::{ParseRule, SshConfig};

fn main() {
    let mut reader =
        BufReader::new(File::open(config_path).expect("Could not open configuration file"));
    let config = SshConfig::default()
        .parse(&mut reader, ParseRule::STRICT)
        .expect("Failed to parse configuration");

    // Query attributes for a certain host
    let params = config.query("192.168.1.2");
    let cipher = params.unsupported_fields.get("cipher");
}
```

---

## How host parameters are resolved

This topic has been debated a lot over the years, so finally since 0.5 this has been fixed to follow the official ssh
configuration file rules, as described in the
MAN <https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#DESCRIPTION>.

> Unless noted otherwise, for each parameter, the first obtained value will be used. The configuration files contain
> sections separated by Host specifications, and that section is only applied for hosts that match one of the patterns
> given in the specification. The matched host name is usually the one given on the command line (see the
> CanonicalizeHostname option for exceptions).
>
> Since the first obtained value for each parameter is used, more host-specific declarations should be given near the
> beginning of the file, and general defaults at the end.

This means that:

1. The first obtained value parsing the configuration top-down will be used
2. Host specific rules ARE not overriding default ones if they are not the first obtained value
3. If you want to achieve default values to be less specific than host specific ones, you should put the default values
   at the end of the configuration file using `Host *`.
4. Algorithms, so `KexAlgorithms`, `Ciphers`, `MACs` and `HostKeyAlgorithms` use a different resolvers which supports
   appending, excluding and heading insertions, as described in the man page at
   ciphers: <https://man.openbsd.org/OpenBSD-current/man5/ssh_config.5#Ciphers>. They are in case appended to default
   algorithms, which are either fetched from the openssh source code or set with a constructor.
   See [configuring default algorithms](#configuring-default-algorithms) for more information.

### Resolvers examples

```ssh
Compression yes

Host 192.168.1.1
    Compression no
```

If we get rules for `192.168.1.1`, compression will be `yes`, because it's the first obtained value.

```ssh
Host 192.168.1.1
    Compression no

Host *
    Compression yes
```

If we get rules for `192.168.1.1`, compression will be `no`, because it's the first obtained value.

If we get rules for `172.168.1.1`, compression will be `yes`, because it's the first obtained value MATCHING the host
rule.

```ssh
Host 192.168.1.1
    Ciphers +c
```

If we get rules for `192.168.1.1`, ciphers will be `a,b,c`, because default is set to `a,b` and `+c` means append `c` to
the list.

---

## Configuring default algorithms

Run `just generate_openssh_sources` to refresh the default algorithms, recognised keywords, and typed host options from
the pinned OpenSSH release. Run `just check_openssh_sources` to verify the generated files.

When you invoke `SshConfig::default`, the default algorithms are set from OpenSSH source code, which can be found
here: <https://docs.rs/ssh2_config/latest/ssh2_config/fn.default_openssh_algorithms.html>.

If you want you can use a custom constructor `SshConfig::default().default_algorithms(prefs)` to set your own default
algorithms.

---

### Examples

You can view a working examples of an implementation of ssh2-config with ssh2 in the examples folder
at [client.rs](examples/client.rs).

You can run the example with

```sh
cargo run --example client -- <remote-host> [config-file-path]
```

---

## Support the developer ☕

If you like ssh2-config and you're grateful for the work I've done, please consider a little donation 🥳

You can make a donation with one of these platforms:

[![ko-fi](https://img.shields.io/badge/Ko--fi-F16061?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/veeso)
[![PayPal](https://img.shields.io/badge/PayPal-00457C?style=for-the-badge&logo=paypal&logoColor=white)](https://www.paypal.me/chrisintin)

---

## Contributing and issues 🤝🏻

Contributions, bug reports, new features and questions are welcome! 😉
If you have any question or concern, or you want to suggest a new feature, or you want just want to improve ssh2-config,
feel free to open an issue or a PR.

Please follow [our contributing guidelines](CONTRIBUTING.md)

---

## Changelog ⏳

View ssh2-config's changelog [HERE](CHANGELOG.md)

---

## License 📃

ssh2-config is licensed under the MIT license.

You can read the entire license [HERE](LICENSE)
