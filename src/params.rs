//! # params
//!
//! Ssh config params for host rule

mod algos;
mod forward;
mod host_params;
mod values;

pub use self::algos::Algorithms;
pub(crate) use self::algos::AlgorithmsRule;
pub use self::forward::{ForwardDestination, ForwardListen, LocalForward, RemoteForward};
pub use self::host_params::*;
pub use self::values::{
    AddKeysToAgent, ControlPersist, EscapeChar, FingerprintHash, ForwardAgent, IpQos, LogFacility,
    LogLevel, ObscureKeystrokeTiming, RekeyLimit, SetEnv, StreamLocalBindMask, TunnelDevice,
    TunnelId,
};

/// Quote an argument when the tokenizer could split, change, or discard it.
pub(crate) fn quote(text: &str) -> String {
    if text.is_empty()
        || text.starts_with('=')
        || text.contains(char::is_whitespace)
        || text.contains(['"', '#', '\\'])
    {
        format!(
            "\"{text}\"",
            text = text.replace('\\', "\\\\").replace('"', "\\\"")
        )
    } else {
        text.to_string()
    }
}

impl HostParams {
    pub(crate) fn apply_send_env(&mut self, entries: &[String]) {
        for entry in entries {
            if let Some(pattern) = entry.strip_prefix('-') {
                let pattern = wildmatch::WildMatch::new(pattern);
                self.send_env.retain(|name| !pattern.matches(name));
            } else {
                self.send_env.push(entry.clone());
            }
        }
    }

    /// Return whether a certain `param` is in the ignored list
    pub(crate) fn ignored(&self, param: &str) -> bool {
        self.ignore_unknown
            .as_ref()
            .map(|x| x.iter().any(|x| x.as_str() == param))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {

    use std::path::PathBuf;
    use std::str::FromStr;
    use std::time::Duration;

    use pretty_assertions::assert_eq;

    use super::*;
    use crate::DefaultAlgorithms;
    use crate::params::algos::AlgorithmsRule;

    #[test]
    fn should_model_remote_forward_endpoints() {
        let port = RemoteForward::new(ForwardListen::Port(8080), None);
        assert_eq!(port.to_string(), "8080");

        let host = RemoteForward::new(
            ForwardListen::Host {
                host: "localhost".to_string(),
                port: 8080,
            },
            Some(ForwardDestination::Host {
                host: "127.0.0.1".to_string(),
                port: 80,
            }),
        );
        assert_eq!(host.to_string(), "localhost:8080 127.0.0.1:80");

        let socket = RemoteForward::new(
            ForwardListen::UnixSocket(PathBuf::from("/tmp/remote socket")),
            Some(ForwardDestination::UnixSocket(PathBuf::from(
                "/tmp/local.sock",
            ))),
        );
        assert_eq!(socket.to_string(), "\"/tmp/remote socket\" /tmp/local.sock");

        let ipv6 = RemoteForward::new(
            ForwardListen::Host {
                host: "::1".to_string(),
                port: 8080,
            },
            None,
        );
        assert_eq!(ipv6.to_string(), "[::1]:8080");
    }

    #[test]
    fn should_initialize_params() {
        let params = HostParams::new(&DefaultAlgorithms::default());
        assert!(params.add_keys_to_agent.is_none());
        assert!(params.bind_address.is_none());
        assert!(params.bind_interface.is_none());
        assert_eq!(
            params.ca_signature_algorithms.algorithms(),
            DefaultAlgorithms::default().ca_signature_algorithms
        );
        assert!(params.certificate_file.is_none());
        assert_eq!(
            params.ciphers.algorithms(),
            DefaultAlgorithms::default().ciphers
        );
        assert!(params.compression.is_none());
        assert!(params.connection_attempts.is_none());
        assert!(params.connect_timeout.is_none());
        assert!(params.forward_agent.is_none());
        assert_eq!(
            params.host_key_algorithms.algorithms(),
            DefaultAlgorithms::default().host_key_algorithms
        );
        assert!(params.host_name.is_none());
        assert!(params.identity_file.is_none());
        assert!(params.ignore_unknown.is_none());
        assert_eq!(
            params.kex_algorithms.algorithms(),
            DefaultAlgorithms::default().kex_algorithms
        );
        assert_eq!(params.mac.algorithms(), DefaultAlgorithms::default().mac);
        assert!(params.port.is_none());
        assert!(params.proxy_jump.is_none());
        assert_eq!(
            params.pubkey_accepted_algorithms.algorithms(),
            DefaultAlgorithms::default().pubkey_accepted_algorithms
        );
        assert!(params.pubkey_authentication.is_none());
        assert!(params.remote_forward.is_empty());
        assert!(params.server_alive_interval.is_none());
        #[cfg(target_os = "macos")]
        assert!(params.use_keychain.is_none());
        assert!(params.tcp_keep_alive.is_none());
    }

    #[test]
    fn test_should_overwrite_if_none() {
        let mut params = HostParams::new(&DefaultAlgorithms::default());
        params.bind_address = Some(String::from("pippo"));

        let mut b = HostParams::new(&DefaultAlgorithms::default());
        b.bind_address = Some(String::from("pluto"));
        b.bind_interface = Some(String::from("tun0"));
        b.ciphers
            .apply(AlgorithmsRule::from_str("c,d").expect("parse error"));

        params.overwrite_if_none(&b);
        assert_eq!(params.bind_address.unwrap(), "pippo");
        assert_eq!(params.bind_interface.unwrap(), "tun0");

        // algos
        assert_eq!(
            params.ciphers.algorithms(),
            vec!["c".to_string(), "d".to_string()]
        );
    }

    #[test]
    fn test_ignored_returns_false_when_none() {
        let params = HostParams::new(&DefaultAlgorithms::default());
        assert!(!params.ignored("SomeParam"));
    }

    #[test]
    fn test_ignored_returns_false_when_not_in_list() {
        let mut params = HostParams::new(&DefaultAlgorithms::default());
        params.ignore_unknown = Some(vec!["Param1".to_string(), "Param2".to_string()]);
        assert!(!params.ignored("OtherParam"));
    }

    #[test]
    fn test_ignored_returns_true_when_in_list() {
        let mut params = HostParams::new(&DefaultAlgorithms::default());
        params.ignore_unknown = Some(vec!["Param1".to_string(), "Param2".to_string()]);
        assert!(params.ignored("Param1"));
        assert!(params.ignored("Param2"));
    }

    #[test]
    fn test_overwrite_if_none_all_fields() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());

        let mut b = HostParams::new(&DefaultAlgorithms::empty());
        b.add_keys_to_agent = Some(AddKeysToAgent::Yes { lifetime: None });
        b.bind_address = Some(String::from("addr"));
        b.bind_interface = Some(String::from("iface"));
        b.certificate_file = Some(vec![std::path::PathBuf::from("/cert")]);
        b.compression = Some(true);
        b.connection_attempts = Some(5);
        b.connect_timeout = Some(Duration::from_secs(30));
        b.forward_agent = Some(ForwardAgent::Yes);
        b.forward_x11 = Some(true);
        b.host_name = Some(String::from("host"));
        b.identity_file = Some(vec![std::path::PathBuf::from("/id")]);
        b.ignore_unknown = Some(vec!["field".to_string()]);
        b.port = Some(22);
        b.proxy_jump = Some(vec!["proxy".to_string()]);
        b.pubkey_authentication = Some(PubkeyAuthentication::No);
        b.remote_forward = vec![RemoteForward::new(ForwardListen::Port(8080), None)];
        b.send_env = vec!["B".to_string()];
        b.server_alive_interval = Some(Duration::from_secs(60));
        b.tcp_keep_alive = Some(TcpKeepAlive::No);
        #[cfg(target_os = "macos")]
        {
            b.use_keychain = Some(true);
        }
        b.user = Some(String::from("user"));
        b.ignored_fields
            .insert("custom".to_string(), vec!["value".to_string()]);
        b.unsupported_fields
            .insert("unsupported".to_string(), vec!["val".to_string()]);

        params.send_env = vec!["A".to_string()];
        params.overwrite_if_none(&b);

        assert_eq!(
            params.add_keys_to_agent,
            Some(AddKeysToAgent::Yes { lifetime: None })
        );
        assert_eq!(params.bind_address, Some(String::from("addr")));
        assert_eq!(params.bind_interface, Some(String::from("iface")));
        assert_eq!(
            params.certificate_file,
            Some(vec![std::path::PathBuf::from("/cert")])
        );
        assert_eq!(params.compression, Some(true));
        assert_eq!(params.connection_attempts, Some(5));
        assert_eq!(params.connect_timeout, Some(Duration::from_secs(30)));
        assert_eq!(params.forward_agent, Some(ForwardAgent::Yes));
        assert_eq!(params.forward_x11, Some(true));
        assert_eq!(params.host_name, Some(String::from("host")));
        assert_eq!(
            params.identity_file,
            Some(vec![std::path::PathBuf::from("/id")])
        );
        assert_eq!(params.ignore_unknown, Some(vec!["field".to_string()]));
        assert_eq!(params.port, Some(22));
        assert_eq!(params.proxy_jump, Some(vec!["proxy".to_string()]));
        assert_eq!(params.pubkey_authentication, Some(PubkeyAuthentication::No));
        assert_eq!(
            params.remote_forward,
            vec![RemoteForward::new(ForwardListen::Port(8080), None,)]
        );
        assert_eq!(params.server_alive_interval, Some(Duration::from_secs(60)));
        assert_eq!(params.tcp_keep_alive, Some(TcpKeepAlive::No));
        assert_eq!(params.send_env, vec!["A".to_string(), "B".to_string()]);
        #[cfg(target_os = "macos")]
        assert_eq!(params.use_keychain, Some(true));
        assert_eq!(params.user, Some(String::from("user")));
        assert!(params.ignored_fields.contains_key("custom"));
        assert!(params.unsupported_fields.contains_key("unsupported"));
    }

    #[test]
    fn test_overwrite_if_none_does_not_overwrite_existing() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params.add_keys_to_agent = Some(AddKeysToAgent::No);
        params.bind_address = Some(String::from("original"));
        params.compression = Some(false);
        params.port = Some(2222);
        params.user = Some(String::from("original_user"));
        params
            .ignored_fields
            .insert("existing".to_string(), vec!["val1".to_string()]);
        params
            .unsupported_fields
            .insert("existing_unsup".to_string(), vec!["val1".to_string()]);

        let mut b = HostParams::new(&DefaultAlgorithms::empty());
        b.add_keys_to_agent = Some(AddKeysToAgent::Ask);
        b.bind_address = Some(String::from("new"));
        b.compression = Some(true);
        b.port = Some(22);
        b.user = Some(String::from("new_user"));
        b.ignored_fields
            .insert("existing".to_string(), vec!["val2".to_string()]);
        b.unsupported_fields
            .insert("existing_unsup".to_string(), vec!["val2".to_string()]);

        params.overwrite_if_none(&b);

        // Should keep original values
        assert_eq!(params.add_keys_to_agent, Some(AddKeysToAgent::No));
        assert_eq!(params.bind_address, Some(String::from("original")));
        assert_eq!(params.compression, Some(false));
        assert_eq!(params.port, Some(2222));
        assert_eq!(params.user, Some(String::from("original_user")));
        assert_eq!(
            params.ignored_fields.get("existing"),
            Some(&vec!["val1".to_string()])
        );
        assert_eq!(
            params.unsupported_fields.get("existing_unsup"),
            Some(&vec!["val1".to_string()])
        );
    }

    #[test]
    fn should_accumulate_remote_forwards_when_merging() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params.remote_forward = vec![RemoteForward::new(ForwardListen::Port(8080), None)];
        let mut other = HostParams::new(&DefaultAlgorithms::empty());
        other.remote_forward = vec![RemoteForward::new(
            ForwardListen::UnixSocket(PathBuf::from("/tmp/remote.sock")),
            None,
        )];

        params.overwrite_if_none(&other);

        assert_eq!(
            params.remote_forward,
            vec![
                RemoteForward::new(ForwardListen::Port(8080), None),
                RemoteForward::new(
                    ForwardListen::UnixSocket(PathBuf::from("/tmp/remote.sock")),
                    None,
                ),
            ]
        );
    }

    #[test]
    fn test_overwrite_if_none_algorithms_when_self_is_default() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());

        let mut b = HostParams::new(&DefaultAlgorithms::empty());
        b.ca_signature_algorithms
            .apply(AlgorithmsRule::from_str("ca-algo").expect("parse error"));
        b.host_key_algorithms
            .apply(AlgorithmsRule::from_str("hk-algo").expect("parse error"));
        b.kex_algorithms
            .apply(AlgorithmsRule::from_str("kex-algo").expect("parse error"));
        b.mac
            .apply(AlgorithmsRule::from_str("mac-algo").expect("parse error"));
        b.pubkey_accepted_algorithms
            .apply(AlgorithmsRule::from_str("pk-algo").expect("parse error"));

        params.overwrite_if_none(&b);

        assert_eq!(
            params.ca_signature_algorithms.algorithms(),
            &["ca-algo".to_string()]
        );
        assert_eq!(
            params.host_key_algorithms.algorithms(),
            &["hk-algo".to_string()]
        );
        assert_eq!(
            params.kex_algorithms.algorithms(),
            &["kex-algo".to_string()]
        );
        assert_eq!(params.mac.algorithms(), &["mac-algo".to_string()]);
        assert_eq!(
            params.pubkey_accepted_algorithms.algorithms(),
            &["pk-algo".to_string()]
        );
    }

    #[test]
    fn test_overwrite_if_none_algorithms_when_self_is_not_default() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params
            .ciphers
            .apply(AlgorithmsRule::from_str("self-cipher").expect("parse error"));

        let mut b = HostParams::new(&DefaultAlgorithms::empty());
        b.ciphers
            .apply(AlgorithmsRule::from_str("other-cipher").expect("parse error"));

        params.overwrite_if_none(&b);

        // Self's cipher should remain since it was already overridden
        assert_eq!(params.ciphers.algorithms(), &["self-cipher".to_string()]);
    }

    #[test]
    fn test_overwrite_if_none_accumulates_identity_files() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params.identity_file = Some(vec![std::path::PathBuf::from("/path/to/key1")]);

        let mut b = HostParams::new(&DefaultAlgorithms::empty());
        b.identity_file = Some(vec![
            std::path::PathBuf::from("/path/to/key2"),
            std::path::PathBuf::from("/path/to/key3"),
        ]);

        params.overwrite_if_none(&b);

        // Identity files should be accumulated, not replaced
        assert_eq!(
            params.identity_file,
            Some(vec![
                std::path::PathBuf::from("/path/to/key1"),
                std::path::PathBuf::from("/path/to/key2"),
                std::path::PathBuf::from("/path/to/key3"),
            ])
        );
    }

    #[test]
    fn test_overwrite_if_none_identity_files_when_self_is_none() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());

        let mut b = HostParams::new(&DefaultAlgorithms::empty());
        b.identity_file = Some(vec![std::path::PathBuf::from("/path/to/key1")]);

        params.overwrite_if_none(&b);

        assert_eq!(
            params.identity_file,
            Some(vec![std::path::PathBuf::from("/path/to/key1")])
        );
    }
}
