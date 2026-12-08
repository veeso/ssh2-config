//! SSH Config serializer

use std::fmt;

use crate::{Host, HostClause, HostParams, SshConfig};

pub struct SshConfigSerializer<'a>(&'a SshConfig);

impl SshConfigSerializer<'_> {
    pub fn serialize(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // An included setting can affect a Match condition elsewhere in the configuration.
        let preserve_includes =
            !self.0.includes.is_empty() && self.0.hosts.iter().any(|host| host.criteria.is_some());
        let mut index = 0;
        while let Some(host) = self.0.hosts.get(index) {
            let nested = index != 0
                || host.criteria.is_some()
                || host.pattern != [HostClause::new(String::from("*"), false)];
            if nested {
                Self::serialize_header(f, host)?;
            }
            Self::serialize_host_params(f, &host.params, nested)?;
            while preserve_includes
                && let Some((directive, continuation)) = self.0.includes.get(&index)
            {
                let padding = if nested { "    " } else { "" };
                writeln!(f, "{padding}{directive}")?;
                index = *continuation;
                Self::serialize_host_params(f, &self.0.hosts[index].params, nested)?;
            }
            if nested {
                writeln!(f)?;
            }
            index += 1;
        }
        Ok(())
    }

    fn serialize_header(f: &mut fmt::Formatter<'_>, host: &Host) -> fmt::Result {
        if let Some(criteria) = host.criteria.as_ref() {
            f.write_str("Match ")?;
            let mut separator = "";
            for clause in criteria {
                write!(f, "{separator}{clause}")?;
                separator = " ";
            }
            writeln!(f)?;
        } else {
            let patterns = &host
                .pattern
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            writeln!(f, "Host {patterns}",)?;
        }

        Ok(())
    }

    fn serialize_host_params(
        f: &mut fmt::Formatter<'_>,
        params: &HostParams,
        nested: bool,
    ) -> fmt::Result {
        let padding = if nested { "    " } else { "" };

        params.serialize(f, padding)
    }
}

impl<'a> From<&'a SshConfig> for SshConfigSerializer<'a> {
    fn from(config: &'a SshConfig) -> Self {
        SshConfigSerializer(config)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::{
        AddKeysToAgent, DefaultAlgorithms, ForwardAgent, ForwardDestination, ForwardListen,
        HostClause, LocalForward, MatchClause, MatchCriterion, ParseRule, PubkeyAuthentication,
        RemoteForward, StrictHostKeyChecking, TcpKeepAlive,
    };

    #[test]
    fn are_host_patterns_combined() {
        let mut host_params = HostParams::new(&DefaultAlgorithms::empty());
        host_params.host_name = Some("bastion.example.com".to_string());

        let host = Host::new(
            vec![
                HostClause::new(String::from("*.example.com"), false),
                HostClause::new(String::from("foo.example.com"), true),
            ],
            host_params,
        );

        let output = SshConfig::from_hosts(vec![/*default_host,*/ host]).to_string();
        assert!(&output.contains("Host *.example.com !foo.example.com"));
    }

    #[test]
    fn is_default_host_serialized_without_host() {
        let mut root_params = HostParams::new(&DefaultAlgorithms::empty());
        root_params.server_alive_interval = Some(Duration::from_secs(60));
        let root = Host::new(vec![HostClause::new(String::from("*"), false)], root_params);

        let mut host_params = HostParams::new(&DefaultAlgorithms::empty());
        host_params.user = Some("example".to_string());
        let host = Host::new(
            vec![HostClause::new(String::from("*.example.com"), false)],
            host_params,
        );

        let output = SshConfig::from_hosts(vec![root, host]).to_string();
        assert!(&output.starts_with("ServerAliveInterval 60"));
    }

    #[test]
    fn serialize_empty_config() {
        let config = SshConfig::from_hosts(vec![]);
        let output = config.to_string();
        assert!(output.is_empty());
    }

    #[test]
    fn serialize_remote_forward_variants() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params.remote_forward = vec![
            RemoteForward::new(ForwardListen::Port(8080), None),
            RemoteForward::new(
                ForwardListen::Host {
                    host: "::1".to_string(),
                    port: 8081,
                },
                Some(ForwardDestination::Host {
                    host: "localhost".to_string(),
                    port: 80,
                }),
            ),
            RemoteForward::new(
                ForwardListen::UnixSocket(PathBuf::from("/tmp/remote socket")),
                Some(ForwardDestination::UnixSocket(PathBuf::from(
                    "/tmp/local.sock",
                ))),
            ),
        ];
        let host = Host::new(
            vec![HostClause::new(String::from("test-host"), false)],
            params,
        );

        assert_eq!(
            SshConfig::from_hosts(vec![host]).to_string(),
            concat!(
                "Host test-host\n",
                "    RemoteForward 8080\n",
                "    RemoteForward [::1]:8081 localhost:80\n",
                "    RemoteForward \"/tmp/remote socket\" /tmp/local.sock\n",
                "\n",
            )
        );
    }

    #[test]
    fn serialize_first_host_not_default() {
        // When first host is not a default "*" pattern, it should be serialized with Host directive
        let mut host_params = HostParams::new(&DefaultAlgorithms::empty());
        host_params.user = Some("user".to_string());
        let host = Host::new(
            vec![HostClause::new(String::from("example.com"), false)],
            host_params,
        );

        let output = SshConfig::from_hosts(vec![host]).to_string();
        assert!(output.starts_with("Host example.com"));
        assert!(output.contains("User user"));
    }

    #[test]
    fn serialize_all_supported_fields() {
        use std::path::PathBuf;

        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params.bind_address = Some("10.0.0.1".to_string());
        params.add_keys_to_agent = Some(AddKeysToAgent::Yes { lifetime: None });
        params.bind_interface = Some("eth0".to_string());
        params.certificate_file = Some(vec![PathBuf::from("/path/to/cert")]);
        params.compression = Some(true);
        params.connection_attempts = Some(3);
        params.connect_timeout = Some(Duration::from_secs(30));
        params.forward_agent = Some(ForwardAgent::Yes);
        params.forward_x11 = Some(true);
        params.strict_host_key_checking = Some(StrictHostKeyChecking::AcceptNew);
        params.forward_x11_timeout = Some(Duration::from_secs(90));
        params.control_path = Some("/tmp/ssh %C".to_string());
        params.send_env = vec!["LANG".to_string(), "LC_*".to_string()];
        params.local_forward = vec![
            LocalForward::new(
                ForwardListen::Port(8080),
                ForwardDestination::Host {
                    host: "localhost".to_string(),
                    port: 80,
                },
            ),
            LocalForward::new(
                ForwardListen::Port(9090),
                ForwardDestination::Host {
                    host: "localhost".to_string(),
                    port: 90,
                },
            ),
        ];
        params.host_name = Some("real-host.com".to_string());
        params.identity_file = Some(vec![
            PathBuf::from("/path/to/id"),
            PathBuf::from("/path/to/id2"),
        ]);
        params.ignore_unknown = Some(vec!["Field1".to_string(), "Field2".to_string()]);
        params.port = Some(22);
        params.proxy_jump = Some(vec!["jump1".to_string(), "jump2".to_string()]);
        params.pubkey_authentication = Some(PubkeyAuthentication::No);
        params.remote_forward = vec![RemoteForward::new(ForwardListen::Port(8080), None)];
        params.server_alive_interval = Some(Duration::from_secs(60));
        params.tcp_keep_alive = Some(TcpKeepAlive::No);
        #[cfg(target_os = "macos")]
        {
            params.use_keychain = Some(true);
        }
        params.user = Some("testuser".to_string());
        params
            .ignored_fields
            .insert("CustomField".to_string(), vec!["value".to_string()]);
        params
            .unsupported_fields
            .insert("UnsupportedField".to_string(), vec!["val".to_string()]);

        let host = Host::new(
            vec![HostClause::new(String::from("test-host"), false)],
            params,
        );

        let output = SshConfig::from_hosts(vec![host]).to_string();

        assert!(output.contains("Host test-host"));
        assert!(output.contains("BindAddress 10.0.0.1"));
        assert!(output.contains("BindInterface eth0"));
        assert!(output.contains("AddKeysToAgent yes"));
        assert!(output.contains("CertificateFile /path/to/cert"));
        assert!(output.contains("Compression yes"));
        assert!(output.contains("ConnectionAttempts 3"));
        assert!(output.contains("ConnectTimeout 30"));
        assert!(output.contains("ForwardAgent yes"));
        assert!(output.contains("Hostname real-host.com"));
        assert!(output.contains("IdentityFile /path/to/id\n"));
        assert!(output.contains("IdentityFile /path/to/id2\n"));
        assert!(output.contains("ForwardX11 yes"));
        assert!(output.contains("StrictHostKeyChecking accept-new"));
        assert!(output.contains("ForwardX11Timeout 90"));
        assert!(output.contains("ControlPath \"/tmp/ssh %C\""));
        assert!(output.contains("SendEnv LANG LC_*"));
        assert!(output.contains("LocalForward 8080 localhost:80\n"));
        assert!(output.contains("LocalForward 9090 localhost:90\n"));
        assert!(output.contains("IgnoreUnknown Field1,Field2"));
        assert!(output.contains("Port 22"));
        assert!(output.contains("ProxyJump jump1,jump2"));
        assert!(output.contains("PubkeyAuthentication no"));
        assert!(output.contains("RemoteForward 8080"));
        assert!(output.contains("ServerAliveInterval 60"));
        assert!(output.contains("TCPKeepAlive no"));
        #[cfg(target_os = "macos")]
        assert!(output.contains("UseKeychain yes"));
        assert!(output.contains("User testuser"));
        assert!(output.contains("CustomField value"));
        assert!(output.contains("UnsupportedField val"));
    }

    #[test]
    fn serialize_algorithms_with_rules() {
        use std::io::BufReader;

        use crate::{ParseRule, SshConfig};

        // Parse a config with algorithm rules to test serialization
        let config_str = r#"
Host algo-host
    Ciphers +aes256-ctr
    HostKeyAlgorithms ^ssh-rsa
    KexAlgorithms -diffie
    MACs hmac-sha2-256
    PubkeyAcceptedAlgorithms +ssh-ed25519
    CASignatureAlgorithms ecdsa-sha2-nistp256
"#;
        let mut reader = BufReader::new(config_str.as_bytes());
        let config = SshConfig::default()
            .default_algorithms(DefaultAlgorithms::empty())
            .parse(&mut reader, ParseRule::STRICT)
            .unwrap();

        let output = config.to_string();

        assert!(output.contains("Ciphers +"));
        assert!(output.contains("HostKeyAlgorithms ^"));
        assert!(output.contains("KexAlgorithms -"));
        assert!(output.contains("MACs"));
        assert!(output.contains("PubkeyAcceptedAlgorithms +"));
        assert!(output.contains("CASignatureAlgorithms"));
    }

    #[test]
    fn serialize_boolean_fields_as_no() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params.add_keys_to_agent = Some(AddKeysToAgent::No);
        params.compression = Some(false);
        params.forward_agent = Some(ForwardAgent::No);
        params.tcp_keep_alive = Some(TcpKeepAlive::No);
        params.pubkey_authentication = Some(PubkeyAuthentication::No);
        #[cfg(target_os = "macos")]
        {
            params.use_keychain = Some(false);
        }

        let host = Host::new(
            vec![HostClause::new(String::from("bool-host"), false)],
            params,
        );

        let output = SshConfig::from_hosts(vec![host]).to_string();

        assert!(output.contains("AddKeysToAgent no"));
        assert!(output.contains("Compression no"));
        assert!(output.contains("ForwardAgent no"));
        assert!(output.contains("TCPKeepAlive no"));
        assert!(output.contains("PubkeyAuthentication no"));
        #[cfg(target_os = "macos")]
        assert!(output.contains("UseKeychain no"));
    }

    #[test]
    fn serialize_multiple_hosts() {
        let mut params1 = HostParams::new(&DefaultAlgorithms::empty());
        params1.user = Some("user1".to_string());
        let host1 = Host::new(vec![HostClause::new(String::from("host1"), false)], params1);

        let mut params2 = HostParams::new(&DefaultAlgorithms::empty());
        params2.user = Some("user2".to_string());
        let host2 = Host::new(vec![HostClause::new(String::from("host2"), false)], params2);

        let output = SshConfig::from_hosts(vec![host1, host2]).to_string();

        assert!(output.contains("Host host1"));
        assert!(output.contains("User user1"));
        assert!(output.contains("Host host2"));
        assert!(output.contains("User user2"));
    }

    #[test]
    fn serialize_with_empty_params() {
        let params = HostParams::new(&DefaultAlgorithms::empty());
        let host = Host::new(
            vec![HostClause::new(String::from("empty-host"), false)],
            params,
        );

        let output = SshConfig::from_hosts(vec![host]).to_string();
        // Should only contain Host directive and newline
        assert!(output.starts_with("Host empty-host"));
    }

    #[test]
    fn serialize_match_blocks() {
        let mut params = HostParams::new(&DefaultAlgorithms::empty());
        params.port = Some(2222);
        let host = Host::new_match(
            vec![
                MatchClause::new(MatchCriterion::Host("a,b".to_string()), false),
                MatchClause::new(MatchCriterion::User("c".to_string()), true),
                MatchClause::new(MatchCriterion::Exec("test -f /tmp/x".to_string()), false),
                MatchClause::new(MatchCriterion::Tagged(String::new()), false),
            ],
            params,
        );

        let output = SshConfig::from_hosts(vec![host]).to_string();
        assert_eq!(
            output,
            "Match host a,b !user c exec \"test -f /tmp/x\" tagged \"\"\n    Port 2222\n\n"
        );
    }

    #[test]
    fn roundtrip_match_blocks() {
        let input = concat!(
            "Host web\n    User www\n",
            "Match host=web*,!web-old canonical !final\n    Port 2222\n",
            "Match all\n    Compression yes\n",
            "Match exec \"test -f /tmp/x\" localnetwork 10.0.0.0/8 tagged \"\" !command sftp\n",
            "    ConnectTimeout 5\n",
            "MATCH Canonical all\n    User canonical\n",
            r#"Match host 'web' user web#site exec command\ with\ spaces # ignored"#,
            "\n    Port 2200\n",
        );
        let parse = |input: &str| {
            SshConfig::default()
                .default_algorithms(DefaultAlgorithms::empty())
                .parse(&mut input.as_bytes(), ParseRule::STRICT)
                .expect("Failed to parse configuration")
        };

        let config = parse(input);
        let output = config.to_string();
        assert!(output.contains("Match host web*,!web-old canonical !final\n"));
        assert!(output.contains("Match canonical all\n"));
        assert!(output.contains(r##"Match host web user "web#site" exec "command with spaces""##));
        assert_eq!(parse(&output), config);
    }
}
