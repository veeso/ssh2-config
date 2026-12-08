//! # field
//!
//! Ssh config fields

pub(crate) mod openssh;
pub use openssh::Field;

#[cfg(test)]
mod tests {

    use std::str::FromStr;

    use pretty_assertions::assert_eq;

    use super::*;

    #[test]
    fn should_parse_openssh_keywords_by_kind() {
        let cases = [
            // active
            ("Host", Field::Host),
            ("Match", Field::Match),
            ("MATCH", Field::Match),
            ("HostName", Field::Hostname),
            ("Macs", Field::Macs),
            ("TCPKeepAlive", Field::TCPKeepAlive),
            ("CASignatureAlgorithms", Field::CASignatureAlgorithms),
            ("SyslogFacility", Field::LogFacility),
            ("ChannelTimeout", Field::ChannelTimeout),
            ("RefuseConnection", Field::RefuseConnection),
            ("WarnWeakCrypto", Field::WarnWeakCrypto),
            ("WARNWEAKCRYPTO", Field::WarnWeakCrypto),
            (
                "CanonicalizeFallbackLocal",
                Field::CanonicalizeFallbackLocal,
            ),
            ("SecurityKeyProvider", Field::SecurityKeyProvider),
            // behind `#if` in readconf.c: the enabled branch wins
            ("GSSAPIAuthentication", Field::GssAuthentication),
            ("GSSAPIDelegateCredentials", Field::GssDelegateCreds),
            ("PKCS11Provider", Field::PKCS11Provider),
            // aliases
            ("KeepAlive", Field::TCPKeepAlive),
            ("IdentityFile2", Field::IdentityFile),
            ("DSAAuthentication", Field::PubkeyAuthentication),
            (
                "ChallengeResponseAuthentication",
                Field::KbdInteractiveAuthentication,
            ),
            ("SKeyAuthentication", Field::KbdInteractiveAuthentication),
            ("TISAuthentication", Field::KbdInteractiveAuthentication),
            ("SmartcardDevice", Field::PKCS11Provider),
            ("PubkeyAcceptedKeyTypes", Field::PubkeyAcceptedAlgorithms),
            ("HostbasedKeyTypes", Field::HostbasedAcceptedAlgorithms),
            // deprecated
            ("Cipher", Field::Deprecated("cipher")),
            ("UseRsh", Field::Deprecated("usersh")),
            (
                "UserKnownHostsFile2",
                Field::Deprecated("userknownhostsfile2"),
            ),
            // unsupported
            ("CompressionLevel", Field::Unsupported("compressionlevel")),
            ("RSAAuthentication", Field::Unsupported("rsaauthentication")),
            // ignored
            ("Protocol", Field::Ignored("protocol")),
        ];
        for (input, expected) in cases {
            assert_eq!(Field::from_str(input), Ok(expected), "keyword {input}");
        }
    }

    #[test]
    fn should_display_canonical_keyword() {
        let cases = [
            ("HostName", "hostname"),
            ("Match", "match"),
            ("SyslogFacility", "syslogfacility"),
            ("KeepAlive", "tcpkeepalive"),
            ("SmartcardDevice", "pkcs11provider"),
            ("PubkeyAcceptedKeyTypes", "pubkeyacceptedalgorithms"),
            ("Cipher", "cipher"),
            ("CompressionLevel", "compressionlevel"),
            ("Protocol", "protocol"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                Field::from_str(input).unwrap().to_string(),
                expected,
                "keyword {input}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn should_parse_use_keychain_on_macos() {
        assert_eq!(Field::from_str("UseKeychain"), Ok(Field::UseKeychain));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn should_reject_use_keychain_outside_macos() {
        assert!(Field::from_str("UseKeychain").is_err());
    }

    #[test]
    fn should_fail_parsing_field() {
        assert!(Field::from_str("CristinaDavena").is_err());
    }

    #[test]
    fn should_still_reject_misspellings() {
        for input in ["CanonicalizeFallbackLock", "SecruityKeyProvider"] {
            assert!(Field::from_str(input).is_err(), "keyword {input}");
        }
    }
}
