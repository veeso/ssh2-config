#[path = "../build/keyword_entry.rs"]
mod keyword_entry;

#[test]
fn accepts_ordinary_c_whitespace_in_alias_initializers() {
    assert_eq!(
        keyword_entry::parse_entry(r#"{"keepalive" ,  oTCPKeepAlive},"#),
        Some(("keepalive", "oTCPKeepAlive"))
    );
}
