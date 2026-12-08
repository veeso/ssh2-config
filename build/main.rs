#[cfg(feature = "reload-ssh-algo")]
mod define_parser;
#[cfg(feature = "reload-ssh-algo")]
mod host_params_writer;
#[cfg(feature = "reload-ssh-algo")]
mod keyword_entry;
#[cfg(feature = "reload-ssh-algo")]
mod openssh;
#[cfg(feature = "reload-ssh-algo")]
mod readconf;
#[cfg(feature = "reload-ssh-algo")]
mod src_writer;

#[cfg(feature = "reload-ssh-algo")]
fn main() -> anyhow::Result<()> {
    let src_dir = openssh::clone_openssh()?;
    src_writer::write_source(openssh::get_my_prefs(&src_dir)?)?;

    let readconf = std::fs::read_to_string(src_dir.join("readconf.c"))?;
    let ssh_config_5 = std::fs::read_to_string(src_dir.join("ssh_config.5"))?;
    let multistates = readconf::parse_multistates(&readconf)?;
    let kinds = readconf::parse_value_kinds(&readconf, &multistates)?;
    let casing = readconf::parse_man_casing(&ssh_config_5);
    let keywords = readconf::parse_keywords(&readconf, &kinds, &casing)?;
    src_writer::write_fields_source(&keywords, &multistates)?;
    host_params_writer::write_host_params_source(&keywords, &multistates)?;

    Ok(())
}

#[cfg(not(feature = "reload-ssh-algo"))]
fn main() {}
