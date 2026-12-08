# Changelog

All notable changes to this project are documented in this file.

## 0.10.0

Released on 2026-12-08

### Breaking changes

- **parser:** parse every openssh option from readconf.c (#73)

> HostParams is non_exhaustive and has a field for every OpenSSH option. add_keys_to_agent, forward_agent, certificate_file, pubkey_authentication, and tcp_keep_alive have new types that hold every value OpenSSH accepts. RemoteForwardListen and RemoteForwardDestination are renamed ForwardListen and ForwardDestination, and SshParserError::InvalidRemoteForward is renamed InvalidForward. ParseRule::ALLOW_UNSUPPORTED_FIELDS and SshParserError::UnsupportedField are removed, and an invalid value for any option now fails parsing.

- **parser:** support match blocks (#74)

> Host has a new public criteria field, and SshParserError has the new MissingMatchArgument, MatchAllNotAlone, UnsupportedMatchCriterion and InvalidLocalNetwork variants.

### Added

- Breaking: **parser:** parse every openssh option from readconf.c (#73)

> The parser's option list was written by hand and fell behind OpenSSH releases, and most options were only kept as raw strings when ParseRule::ALLOW_UNSUPPORTED_FIELDS was set. The reload-ssh-algo build now reads readconf.c at the tracked OpenSSH tag and generates both the Field enum and HostParams, which has a typed field for every option. The value parser of each option is inferred from the switch in readconf.c, multistate options become enums built from readconf.c's tables, and a small table covers options with their own parsing code, backed by hand-written types such as AddKeysToAgent, LocalForward, and RekeyLimit. Generation fails when that table is stale. Aliases set the same value as their main keyword, time options accept OpenSSH time formats and none, and deprecated, unsupported, and ignored keywords always land in unsupported_fields. The serializer is generated from the same table, so BindAddress, BindInterface, and IdentityFile are now written correctly, and algorithm lists are written with their algorithms instead of only their +, - or ^ prefix. The just recipes are generate_openssh_sources and check_openssh_sources, and no formatter runs on the generated files.

- Breaking: **parser:** support match blocks (#74)

> Match lines now start their own block, so their settings no longer leak into the Host block above them, and strict parsing accepts them. Queries evaluate the all, host, originalhost, user, localuser, canonical and final criteria the way OpenSSH does, including the final pass requested by Match final. SshConfig::query_with takes the remote and local user through the new HostQuery builder. Criteria the library cannot check (exec, localnetwork, tagged, command, version, sessiontype) are decided by a hook set with SshConfig::match_hook; without one, their blocks never apply. Include inside a Match block is conditional, and serializing a configuration keeps its Match blocks.

## 0.9.2

Released on 2026-12-08

### Fixed

- **parser:** recognise every openssh 10.6p2 client keyword

> Valid OpenSSH options such as WarnWeakCrypto were rejected as unknown fields because the keyword catalog had fallen behind OpenSSH. The catalog now matches the readconf.c keyword table at V_10_6_P2: new options and legacy keywords are recognised as unsupported fields, OpenSSH aliases such as KeepAlive and IdentityFile2 set the same value as their canonical keyword, and the misspelled CanonicalizeFallbackLocal and SecurityKeyProvider keywords are corrected. Match is still rejected until it is supported.

## 0.9.1

Released on 2026-12-06

### Fixed

- **algorithms:** update default algorithms to openssh 10.6p2

> Regenerate the default algorithms from OpenSSH V_10_6_P2 to follow the
> latest findings on weaknesses of classical asymmetric algorithms.
>
> Add the post-quantum hybrid signature `ssh-mldsa44-ed25519` and its
> certificate variant `ssh-mldsa44-ed25519-cert` to the suggested host key,
> CA signature and public key accepted algorithms.
>
> Also tidy the package metadata in Cargo.toml.

## 0.9.0

Released on 2026-10-20

### Breaking changes

- **parser:** resolve paths against a configurable home and reject include cycles

> SshParserError has two new variants, HomeNotFound and IncludeCycle. A ~ path or a relative Include with no home directory now fails with HomeNotFound instead of falling back to / or a literal ~, and ~user paths are no longer rewritten.

### Added

- Breaking: **parser:** resolve paths against a configurable home and reject include cycles

> SshConfig gains a home_dir builder. The parser expands ~ and relative Include paths against it, falling back to dirs::home_dir(), and nested includes inherit it. When a home is needed but missing, parsing fails with SshParserError::HomeNotFound instead of falling back to / or a literal ~. ~user prefixes are no longer mangled.
>
> Include now tracks the files being included and fails with SshParserError::IncludeCycle instead of overflowing the stack on a self-include or a loop.

## 0.8.3

Released on 2026-10-20

### Fixed

- **parser:** include every path argument

> An Include line with several paths only loaded the first one because the arguments were reduced to a single string. Every argument is now resolved and globbed in order, as OpenSSH does: files are read left to right and in glob order, unmatched arguments are skipped, every file stays inside the enclosing Host scope, and the first obtained value wins.

### Build

- **rust-toolchain:** bump rust-toolchain to `1.99.1`

## 0.8.2

Released on 2026-10-12

### Fixed

- **parser:** accept true and false as boolean values (#62)

> - fix(parser): accept true and false as boolean values
>
> OpenSSH accepts yes/true and no/false, case-insensitively. Previously only lowercase yes and no parsed, so options such as ForwardAgent true failed.

## 0.8.1

Released on 2026-09-28

### Fixed

- **parser:** restore parent scope after includes

> Keep the active host as an index while parsing so included host rules cannot invalidate the enclosing host reference. Continue applying directives after an Include to the parent host, and add regression coverage for values inherited by both the default and included hosts.

- **parser:** preserve conditional include scope

> Track the enclosing host clauses alongside each parsed host rule and require all inherited scopes to match during queries and host intersection checks. Preserve those scopes across nested and sequential includes so included configuration cannot leak outside its parent block, including negated patterns. Add regression coverage for conditional, nested, and consecutive includes and for first-obtained value precedence.

## 0.8.0

Released on 2026-08-31

### Breaking changes

- **api:** support complete remote forward specifications

> HostParams::remote_forward changes from Option<u16> to Vec<RemoteForward> and preserves listener and destination endpoints.

### Added

- Breaking: **api:** support complete remote forward specifications

### Build

- modernize project tooling

## 0.7.2

Released on 2026-08-01

### Build

- **cargo.toml:** add tls backend to git2

## 0.7.1

Released on 2026-04-26

### Added

- **build:** gate build deps behind reload-ssh-algo feature

> Replace RELOAD_SSH_ALGO env var with optional cargo feature. Makes
> anyhow and git2 (and openssl C bindings) optional build dependencies,
> only compiled when the feature is enabled.

### Fixed

- **parser:** preserve quoted spans with whitespace across multiple args (#52)

> Previously, tokenize_line only handled a single fully-quoted argument; multi-argument
> lines split on whitespace and broke quoted values containing spaces (e.g. SetEnv
> TEST="Test 2"). Introduce split_args_respecting_quotes to walk chars with quote-state,
> keeping quoted spans intact and preserving backslash escapes verbatim. Single fully-
> quoted args continue to be stripped and unescaped for backward compatibility.

## 0.7.0

Released on 2026-01-31

### Fixed

- **parser:** accumulate IdentityFile directives across Host blocks (#39) (#42)

> Multiple IdentityFile directives are now accumulated instead of
> following the first-value-wins rule, matching OpenSSH behavior where
> "Multiple IdentityFile directives will add to the list of identities
> tried".

- **parser:** preserve hash characters inside quoted strings (#43) (#47)

> The parser now correctly handles `#` characters inside quoted strings,
> treating them as part of the value rather than as comment markers.

- **parser:** return error for mismatched quotes (#45) (#48)

> - fix(parser): return error for mismatched quotes (#45)
>
> The parser now validates quotes in arguments and returns an InvalidQuotes
> error when they are mismatched, matching OpenSSH behavior.

- **parser:** handle escape sequences in quoted arguments (#44) (#49)

> Added support for escape sequences within quoted strings:
>
> - \" -> " (escaped double quote)
> - \\ -> \ (escaped backslash)
> - \' -> ' (escaped single quote)
>
> Unrecognized escape sequences preserve the backslash, matching
> OpenSSH's argv_split() behavior.

- **parser:** handle multiple '!' characters in host patterns correctly (#46) (#50)

> Only the leading '!' character indicates a negated pattern. Any subsequent
> '!' characters are now treated as literal characters in the pattern.

## 0.6.5

Released on 2026-01-14

### Fixed

- **build:** KEX Algorithms were invalidly extracted (#38)

> Also removed duplicated and invalid algorithms from the default list

## 0.6.3

Released on 2026-01-13

### Fixed

- **build:** default algos not being split by `,` (#35)

> - fix(build): default algos not being split by `,`
>
> Also updated default algos to openssh `V_10_2_P1`

- include path handling for path start with `~` (#36)

> If the path starts with '~', it now strips the prefix and prepends the home directory. This ensures correct path formation for SSH configurations.
>
> ---

- Serialise some missing fields (#32)

> Add AddKeysToAgent, ForwardAgent and ProxyJump to
> the serialiser.

## 0.6.2

Released on 2025-09-25

### Fixed

- Identify the root/default host when serialising (#27)

> The first host in the list will only be treated as
> the root host if its host pattern is exactly "*",
> otherwise it will be treated as a normal host.

- Combine host declarations when serialising (#28)

> - fix: Combine host declarations when serialising
>
> Where multiple patterns are assigned to a host,
> put them all in the same Host declaration rather
> than printing the host parameters multiple times.
>
> - style: Remove unnecessary blank line in tests module

- Add AddKeysToAgent, ForwardAgent, ProxyJump fields (#29)

> - feat: Add support for AddKeysToAgent keyword
> - feat: Add support for ForwardAgent keyword
> - feat: Add support for ProxyJump keyword

## 0.6.1

Released on 2025-09-25

### Fixed

- Host blocks from included files didn't get registered (#31)

> - fix: Host blocks from included files didn't get registered

### Build

- MRSV 1.88.0

## 0.6.0

Released on 2025-08-15

### Added

- Added a new constructor `SshConfig::from_hosts()` to build a `SshConfig` from a list of `Host`.

### Fixed

- **parser:** If `Include` directive contains a relative path, it must be resolved to `$HOME/.ssh/${PATH}`
- Updated ssh default algos to `V_10_0_P2`

### Style

- Lint

## 0.5.4

Released on 2025-03-27

### Fixed

- build for DOCS_RS.

### Build

- include openssh algos; rebuild only if env set

## 0.5.1

Released on 2025-03-27

### Breaking changes

- added Algorithms variant to handle correctly algo rules; parse top-down, allow multi hosts (#23)

> changed the API to get algorithms from Option of Vec String, to Algorithms

- fix: renamed AlgoType to AlgoOp

- fix: Replaced `HostParams::merge` with `HostParams::overwrite_if_none` to avoid overwriting existing values.

- feat!: Added Default Algorithms to SshConfig

Added default Algorithms to the SshConfig structure. See readme for details on how to use it.

### Added

- Breaking: added Algorithms variant to handle correctly algo rules; parse top-down, allow multi hosts (#23)

> - fix: first definition has priority
> - fix: don't overwrite first definition of hosts, we keep both
> - feat!: added Algorithms variant to handle correctly algo rules; parse top-down, allow multi hosts

### Fixed

- parse config entries separated with '=' or quotes (") (#24)
- include build to manifest

### Performance

- don't fetch openssh repo unless file doesn't exist or is older than a week

## 0.4.0

Released on 2025-03-15

### Breaking changes

- **parser:** Added support for Include directive; fixed ordering of parser to top-bottom

> Added support for Include directive; fixed ordering of parser to top-bottom

### Added

- Breaking: **parser:** Added support for Include directive; fixed ordering of parser to top-bottom
- `parse_default_file` is now available to Windows users
- ToString and Display for SshConfig

> It is now possible to serialize ssh2 config by using the ToString or Display trait to SshConfig

## 0.3.0

Released on 2024-12-19

### Added

- BREAKING Unsupported fields

> - Update documentation to reflect unsupported_fields field
> - Add logic for unsupported fields
> - Add a comment to the unssupported field logic
> - fix: improvements to code
> - feat: breaking 0.3
>
> ---

### Fixed

- donation link
- bump version

## 0.2.3

Released on 2023-12-05

### Fixed

- correctly apply configuration precedence in reverse parsing order (#12)

> - fix: correctly apply configuration precedence in reverse parsing order
>
> This change fixes #11:
>
> Previously, the order of precedence applied to
> parsed configuration was incorrect.
>
> Configuration was parsed, then sorted in
> alphabetical order.
>
> Algorithms (ciphers, key
> exchange algorithms, MACs, etc.) were incorrectly
> applied during parsing.
>
> The correct precedence order follows
> https://linux.die.net/man/5/ssh_config: the
> configuration is read from top to bottom,
> precedence is applied from bottom (lowest)
> to the top (highest precedence).
>
> Options preceding the first `Host` block are
> considered implicit command line options, in
> line with OpenSSH's own implementation.
>
> This patch includes the following changes:
>
> - Remove the alphabetic ordering of host sections.
> - Merge matching host sections in reverse order.
> - More efficiently merge host sections with
>   vastly reduced `clone`s. (`clone` on demand.)
> - Resolve algorithms not during the parsing,
>   but during the resolving stage.
> - More efficiently resolve algorithms, without
>   source list mutation.
> - Adjust existing unit tests to test the corrected
>   precedence algorithm.
>
> * feat: improve error-tests by matching on error enum variant
>
> This change improves error-tests by replacing
> `Result::is_err` with a match against the error
> enum.
>
> Previously, only the existence of an error result
> was checked.
>
> With the first additional commit,
> the kind of error is checked as well.
>
> - style: return `Result` from success tests, using `?` (Rust 2018 idiom)
>
> This change improves success-tests by applying
> the Rust 2018 idiom of returning `Result`
> from tests.
>
> This way, `Result::unwrap` and `Result::is_ok`
> can be replaced by `?`.
>
> Any error occurring in a success-test
> is propagated to the test runner.
>
> Some tests previously called `.ok().unwrap()` on
> `Result`s, effectively first turning them into
> `Option`s before unwrapping.
>
> This unidiomatic pattern is replaced
> by `?` as well.

## 0.2.0

Released on 2023-05-09

### Added

- Added `ParseRule` field to `parse()` method to specify some rules for parsing. ❗ To keep the behaviour as-is use `ParseRule::STRICT`

## 0.1.0

Released on 2021-12-04
