/// Read one keyword initializer after stripping the line's C comment.
pub(super) fn parse_entry(line: &str) -> Option<(&str, &str)> {
    let line = line
        .trim()
        .strip_suffix(',')
        .unwrap_or(line.trim())
        .trim_end();
    let contents = line.strip_prefix('{')?.strip_suffix('}')?.trim();
    let (name, opcode) = contents.split_once(',')?;
    let name = name.trim().strip_prefix('"')?.strip_suffix('"')?;
    let opcode = opcode.trim();
    if name.is_empty()
        || !name.bytes().all(|c| c.is_ascii_alphanumeric())
        || !opcode.starts_with('o')
        || !opcode.bytes().all(|c| c.is_ascii_alphanumeric())
    {
        return None;
    }
    Some((name, opcode))
}
