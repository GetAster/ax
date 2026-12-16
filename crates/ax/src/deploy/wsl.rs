use base64::Engine;

pub(super) fn transport(remote: &str) -> (String, Vec<u8>) {
    let encoded = base64::engine::general_purpose::STANDARD.encode(remote);
    // Bash reads exactly the command frame; the executed command inherits payload stdin.
    let mut prefix = format!(
        "IFS= read -r -N {} ax_command || {{ printf '%s\\n' 'Incomplete WSL command frame' >&2; exit 1; }}; exec bash -lc \"$(printf %s \"$ax_command\" | base64 -d)\"\n",
        encoded.len()
    ).into_bytes();
    prefix.extend_from_slice(encoded.as_bytes());
    ("bash -s".into(), prefix)
}
