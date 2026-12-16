//! Reading on-behalf-of action chains. Orchestrators and `ax enroll` issue the
//! chains; `ax exec run --on-behalf-of` consumes them, and verification happens
//! on the target.

use crate::files::read_bounded;
const MAX_CHAIN_BYTES: usize = 24 * 1024;
use aster_cli_kit::{Error, Result};
use std::path::Path;

/// Read a chain file written by Aster tooling or `ax enroll`.
pub(super) fn read_chain(path: &Path) -> Result<String> {
    let text = String::from_utf8(read_bounded(path, MAX_CHAIN_BYTES + 1, false)?)
        .map_err(|_| Error::usage("chain file must be text"))?;
    let chain = text.trim().to_owned();
    // Framing only (aster_delegation_parse_unverified); the target verifies.
    ax_runtime::sdk::delegation::parse_unverified(&chain)
        .map_err(|e| Error::usage(format!("{} is not a chain: {e}", path.display())))?;
    Ok(chain)
}
