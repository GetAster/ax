//! Read saved node IDs and aliases under the selected profile.

use aster_cli_kit::{Ctx, Error, Result};

pub(crate) fn resolve(ctx: &Ctx, reference: &str) -> Result<String> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile(ctx.profile.as_deref())?;
    resolve_in(cfg.profiles.get(&profile), reference)
}

pub(crate) fn resolve_in(
    profile: Option<&aster_config::Profile>,
    reference: &str,
) -> Result<String> {
    if let Ok(node) = crate::messaging::keys::PublicKey::from_hex(reference) {
        return Ok(node.to_string());
    }
    let node = profile
        .and_then(|p| p.exec_nodes.get(reference))
        .ok_or_else(|| {
            Error::not_found(format!("unknown node name `{reference}`"))
                .with_hint("pass a node ID or save a name with `ax exec alias <NAME> <NODE_ID>`")
        })?;
    Ok(crate::messaging::keys::PublicKey::from_hex(node)
        .map_err(|_| Error::usage(format!("saved node `{reference}` has an invalid node ID")))?
        .to_string())
}

/// Saved names by node ID in the selected profile, for showing a host by
/// the name the owner gave it. Local configuration only; when one node has
/// several names, the first in name order is used.
pub(crate) fn saved_names(ctx: &Ctx) -> Result<std::collections::BTreeMap<String, String>> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile(ctx.profile.as_deref())?;
    Ok(names_in(cfg.profiles.get(&profile)))
}

pub(crate) fn names_in(
    profile: Option<&aster_config::Profile>,
) -> std::collections::BTreeMap<String, String> {
    let mut names = std::collections::BTreeMap::new();
    for (name, node) in profile.into_iter().flat_map(|p| &p.exec_nodes) {
        if let Ok(node) = crate::messaging::keys::PublicKey::from_hex(node) {
            names
                .entry(node.to_string())
                .or_insert_with(|| name.clone());
        }
    }
    names
}

/// The saved name for a node ID, or the node ID when none is saved or the
/// configuration cannot be read.
pub(crate) fn host_name(ctx: &Ctx, node: &str) -> String {
    saved_names(ctx)
        .ok()
        .and_then(|mut names| names.remove(node))
        .unwrap_or_else(|| node.to_string())
}
