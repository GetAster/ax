//! Retire and rename the nodes this profile deployed.
//!
//! A node's name is the owner profile's own record: `exec_nodes` in the
//! profile maps it to the node ID. Neither the root registration, the runner
//! configuration a deployment sends nor a message destination carries it, so
//! renaming changes the profile alone.
use aster_cli_kit::{Ctx, Error, ErrorKind, Report, Result, out::Styler};
use clap::Subcommand;
use serde::Serialize;

#[derive(Debug, Subcommand)]
pub(crate) enum NodesCommand {
    /// Retire a deployed node: revoke its access, also as an issuer, and drop
    /// its saved name, target defaults, addresses and SSH pins
    Remove {
        /// Saved node name or node ID
        node: String,
    },
    /// Give a saved node a new name
    Rename {
        /// The node's saved name
        old: String,
        /// The new name; no saved node may have it
        new: String,
    },
}

pub(crate) async fn run(ctx: &Ctx, command: NodesCommand) -> Result<()> {
    match command {
        NodesCommand::Remove { node } => ctx.emit(&remove(ctx, &node).await?),
        NodesCommand::Rename { old, new } => ctx.emit(&rename(ctx, &old, &new)?),
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Removed {
    node_id: String,
    /// The `ax enroll revoke` report, and the runners that took it or did
    /// not answer.
    #[serde(flatten)]
    retired: crate::enroll::Retired,
    removed: crate::deploy::Forgotten,
}

impl Report for Removed {
    fn human(&self, _: Styler) -> String {
        let revocation = &self.retired.revocation;
        let mut lines = vec![
            format!(
                "Removed node {}{}.",
                self.node_id,
                if self.removed.names.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", self.removed.names.join(", "))
                }
            ),
            format!(
                "Revoked its registration at revision {} and its issuer status at revision {}, delivered to {} runner(s).",
                revocation["revision"],
                revocation["issuer"]["revision"],
                self.retired.delivered_to.len()
            ),
        ];
        for missed in &self.retired.unreachable {
            lines.push(format!(
                "Runner {} did not answer and was left out: {}",
                missed.peer, missed.error
            ));
        }
        lines.push(format!(
            "Removed {} saved name(s), {} SSH pin(s){}{}.",
            self.removed.names.len(),
            self.removed.ssh_pins,
            if self.removed.runner_defaults {
                ", its target defaults"
            } else {
                ""
            },
            if self.removed.direct_addresses {
                " and its direct addresses"
            } else {
                ""
            }
        ));
        lines.join("\n")
    }
}

/// `ax admin nodes remove NODE`: revoke a runner this profile deployed, then
/// drop the owner-side state that binds it. The saved state goes only after
/// the revocation is written and delivered; both steps replay, so rerunning
/// the command finishes a run that stopped part way.
pub(crate) async fn remove(ctx: &Ctx, reference: &str) -> Result<Removed> {
    let cfg = aster_config::load(&ctx.home)?;
    let profile = cfg.selected_profile(ctx.profile.as_deref())?;
    let settings = cfg.profiles.get(&profile);
    let node = crate::exec::resolve_node(ctx, reference)?;
    let own = crate::broker_client::self_node_id(ctx, &profile).ok();
    if own.as_deref() == Some(node.as_str())
        || settings.and_then(|settings| settings.root_pubkey.as_deref()) == Some(node.as_str())
    {
        return Err(Error::usage(format!(
            "`{reference}` is this owner machine; ax admin nodes remove retires the runners it deployed"
        )));
    }
    if !crate::deploy::deployed_runner(&ctx.home, &profile, settings, &node) {
        return Err(Error::not_found(format!(
            "`{reference}` ({node}) is not a runner profile `{profile}` deployed"
        ))
        .with_hint(
            "revoke a node deployed elsewhere, or an invited agent, with `ax enroll revoke`",
        ));
    }
    // The revocation goes to the profile's other runners, which hold the
    // fleet policy: the node itself is usually gone.
    let peers: Vec<String> = settings
        .into_iter()
        .flat_map(|settings| settings.exec_runner_defaults.keys())
        .filter(|runner| **runner != node && Some(runner.as_str()) != own.as_deref())
        .cloned()
        .collect();
    if peers.is_empty() {
        return Err(Error::new(
            ErrorKind::Unavailable,
            format!(
                "profile `{profile}` has no other deployed runner to deliver the revocation of {node} to"
            ),
        ));
    }
    let retired = crate::enroll::retire(ctx, &node, peers).await?;
    let removed = crate::deploy::forget_runner(&ctx.home, &profile, &node).map_err(|error| {
        let hint = format!(
            "the revocation is published; rerun `ax admin nodes remove {node}` to remove the saved state"
        );
        error.with_hint(hint)
    })?;
    Ok(Removed {
        node_id: node,
        retired,
        removed,
    })
}

#[derive(Debug, Serialize)]
pub(crate) struct Renamed {
    old: String,
    new: String,
    node_id: String,
}

impl Report for Renamed {
    fn human(&self, _: Styler) -> String {
        format!(
            "Renamed `{}` to `{}` (node {}).",
            self.old, self.new, self.node_id
        )
    }
}

/// `ax admin nodes rename OLD NEW`: move the saved name. NEW follows the rule
/// a deployment's `--name` follows, and like a name saved with `ax exec alias`
/// it cannot be a node ID, which would resolve as itself.
pub(crate) fn rename(ctx: &Ctx, old: &str, new: &str) -> Result<Renamed> {
    crate::deploy::validate_runner_name(new)?;
    if crate::messaging::keys::PublicKey::from_hex(new).is_ok() {
        return Err(Error::usage("a node name cannot itself be a node ID"));
    }
    let node_id = aster_config::update(&ctx.home, |cfg| -> Result<String> {
        let profile = cfg.selected_profile(ctx.profile.as_deref())?;
        let names = cfg
            .profiles
            .get_mut(&profile)
            .map(|settings| &mut settings.exec_nodes);
        let Some(node) = names.as_ref().and_then(|names| names.get(old)).cloned() else {
            return Err(Error::not_found(format!("no saved node is named `{old}`"))
                .with_hint("list the saved names with `ax exec nodes`"));
        };
        let names = names.expect("the profile holds the old name");
        if let Some(existing) = names.get(new) {
            return Err(Error::new(
                ErrorKind::Denied,
                format!("`{new}` already names node {existing}"),
            )
            .with_hint(format!(
                "choose another name, or retire that node first with `ax admin nodes remove {new}`"
            )));
        }
        names.remove(old);
        names.insert(new.to_owned(), node.clone());
        Ok(node)
    })?;
    Ok(Renamed {
        old: old.to_owned(),
        new: new.to_owned(),
        node_id,
    })
}
