use super::*;
use aster_exec_client::{ResourceLimitsV1, TargetEnvironmentV1};

pub(super) fn render(value: &Value) -> Result<String> {
    let mut lines = Vec::new();
    if let Some(name) = value["name"].as_str() {
        lines.push(format!("Name: {name}"));
    }
    lines.push(format!(
        "Node: {}",
        value["node_id"].as_str().unwrap_or_default()
    ));
    let connection: crate::exec_protocol::connection::ConnectionInfo =
        serde_json::from_value(value["connection"].clone())?;
    lines.push(format!("Connection: {}", connection.label()));
    if let Some(url) = connection.relay_url.as_deref() {
        lines.push(format!("Relay: {url}"));
        lines.push("Remote address: hidden by relay".into());
    } else if let Some(address) = connection.remote_address.as_deref() {
        lines.push(format!("Remote address: {address}"));
    }
    if let Some(rtt) = connection.rtt_ms {
        lines.push(format!("Round-trip time: {rtt:.2} ms"));
    }
    if let Some(error) = connection.error {
        lines.push(format!("Connection details unavailable: {error}"));
    }
    let targets = value["targets"].as_array().expect("info targets");
    if targets.is_empty() {
        lines.push("No authorized execution targets advertised.".into());
    }
    for target in targets {
        lines.push(format!(
            "\nTarget: {}",
            target["target_id"].as_str().unwrap_or_default()
        ));
        if !target["error"].is_null() {
            lines.push(format!(
                "  Capabilities unavailable: {}",
                target["error"]["message"]
                    .as_str()
                    .unwrap_or("unknown error")
            ));
            continue;
        }
        let caps: TargetCapabilitiesV1 = serde_json::from_value(target["capabilities"].clone())?;
        lines.push(format!(
            "  OS / architecture: {} / {}",
            word(&caps.os),
            caps.architecture
        ));
        lines.push(format!(
            "  Runner version: {}",
            caps.runner_version.as_deref().unwrap_or("unknown")
        ));
        lines.push(format!(
            "  Account: {} ({})",
            caps.account_alias, caps.os_principal
        ));
        let environment = match caps.environment {
            TargetEnvironmentV1::Native => "native".into(),
            TargetEnvironmentV1::WslDistribution(name) => format!("WSL ({name})"),
            TargetEnvironmentV1::ExecInsideOci => "inside OCI container".into(),
            TargetEnvironmentV1::PerJobOci => "OCI container per job".into(),
        };
        lines.push(format!("  Environment: {environment}"));
        lines.push(format!(
            "  Sudo: {}",
            if caps.adapters.iter().any(|a| a == "sudo") {
                "permitted by runner; account sudo policy applies"
            } else {
                "not advertised by runner"
            }
        ));
        lines.push(format!(
            "  Ready: {}",
            if caps.backend_ready { "yes" } else { "no" }
        ));
        if let Some(reason) = caps.unavailable_reason {
            lines.push(format!("  Reason: {reason}"));
        }
        if caps.profiles.is_empty() {
            lines.push("  Profiles: none".into());
        }
        for profile in caps.profiles {
            let g = profile.guarantees;
            lines.push(format!("  Profile: {}", profile.id));
            lines.push(format!("    Provider: {}", g.provider));
            lines.push(format!(
                "    Filesystem: {}; network: {}",
                word(&g.filesystem),
                word(&g.network)
            ));
            lines.push(format!(
                "    Descendants: {}; restart survival: {}",
                word(&g.descendant_scope),
                word(&g.restart_survival)
            ));
            lines.push(format!(
                "    Resource limits: {}",
                resources(&g.resource_limits)
            ));
            if let Some(id) = g.filesystem_policy_id {
                lines.push(format!("    Filesystem policy: {id}"));
            }
            if let Some(id) = g.proxy_id {
                lines.push(format!("    Network proxy: {id}"));
            }
        }
        lines.push(format!(
            "  Adapters: {}",
            if caps.adapters.is_empty() {
                "none".into()
            } else {
                caps.adapters.join(", ")
            }
        ));
        lines.push(format!(
            "  Limits: execution {}; output {}; stdin {}",
            if caps.max_execution_timeout_ms == 0 {
                "unlimited".into()
            } else {
                duration(caps.max_execution_timeout_ms)
            },
            bytes(caps.max_output_bytes),
            bytes(caps.max_stdin_bytes)
        ));
        lines.push(format!(
            "  Retention: requests {}; output {}",
            if caps.request_retention_ms == 0 {
                "unbounded".into()
            } else {
                duration(caps.request_retention_ms)
            },
            if caps.output_retention_ms == 0 {
                "unbounded".into()
            } else {
                duration(caps.output_retention_ms)
            }
        ));
    }
    Ok(lines.join("\n"))
}

fn word(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.replace('_', " ")))
        .unwrap_or_else(|| "unknown".into())
}

fn bytes(value: u64) -> String {
    for (scale, unit) in [(1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")] {
        if value >= scale {
            return if value.is_multiple_of(scale) {
                format!("{} {unit}", value / scale)
            } else {
                format!("{:.1} {unit}", value as f64 / scale as f64)
            };
        }
    }
    format!("{value} bytes")
}

fn duration(ms: u64) -> String {
    for (scale, unit) in [
        (86400000, "day"),
        (3600000, "hour"),
        (60000, "minute"),
        (1000, "second"),
    ] {
        if ms >= scale && ms.is_multiple_of(scale) {
            let count = ms / scale;
            return format!("{count} {unit}{}", if count == 1 { "" } else { "s" });
        }
    }
    format!("{ms} ms")
}

fn resources(value: &ResourceLimitsV1) -> String {
    let mut limits = Vec::new();
    if let Some(cpu) = value.cpu_millis_per_second {
        limits.push(format!("CPU {cpu} ms/s"));
    }
    if let Some(memory) = value.memory_bytes {
        limits.push(format!("memory {}", bytes(memory)));
    }
    if let Some(processes) = value.processes {
        limits.push(format!("{processes} processes"));
    }
    if let Some(file) = value.file_bytes {
        limits.push(format!("file size {}", bytes(file)));
    }
    if limits.is_empty() {
        "none".into()
    } else {
        limits.join(", ")
    }
}
