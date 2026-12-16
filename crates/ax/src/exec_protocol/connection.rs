#[cfg(unix)]
use ax_runtime::sdk::{PathInfo, PathRemote};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ConnectionInfo {
    pub state: String,
    pub transport: Option<String>,
    pub remote_address: Option<String>,
    pub relay_url: Option<String>,
    pub rtt_ms: Option<f64>,
    pub observed_at_ms: u64,
    pub error: Option<String>,
}

impl ConnectionInfo {
    pub(crate) fn idle() -> Self {
        Self {
            state: "not_connected".into(),
            transport: None,
            remote_address: None,
            relay_url: None,
            rtt_ms: None,
            observed_at_ms: super::now_ms(),
            error: None,
        }
    }

    pub(crate) fn unavailable(message: impl Into<String>) -> Self {
        Self {
            state: "unknown".into(),
            error: Some(message.into()),
            ..Self::idle()
        }
    }

    #[cfg(unix)]
    pub(crate) fn snapshot(connection: &ax_runtime::sdk::rpc::RpcConnection) -> Self {
        Self::from_path(connection.is_open(), connection.selected_path())
    }

    #[cfg(unix)]
    fn from_path(open: bool, path: Option<PathInfo>) -> Self {
        let mut info = Self {
            state: if open { "connected" } else { "disconnected" }.into(),
            ..Self::idle()
        };
        if !open {
            return info;
        }
        if let Some(path) = path {
            match path.remote {
                PathRemote::Direct(address) => {
                    info.transport = Some("direct".into());
                    // A socket address prints an IPv6 host in brackets.
                    info.remote_address = Some(address.to_string());
                }
                PathRemote::Relay(url) => {
                    info.transport = Some("relay".into());
                    info.relay_url = Some(url);
                }
                PathRemote::Other(_) => {
                    info.transport = Some("other".into());
                }
            }
            info.rtt_ms = path.rtt_micros.map(|rtt| rtt as f64 / 1000.0);
        }
        info
    }

    pub(crate) fn label(&self) -> String {
        match (self.state.as_str(), self.transport.as_deref()) {
            ("connected", Some(route)) => format!("connected ({route})"),
            _ => self.state.replace('_', " "),
        }
    }
}
