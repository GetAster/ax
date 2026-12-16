//! Windows local named-pipe transport.
//!
//! The server creates every pipe instance with a DACL restricted to the
//! intended account, LocalSystem and Administrators, and with
//! `PIPE_REJECT_REMOTE_CLIENTS` so the endpoint is not reachable remotely. A
//! client that cannot have created a peer under that descriptor is rejected by
//! impersonating it and comparing its token user SID with the configured
//! principal. The client likewise verifies the server process token SID, which
//! is the Windows equivalent of the Unix socket-owner check.
//!
//! The pipe name is derived from the private per-install discovery secret as
//! well as the configured endpoint path, so another account cannot pre-create
//! (squat) the name before the service starts.

use super::{Endpoint, LocalHandler};
use super::{Server, read, write};
use crate::messaging::provisioning::{DISCOVERY_VERSION, Discovery, MessagingConfig};
use crate::platform::principal::PlatformPrincipal;
use crate::platform::windows::{
    impersonated_client_sid, pipe_name_for, pipe_security_sddl, pipe_server_sid,
    security_attributes, security_descriptor,
};
use aster_diagnostics::{Error, ErrorKind, Result};
use serde_json::Value;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, HANDLE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

/// How long a client waits for a listening instance before reporting the
/// service busy, and how often it retries the open.
const PIPE_BUSY_RETRY: Duration = Duration::from_millis(50);
const PIPE_BUSY_DEADLINE: Duration = Duration::from_secs(5);

fn handle_of<T: AsRawHandle>(value: &T) -> HANDLE {
    value.as_raw_handle() as HANDLE
}

fn window_principal(principal: &PlatformPrincipal) -> Result<&str> {
    principal.windows_sid().ok_or_else(|| {
        Error::new(
            ErrorKind::Denied,
            "messaging endpoint principal is not a Windows SID",
        )
    })
}

/// Read the private discovery record the host configuration names. A record
/// from before the pipe secret describes no unguessable endpoint, so it is
/// refused instead of being served under the legacy deterministic name.
pub(super) fn endpoint_from_config(config: &MessagingConfig) -> Result<Endpoint> {
    let bytes = crate::files::read_bounded(&config.discovery_file, 65536, true).map_err(
        |error| {
            Error::usage(format!(
                "the messaging discovery record {} is unavailable: {error}; run `ax admin setup` on an owner-managed machine, or redeploy this host (deploy-managed hosts refuse local setup)",
                config.discovery_file.display()
            ))
        },
    )?;
    let discovery: Discovery = serde_json::from_slice(&bytes)?;
    discovery.ensure_supported_version()?;
    if discovery.version < DISCOVERY_VERSION {
        return Err(Error::usage(
            "the messaging discovery record predates the protected local pipe format: re-run `ax admin setup` on an owner-managed machine, or redeploy this host (deploy-managed hosts refuse local setup)",
        ));
    }
    if discovery.registration_socket != config.registration_socket {
        return Err(Error::new(
            ErrorKind::Denied,
            "the messaging discovery record names another local endpoint; explicit migration is required",
        ));
    }
    Ok(Endpoint::new(
        config.registration_socket.clone(),
        Some(discovery.pipe_secret_bytes()?.to_vec()),
    ))
}

fn create_instance(name: &str, sddl: &str, first: bool) -> Result<NamedPipeServer> {
    let descriptor = security_descriptor(sddl)?;
    let mut attributes = security_attributes(&descriptor);
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: `attributes` points at a live SECURITY_ATTRIBUTES whose
    // descriptor stays alive until the instance is created. Windows copies the
    // descriptor into the pipe object.
    let created = unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
        )
    };
    created.map_err(|error| {
        // FILE_FLAG_FIRST_PIPE_INSTANCE reports ERROR_ACCESS_DENIED when the
        // name already exists. The name derives from a private per-install
        // secret, so this is a diagnostic that another endpoint of this
        // install is already serving, not the security boundary: a squatter
        // cannot guess the name to collide with it.
        if first && error.raw_os_error() == Some(5) {
            Error::usage("messaging service already running")
        } else {
            Error::new(
                ErrorKind::Failure,
                format!("cannot create local messaging pipe {name}: {error}"),
            )
        }
    })
}

/// Open the endpoint pipe, retrying while every instance is connected.
///
/// Windows reports `ERROR_PIPE_BUSY` when no listening instance is available.
/// The server accepts a connection before it creates its replacement, so a
/// concurrent client can observe exactly that window even though the service
/// is healthy. The open is retried at a fixed interval against a deadline
/// (tokio documents this loop; `WaitNamedPipe` would block the runtime).
async fn connect_within(
    name: &str,
    retry: Duration,
    deadline: Duration,
) -> Result<NamedPipeClient> {
    let deadline = tokio::time::Instant::now() + deadline;
    loop {
        match ClientOptions::new().open(name) {
            Ok(client) => return Ok(client),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(Error::new(
                        ErrorKind::Unavailable,
                        "local messaging service is busy: every endpoint instance stayed connected past the retry deadline; retry the command",
                    ));
                }
                tokio::time::sleep(retry).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) async fn call(endpoint: &Endpoint, request: &Value) -> Result<Value> {
    let name = pipe_name_for(endpoint.path(), endpoint.pipe_secret()?);
    let mut client = connect_within(&name, PIPE_BUSY_RETRY, PIPE_BUSY_DEADLINE).await?;
    // The local transport is same-account: verify that the process that
    // answered really runs as this account, which is the Windows equivalent of
    // comparing the Unix socket owner with the connected peer uid.
    let expected = PlatformPrincipal::current()?;
    // SAFETY: `client` is a live connected named-pipe client; `handle_of`
    // forwards its raw handle, which stays open for this call.
    let server = unsafe { pipe_server_sid(handle_of(&client)) }?;
    let server = PlatformPrincipal::windows(&server)?;
    if !expected.admits(&server) {
        return Err(Error::new(
            ErrorKind::Denied,
            "messaging service owner changed",
        ));
    }
    write(&mut client, request).await?;
    let reply = tokio::time::timeout(Duration::from_secs(40), read(&mut client))
        .await
        .map_err(|_| {
            Error::new(
                ErrorKind::Unavailable,
                "local messaging outcome uncertain; reconcile with the original message ID",
            )
        })??;
    super::decode_reply(&reply)
}

pub(super) fn start(config: &MessagingConfig, handler: Arc<dyn LocalHandler>) -> Result<Server> {
    let sid = window_principal(&config.registration_principal)?.to_owned();
    let expected = PlatformPrincipal::windows(&sid)?;
    let sddl = pipe_security_sddl(&sid)?;
    let endpoint = endpoint_from_config(config)?;
    let name = pipe_name_for(endpoint.path(), endpoint.pipe_secret()?);
    let first = create_instance(&name, &sddl, true)?;
    let (stop, mut stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        let mut requests = tokio::task::JoinSet::new();
        let mut server = first;
        loop {
            tokio::select! {
                _ = stopped.changed() => break,
                Some(_) = requests.join_next(), if !requests.is_empty() => {},
                accepted = server.connect() => {
                    if accepted.is_err() { break; }
                    // Keep one listening instance available before handing the
                    // connected one to a request task.
                    let next = match create_instance(&name, &sddl, false) {
                        Ok(server) => server,
                        Err(_) => break,
                    };
                    let connected = std::mem::replace(&mut server, next);
                    let handler = handler.clone();
                    let expected = expected.clone();
                    requests.spawn(handle_client(connected, handler, expected));
                }
            }
        }
        while requests.join_next().await.is_some() {}
        // Dropping `server` closes the listening instance; connected instances
        // close when their request task finishes.
    });
    Ok(Server::from_parts(stop, task))
}

async fn handle_client(
    mut pipe: NamedPipeServer,
    handler: Arc<dyn LocalHandler>,
    expected: PlatformPrincipal,
) {
    let request = match tokio::time::timeout(Duration::from_secs(10), read(&mut pipe)).await {
        Ok(Ok(value)) => value,
        _ => return,
    };
    // Windows requires a completed pipe operation before impersonation, so the
    // framed request is read first. No request is handled before this check,
    // and impersonation never spans an await (see the helper).
    // SAFETY: `pipe` is the live server end of the connected pipe, and the
    // request read above completed, so impersonation has a client operation to
    // observe; the call does not cross an await.
    let admitted = match unsafe { impersonated_client_sid(handle_of(&pipe)) } {
        Ok(sid) => PlatformPrincipal::windows(&sid).is_ok_and(|peer| expected.admits(&peer)),
        Err(_) => false,
    };
    if !admitted {
        let denial = Error::new(
            ErrorKind::Denied,
            "local messaging account is not authorized",
        )
        .to_json();
        let _ = tokio::time::timeout(Duration::from_secs(1), write(&mut pipe, &denial)).await;
        return;
    }
    let result = handler.dispatch(request).await;
    let reply = match result {
        Ok(value) => serde_json::json!({"result": value}),
        Err(error) => error.to_json(),
    };
    let _ = write(&mut pipe, &reply).await;
}
