use super::*;

/// Advance the forwarded cursor after an output chunk.
///
/// A chunk below the cursor is a replay of output already delivered. A chunk
/// above it is the retained window's head: the server clamps a page to that
/// head after dropping output the caller never saw, so the forwarded stream
/// continues there instead of failing, and the caller names the dropped range.
#[cfg(unix)]
pub(super) fn forward_chunk_cursor(cursor: u64, sequence: u64) -> Result<Option<u64>> {
    if sequence < cursor {
        return Ok(None);
    }
    sequence
        .checked_add(1)
        .map(Some)
        .ok_or_else(|| Error::usage("watch cursor overflow"))
}

#[cfg(unix)]
pub(super) async fn forward_watch(
    stream: &mut UnixStream,
    remotes: &Remotes,
    node: &str,
    request: aster_exec_client::WatchRequestV1,
) -> Result<Response> {
    use aster_exec_client::JobEventV1;
    let client = remotes.client(node).await?;
    let mut remote = match client.watch(&request).await {
        Ok(remote) => remote,
        Err(error) => {
            if pool::invalidates_connection(&error) {
                remotes.evict(&client).await;
            }
            return Err(client_error(error));
        }
    };
    write(stream, &json!({"protocol":1,"result":{"subscribed":true}})).await?;
    let (mut reader, mut writer) = stream.split();
    let mut probe = [0u8; 1];
    let mut cursor = request.cursor;
    let mut terminal = None;
    loop {
        let next = tokio::select! {
            _ = reader.read(&mut probe) => {
                return Err(Error::new(ErrorKind::Unavailable, "watch observer disconnected"));
            }
            next = remote.next() => next,
        };
        let event = match next {
            Some(Ok(event)) => event,
            Some(Err(error)) => {
                if pool::invalidates_connection(&error) {
                    remotes.evict(&client).await;
                }
                return Err(client_error(error));
            }
            None => {
                if terminal.is_some_and(|output_cursor| cursor >= output_cursor) {
                    return Ok(Response::Follow { finished: true });
                }
                return Err(Error::new(
                    ErrorKind::Unavailable,
                    "remote watch ended without complete terminal output; resume the existing job",
                ));
            }
        };
        match &event {
            JobEventV1::OutputChunk(chunk) => match forward_chunk_cursor(cursor, chunk.sequence)? {
                Some(next) => cursor = next,
                None => continue,
            },
            JobEventV1::StateChanged(status) => {
                if status.job != request.job {
                    return Err(Error::new(
                        ErrorKind::Failure,
                        "watch returned a different job",
                    ));
                }
                terminal = status.state.is_terminal().then_some(status.output_cursor);
            }
        }
        let reply = json!({"protocol":1,"result":{"event":event}});
        tokio::select! {
            _ = reader.read(&mut probe) => {
                return Err(Error::new(ErrorKind::Unavailable, "watch observer disconnected"));
            }
            result = write(&mut writer, &reply) => result?,
        }
    }
}
