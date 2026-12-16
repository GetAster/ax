use super::*;

pub(super) type WatchProducer = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// In-process watch events produced by [`ExecService::watch`]. The stream ends
/// after terminal output is delivered, on the watch idle deadline, or on the
/// first error item. Dropping the stream releases its watch permit.
pub struct WatchStream {
    pub(super) receiver: mpsc::Receiver<Result<JobEventV1, ExecErrorV1>>,
    pub(super) producer: Option<WatchProducer>,
}

impl WatchStream {
    /// The next watch event. `None` means the watch ended normally.
    pub async fn next(&mut self) -> Option<Result<JobEventV1, ExecErrorV1>> {
        loop {
            let Some(producer) = self.producer.as_mut() else {
                return self.receiver.recv().await;
            };
            tokio::select! {
                event = self.receiver.recv() => return event,
                () = producer.as_mut() => { self.producer.take(); },
            }
        }
    }
}

impl ExecService {
    pub(super) fn watch_permit(&self, caller: &str) -> Result<WatchPermit, ExecErrorV1> {
        let mut watchers = self.watchers.lock().map_err(|_| {
            error(
                ExecErrorCodeV1::Internal,
                "watch admission state unavailable",
            )
        })?;
        let total: usize = watchers.values().sum();
        if total >= MAX_WATCHES
            || watchers.get(caller).copied().unwrap_or(0) >= MAX_WATCHES_PER_CALLER
        {
            return Err(error(
                ExecErrorCodeV1::ResourceExhausted,
                "too many concurrent Exec watches",
            ));
        }
        *watchers.entry(caller.to_owned()).or_default() += 1;
        Ok(WatchPermit {
            watchers: self.watchers.clone(),
            caller: caller.to_owned(),
        })
    }
    pub(super) async fn wait_for_watch_change(
        &self,
        caller: &ExecCaller,
        job: &JobRefV1,
        status: Option<&JobStatusV1>,
        changes: &mut dyn RuntimeChanges,
        deadline: Instant,
    ) -> Result<(), ExecErrorV1> {
        loop {
            if Instant::now() >= deadline {
                let mut failure = error(
                    ExecErrorCodeV1::DeadlineExceeded,
                    "Exec watch idle; resume from the last cursor",
                );
                failure.retryable = true;
                failure.retry_after_ms = Some(10);
                return Err(failure);
            }
            tokio::select! {
                changed = changes.changed() => return changed,
                _ = tokio::time::sleep(Duration::from_secs(1).min(deadline.saturating_duration_since(Instant::now()))) => (),
            }
            caller.check_expiry()?;
            let authority = status
                .map(|status| Self::job_authority(caller, status))
                .unwrap_or_else(|| caller.authority());
            self.authorize_as(&authority, &job.target_id, ExecOperationV1::Watch)
                .await?;
            self.authorize_as(&authority, &job.target_id, ExecOperationV1::Output)
                .await?;
        }
    }

    /// Public in-process watch. Events are produced by the same decision loop
    /// as the RPC watch; an admission or authorization failure is the stream's
    /// error item, matching the RPC's single error frame.
    pub fn watch(&self, caller: ExecCaller, request: WatchRequestV1) -> WatchStream {
        let (sink, receiver) = mpsc::channel(WATCH_EVENT_BUFFER);
        let service = self.clone();
        // The stream owns its producer, as the RPC watch owns its decision
        // future. Dropping it releases the service/ledger synchronously.
        let producer = Box::pin(async move {
            service.watch_events(Ok(caller), request, sink).await;
        });
        WatchStream {
            receiver,
            producer: Some(producer),
        }
    }
    /// The RPC watch surface: frame the shared decision loop's events and end
    /// the stream with an OK trailer once the loop finishes.
    pub(super) async fn watch_rpc(
        &self,
        caller: Result<ExecCaller, ExecErrorV1>,
        request: &[u8],
        call: Call,
    ) {
        let request: WatchRequestV1 = match serde_json::from_slice(request).ok() {
            Some(v) => v,
            None => {
                finish_status(call, StatusCode::InvalidArgument, "invalid watch request").await;
                return;
            }
        };
        let (sink, mut events) = mpsc::channel(WATCH_EVENT_BUFFER);
        let decisions = self.watch_events(caller, request, sink);
        tokio::pin!(decisions);
        loop {
            tokio::select! {
                () = &mut decisions => {
                    // The decision loop dropped the sink; drain events it had
                    // already produced before ending the RPC.
                    while let Some(message) = events.recv().await {
                        match send_watch_frame(&call, &message).await {
                            Ok(true) => {}
                            Ok(false) => return,
                            Err(()) => {
                                finish_status(call, StatusCode::Internal, "Exec encoding failed").await;
                                return;
                            }
                        }
                    }
                    break;
                }
                message = events.recv() => {
                    let Some(message) = message else { break };
                    match send_watch_frame(&call, &message).await {
                        Ok(true) => {}
                        Ok(false) => return,
                        Err(()) => {
                            finish_status(call, StatusCode::Internal, "Exec encoding failed").await;
                            return;
                        }
                    }
                }
            }
        }
        let _ = call.finish(&RpcStatus::ok()).await;
    }
    /// The one watch decision loop. It owns the watch permit, subscribes to
    /// runtime changes, rechecks authority throughout streaming, and reports
    /// terminal completion only when all output is delivered.
    pub(super) async fn watch_events(
        &self,
        caller: Result<ExecCaller, ExecErrorV1>,
        request: WatchRequestV1,
        sink: mpsc::Sender<Result<JobEventV1, ExecErrorV1>>,
    ) {
        // A watch denial is sent as an in-stream error frame, so it never
        // reaches the unary result path in `dispatch`. Every failure send below
        // records a permission denial through the same helper.
        let labels: Option<(String, String)> = caller.as_ref().ok().map(|caller| {
            (
                caller.id().to_owned(),
                caller.edge().unwrap_or(caller.id()).to_owned(),
            )
        });
        let record = |failure: &ExecErrorV1| {
            record_refusal(
                "watch",
                labels
                    .as_ref()
                    .map(|(caller_id, actor)| (caller_id.as_str(), actor.as_str())),
                failure,
            );
        };
        let (caller, _permit) = match caller {
            Ok(caller) => match self.watch_permit(caller.id()) {
                Ok(permit) => (caller, permit),
                Err(failure) => {
                    record(&failure);
                    let _ = sink.send(Err(failure)).await;
                    return;
                }
            },
            Err(failure) => {
                record(&failure);
                let _ = sink.send(Err(failure)).await;
                return;
            }
        };
        if let Err(failure) =
            self.precheck(caller.id(), &request.job.target_id, ExecOperationV1::Watch)
        {
            record(&failure);
            let _ = sink.send(Err(failure)).await;
            return;
        }
        // Subscribe before the snapshot; generations preserve changes concurrent with reads.
        let subscription = self.runtime.subscribe(&request.job).await;
        let (mut changes, subscription_error) = match subscription {
            Ok(changes) => (changes, None),
            Err(failure) => (None, Some(failure)),
        };
        let mut cursor = request.cursor;
        let mut previous = None;
        let mut last_progress = Instant::now();
        let mut recovery_until = None;
        loop {
            if last_progress.elapsed() >= WATCH_IDLE_TIMEOUT {
                let mut failure = error(
                    ExecErrorCodeV1::DeadlineExceeded,
                    "Exec watch idle; resume from the last cursor",
                );
                failure.retryable = true;
                failure.retry_after_ms = Some(10);
                record(&failure);
                let _ = sink.send(Err(failure)).await;
                return;
            }
            if let Some(changes) = changes.as_mut() {
                changes.mark_seen();
            }
            let step = async {
                let status = self
                    .owned(&caller, &request.job, ExecOperationV1::Watch)
                    .await?;
                // Output authority is independently required for output bytes.
                self.authorize_as(
                    &Self::job_authority(&caller, &status),
                    &request.job.target_id,
                    ExecOperationV1::Output,
                )
                .await?;
                if let Some(failure) = &subscription_error {
                    return Err(failure.clone());
                }
                let page = self
                    .runtime
                    .output(&OutputRequestV1 {
                        job: request.job.clone(),
                        cursor,
                        max_bytes: MAX_PAGE_BYTES,
                    })
                    .await?;
                Ok::<_, ExecErrorV1>((status, page))
            }
            .await;
            let (status, page) = match step {
                Ok(v) => {
                    recovery_until = None;
                    v
                }
                Err(mut e) => {
                    if e.code == ExecErrorCodeV1::SupervisorUnavailable
                        && e.retryable
                        && let Some(changes) = changes.as_mut()
                    {
                        match self
                            .wait_for_watch_change(
                                &caller,
                                &request.job,
                                previous.as_ref(),
                                changes.as_mut(),
                                *recovery_until.get_or_insert_with(|| {
                                    Instant::now() + Duration::from_secs(15)
                                }),
                            )
                            .await
                        {
                            Ok(()) => continue,
                            Err(failure) => e = failure,
                        }
                    }
                    record(&e);
                    let _ = sink.send(Err(e)).await;
                    return;
                }
            };
            let had_output = !page.chunks.is_empty();
            let authority = Self::job_authority(&caller, &status);
            for chunk in page.chunks {
                let authorized = async {
                    caller.check_expiry()?;
                    self.authorize_as(&authority, &request.job.target_id, ExecOperationV1::Watch)
                        .await?;
                    self.authorize_as(&authority, &request.job.target_id, ExecOperationV1::Output)
                        .await
                }
                .await;
                if let Err(failure) = authorized {
                    record(&failure);
                    let _ = sink.send(Err(failure)).await;
                    return;
                }
                cursor = chunk.sequence.saturating_add(1);
                if sink.send(Ok(JobEventV1::OutputChunk(chunk))).await.is_err() {
                    return;
                }
                last_progress = Instant::now();
            }
            if previous.as_ref() != Some(&status) {
                if sink
                    .send(Ok(JobEventV1::StateChanged(Box::new(status.clone()))))
                    .await
                    .is_err()
                {
                    return;
                }
                last_progress = Instant::now();
                previous = Some(status.clone());
            }
            if status.state.is_terminal() && cursor >= status.output_cursor {
                return;
            }
            if had_output {
                continue;
            }
            if let Some(changes) = changes.as_mut() {
                if let Err(failure) = self
                    .wait_for_watch_change(
                        &caller,
                        &request.job,
                        previous.as_ref(),
                        changes.as_mut(),
                        last_progress + WATCH_IDLE_TIMEOUT,
                    )
                    .await
                {
                    record(&failure);
                    let _ = sink.send(Err(failure)).await;
                    return;
                }
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

/// Write one framed watch event. `Ok(false)` means the RPC peer is gone;
/// `Err(())` means the event could not be encoded.
pub(super) async fn send_watch_frame(
    call: &Call,
    message: &Result<JobEventV1, ExecErrorV1>,
) -> Result<bool, ()> {
    let Ok(bytes) = serde_json::to_vec(message) else {
        return Err(());
    };
    Ok(call.send(bytes).await.is_ok())
}
