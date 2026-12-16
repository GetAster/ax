use super::{Method, invocation};
use aster_cli_kit::{Ctx, Error, ErrorKind, Result};
use aster_exec_client::{JobRefV1, JobStatusV1, OutputPageV1, WatchRequestV1};
use std::time::Duration;
use tokio::time::Instant;

pub(super) fn parse_duration(value: &str) -> Result<Duration, String> {
    let (digits, scale) = if let Some(digits) = value.strip_suffix("ms") {
        (digits, 1)
    } else {
        let (digits, scale) = match value.as_bytes().last() {
            Some(b's') => (&value[..value.len() - 1], 1_000),
            Some(b'm') => (&value[..value.len() - 1], 60_000),
            Some(b'h') => (&value[..value.len() - 1], 3_600_000),
            _ => (value, 1_000),
        };
        (digits, scale)
    };
    let duration = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .filter(|n| *n > 0)
        .map(Duration::from_millis)
        .filter(|duration| Instant::now().checked_add(*duration).is_some());
    duration.ok_or_else(|| "use a positive duration, such as 500ms, 30s, 2m or 1h".into())
}

/// One watch snapshot with its retained-head context. The pushed stream omits
/// capture metadata; both the refusing and the tolerating forms need it.
struct SnapshotView {
    status: JobStatusV1,
    page: OutputPageV1,
    retained_head: Option<u64>,
}

async fn snapshot_view(ctx: &Ctx, node: &str, job: &JobRefV1, cursor: u64) -> Result<SnapshotView> {
    let snapshot = crate::broker_client::call(
        ctx,
        invocation(
            node.into(),
            Method::Watch,
            WatchRequestV1 {
                job: job.clone(),
                cursor,
            },
        )?,
    )
    .await?;
    let page: OutputPageV1 = serde_json::from_value(snapshot["output"].clone())?;
    let status: JobStatusV1 = serde_json::from_value(snapshot["status"].clone())?;
    if &status.job != job {
        return Err(Error::new(
            ErrorKind::Failure,
            "status returned a different job",
        ));
    }
    // The retained output window slides, so a page reports output that starts
    // after the requested cursor when older frames were dropped. Everything
    // still relevant is at or after that head; output the caller never saw
    // cannot be claimed inactive.
    let retained_head = page.chunks.first().map(|chunk| chunk.sequence).or_else(|| {
        (page.chunks.is_empty() && page.next_cursor > cursor).then_some(page.next_cursor)
    });
    Ok(SnapshotView {
        status,
        page,
        retained_head,
    })
}

/// The refusing form `exec wait` uses: it resumes from a cursor the caller
/// chose, so a cursor the retained window has slid past is refused and the
/// error names the retained head to resume from.
pub(super) async fn snapshot(
    ctx: &Ctx,
    node: &str,
    job: &JobRefV1,
    cursor: u64,
) -> Result<(JobStatusV1, bool)> {
    let view = snapshot_view(ctx, node, job, cursor).await?;
    if let Some(head) = view.retained_head.filter(|head| *head > cursor) {
        return Err(Error::new(
            ErrorKind::Failure,
            format!(
                "job {} output before cursor {} was not retained; retained output starts at {}; resume from that cursor; the job has not been cancelled",
                job.job_id, cursor, head
            ),
        ));
    }
    let caught_up = caught_up(&view, cursor);
    Ok((view.status, caught_up))
}

/// The tolerating form a watch attached by `exec run` uses: a slid cursor is
/// not an error. The event stream names the gap and re-bases the cursor;
/// refusing here would abort the watch and lose the remaining output and the
/// exit status, which no retry delay recovers.
/// Caught-up is only reported once the caller's cursor has actually reached
/// the job's, so a slid window can never be claimed inactive.
pub(super) async fn snapshot_tolerating_slid(
    ctx: &Ctx,
    node: &str,
    job: &JobRefV1,
    cursor: u64,
) -> Result<(JobStatusV1, bool)> {
    let view = snapshot_view(ctx, node, job, cursor).await?;
    let caught_up = caught_up(&view, cursor);
    Ok((view.status, caught_up))
}

fn caught_up(view: &SnapshotView, cursor: u64) -> bool {
    cursor >= view.status.output_cursor
        && view.page.chunks.is_empty()
        && cursor >= view.page.next_cursor
}

pub(super) struct OutputIdle {
    duration: Option<Duration>,
    deadline: Option<Instant>,
}

impl OutputIdle {
    pub(super) fn new(duration: Option<Duration>) -> Self {
        Self {
            duration,
            deadline: None,
        }
    }

    pub(super) fn catching_up(&mut self) {
        self.deadline = None;
    }

    pub(super) fn snapshot(&mut self, cursor: u64, head: u64) {
        if cursor >= head && self.deadline.is_none() {
            self.deadline = self.duration.map(|duration| Instant::now() + duration);
        }
    }

    pub(super) fn output(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() && self.deadline.is_some() {
            self.deadline = self.duration.map(|duration| Instant::now() + duration);
        }
    }

    pub(super) async fn elapsed(&self) {
        match self.deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }
}
