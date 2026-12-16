//! Text rendering of job output and status: decoded output bytes, a bounded
//! tail of lines, and the one-line job summary shared by `ax exec status`
//! and the closing line of a `--tail` read.
use super::{Method, bootstrap_call, invocation};
use aster_cli_kit::{Ctx, Result};
use aster_exec_client::{
    JobRefV1, JobStatusV1, MAX_PAGE_BYTES, OutputChunkV1, OutputPageV1, OutputRequestV1,
    OutputStreamV1,
};
use std::collections::VecDeque;
use std::io::{IsTerminal, Write};

/// Output frames the first backward tail window covers; each further window
/// doubles it until enough lines are found or the retained head is reached.
const FIRST_TAIL_FRAMES: u64 = 4;

/// Render remote output safely on terminals and preserve bytes in pipes and files.
pub(super) struct Output {
    terminals: [bool; 2],
    pending: [Vec<u8>; 2],
}

impl Output {
    pub(super) fn new() -> Self {
        Self {
            terminals: [
                std::io::stdout().is_terminal(),
                std::io::stderr().is_terminal(),
            ],
            pending: Default::default(),
        }
    }

    pub(super) fn write(&mut self, stream: OutputStreamV1, bytes: &[u8]) -> std::io::Result<()> {
        match stream {
            OutputStreamV1::Stdout => self.write_to(0, std::io::stdout().lock(), bytes),
            OutputStreamV1::Stderr => self.write_to(1, std::io::stderr().lock(), bytes),
        }
    }

    fn write_to(&mut self, index: usize, mut out: impl Write, bytes: &[u8]) -> std::io::Result<()> {
        if self.terminals[index] {
            let pending = &mut self.pending[index];
            let mut joined = std::mem::take(pending);
            let input = if joined.is_empty() {
                bytes
            } else {
                joined.extend_from_slice(bytes);
                &joined
            };
            render_terminal(&mut out, input, pending)?;
        } else {
            out.write_all(bytes)?;
        }
        out.flush()
    }

    /// Finish an output page or watch, or break continuity at a cursor gap.
    pub(super) fn finish(&mut self) -> std::io::Result<()> {
        if !self.pending[0].is_empty() {
            self.pending[0].clear();
            self.write(OutputStreamV1::Stdout, "\u{fffd}".as_bytes())?;
        }
        if !self.pending[1].is_empty() {
            self.pending[1].clear();
            self.write(OutputStreamV1::Stderr, "\u{fffd}".as_bytes())?;
        }
        Ok(())
    }
}

fn render_terminal(
    out: &mut impl Write,
    bytes: &[u8],
    pending: &mut Vec<u8>,
) -> std::io::Result<()> {
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        let mut start = 0;
        for (index, c) in valid.char_indices() {
            if c.is_control() && !matches!(c, '\n' | '\t') {
                out.write_all(&valid.as_bytes()[start..index])?;
                write!(out, "{}", c.escape_default())?;
                start = index + c.len_utf8();
            }
        }
        out.write_all(&valid.as_bytes()[start..])?;
        let invalid = chunk.invalid();
        if !invalid.is_empty() {
            if std::str::from_utf8(invalid).is_err_and(|error| error.error_len().is_none())
                && std::ptr::eq(invalid.as_ptr_range().end, bytes.as_ptr_range().end)
            {
                pending.extend_from_slice(invalid);
            } else {
                out.write_all("\u{fffd}".as_bytes())?;
            }
        }
    }
    Ok(())
}

/// One output line: the bytes up to and including a `\n`, or a final
/// unterminated line. Lines are split per stream, so a stdout line is never
/// cut by stderr output written between its parts.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Line {
    pub stream: OutputStreamV1,
    pub bytes: Vec<u8>,
    /// The line may have started before the bytes this buffer saw.
    headless: bool,
    /// Order of the line's last byte across both streams.
    last: u64,
}

/// The last `limit` lines of a job's output. Memory is bounded by `limit`
/// lines plus one unterminated line per stream; output is not UTF-8 checked.
pub(super) struct TailLines {
    limit: usize,
    complete: VecDeque<Line>,
    pending: [Option<Line>; 2],
    /// Whether a line has started on each stream since the buffer began.
    started: [bool; 2],
    clock: u64,
}

impl TailLines {
    /// `from_start` says the first bytes of each stream begin a line: the
    /// buffer starts at the beginning of the job's output, or at the oldest
    /// retained output, before which nothing can be read.
    pub(super) fn new(limit: usize, from_start: bool) -> Self {
        Self {
            limit,
            complete: VecDeque::new(),
            pending: [None, None],
            started: [from_start; 2],
            clock: 0,
        }
    }

    pub(super) fn push(&mut self, stream: OutputStreamV1, bytes: &[u8]) {
        let index = match stream {
            OutputStreamV1::Stdout => 0,
            OutputStreamV1::Stderr => 1,
        };
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            self.clock += 1;
            let headless = !self.started[index];
            self.started[index] = true;
            let line = self.pending[index].get_or_insert_with(|| Line {
                stream,
                bytes: Vec::new(),
                headless,
                last: 0,
            });
            line.bytes.extend_from_slice(piece);
            line.last = self.clock;
            if piece.ends_with(b"\n")
                && let Some(line) = self.pending[index].take()
            {
                self.complete.push_back(line);
                if self.complete.len() > self.limit {
                    self.complete.pop_front();
                }
            }
        }
    }

    fn ordered(&self) -> Vec<&Line> {
        let mut lines: Vec<&Line> = self
            .complete
            .iter()
            .chain(self.pending.iter().flatten())
            .collect();
        lines.sort_by_key(|line| line.last);
        let skip = lines.len().saturating_sub(self.limit);
        lines.split_off(skip)
    }

    /// Whether the last `limit` lines are all whole lines seen from their
    /// first byte, so an earlier window cannot change them.
    pub(super) fn is_complete(&self) -> bool {
        let lines = self.ordered();
        lines.len() == self.limit && lines.iter().all(|line| !line.headless)
    }

    /// The last `limit` lines in the order their last bytes were written.
    pub(super) fn into_lines(self) -> Vec<Line> {
        let mut lines: Vec<Line> = self
            .complete
            .into_iter()
            .chain(self.pending.into_iter().flatten())
            .collect();
        lines.sort_by_key(|line| line.last);
        let skip = lines.len().saturating_sub(self.limit);
        lines.split_off(skip)
    }
}

pub(super) fn write_lines(lines: Vec<Line>) -> std::io::Result<()> {
    let mut output = Output::new();
    for line in lines {
        output.write(line.stream, &line.bytes)?;
    }
    output.finish()
}

/// Milliseconds the job ran: from start (or acceptance when it never
/// started) to finish. A job without a finish time has no duration yet.
pub(super) fn duration_ms(status: &JobStatusV1) -> Option<u64> {
    let finished = status.finished_at_ms?;
    Some(finished.saturating_sub(status.started_at_ms.unwrap_or(status.accepted_at_ms)))
}

pub(super) fn format_duration(ms: u64) -> String {
    format!("{}.{:03}s", ms / 1000, ms % 1000)
}

/// The one-line job summary. Fields are `;`-separated in a fixed order and
/// absent fields are left out:
///
/// `job ID: [output idle; ]STATE[; exit N][; signal N][; reason CODE][; duration S.MMMs][; next cursor N]; host HOST`
///
/// STATE is the Exec state name; a job that is not terminal reads
/// `still STATE`. `output idle` and `next cursor` appear only when a wait
/// returned because output went quiet.
pub(super) fn status_line(status: &JobStatusV1, host: &str, idle_cursor: Option<u64>) -> String {
    let mut parts = Vec::new();
    if idle_cursor.is_some() {
        parts.push("output idle".to_string());
    }
    let state = serde_json::to_value(status.state)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    parts.push(if status.state.is_terminal() {
        state
    } else {
        format!("still {state}")
    });
    if let Some(code) = status.exit_code {
        parts.push(format!("exit {code}"));
    }
    if let Some(signal) = status.signal {
        parts.push(format!("signal {signal}"));
    }
    if let Some(reason) = status.reason_code.as_deref().filter(|r| !r.is_empty()) {
        parts.push(format!("reason {reason}"));
    }
    if let Some(ms) = duration_ms(status) {
        parts.push(format!("duration {}", format_duration(ms)));
    }
    if let Some(cursor) = idle_cursor {
        parts.push(format!("next cursor {cursor}"));
    }
    parts.push(format!("host {host}"));
    format!("job {}: {}", status.job.job_id, parts.join("; "))
}

/// The stderr line after a text output page that is not the whole retained
/// output: older output was dropped, or more output may follow the page.
pub(super) fn page_notice(job_id: &str, cursor: u64, page: &OutputPageV1) -> Option<String> {
    let head = page
        .chunks
        .first()
        .map(|chunk| chunk.sequence)
        .unwrap_or(page.next_cursor);
    let mut parts = Vec::new();
    if head > cursor {
        parts.push(missing_notice(head));
    }
    if !page.eof {
        parts.push(format!(
            "more output may follow; next cursor {}",
            page.next_cursor
        ));
    }
    (!parts.is_empty()).then(|| format!("job {job_id}: {}", parts.join("; ")))
}

pub(super) fn missing_notice(head: u64) -> String {
    format!("output before sequence {head} was not retained")
}

/// A tail read from retained output.
pub(super) struct Tail {
    pub status: JobStatusV1,
    pub lines: TailLines,
    /// The output cursor the read stopped at; a watch continues from here.
    pub end: u64,
    /// The retained head, when output before it was dropped and the tail
    /// reached it.
    pub missing_before: Option<u64>,
}

/// Read the last `limit` lines of the output retained up to the job's
/// current cursor. Windows grow backwards from that cursor, so a long job
/// transfers only about as much output as the tail needs.
pub(super) async fn read_tail(ctx: &Ctx, node: &str, job: &JobRefV1, limit: usize) -> Result<Tail> {
    let status: JobStatusV1 =
        serde_json::from_value(bootstrap_call(ctx, node, "status", job).await?)?;
    let end = status.output_cursor;
    let mut chunks: Vec<OutputChunkV1> = Vec::new();
    let mut start = end;
    let mut span = FIRST_TAIL_FRAMES;
    loop {
        let from = end.saturating_sub(span);
        let (mut older, head) = read_range(ctx, node, job, from, start).await?;
        older.append(&mut chunks);
        chunks = older;
        start = from;
        let at_head = from == 0 || head.is_some();
        let mut lines = TailLines::new(limit, at_head);
        for chunk in &chunks {
            lines.push(chunk.stream, &chunk.bytes);
        }
        if at_head || lines.is_complete() {
            return Ok(Tail {
                status,
                lines,
                end,
                missing_before: head,
            });
        }
        span = span.saturating_mul(2);
    }
}

/// Retained chunks with sequences in `from..until`, and the retained head
/// when the window slid past `from`.
async fn read_range(
    ctx: &Ctx,
    node: &str,
    job: &JobRefV1,
    from: u64,
    until: u64,
) -> Result<(Vec<OutputChunkV1>, Option<u64>)> {
    let mut chunks = Vec::new();
    let mut head = None;
    let mut cursor = from;
    while cursor < until {
        let page: OutputPageV1 = serde_json::from_value(
            crate::broker_client::call(
                ctx,
                invocation(
                    node.into(),
                    Method::Output,
                    OutputRequestV1 {
                        job: job.clone(),
                        cursor,
                        max_bytes: MAX_PAGE_BYTES,
                    },
                )?,
            )
            .await?,
        )?;
        if cursor == from {
            let first = page
                .chunks
                .first()
                .map(|chunk| chunk.sequence)
                .unwrap_or(page.next_cursor);
            head = (first > from).then_some(first);
        }
        let progressed = page.next_cursor > cursor;
        let lower = cursor;
        chunks.extend(
            page.chunks
                .into_iter()
                .filter(|chunk| chunk.sequence >= lower && chunk.sequence < until),
        );
        if !progressed {
            break;
        }
        cursor = page.next_cursor;
    }
    Ok((chunks, head))
}
