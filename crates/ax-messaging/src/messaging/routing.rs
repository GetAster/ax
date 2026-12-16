//! Format-independent messaging timing constants.
//!
//! The experimental route records, control envelopes and peer scheduler are
//! removed with the v1 runtime swap. This module keeps only the shared clock
//! helper and the forwarding window that an enqueued v1 message advertises;
//! the sender-side forwarder in [`v1::forward`](crate::messaging::v1::forward)
//! applies its own per-peer backoff.

/// Forwarding window for an accepted message. The v1 message carries this
/// deadline and the sender-side forwarder stops handing it to a peer at the
/// earlier of this window and its signed `forward_until`.
pub(crate) const FORWARD_WINDOW_MS: u64 = 3 * 24 * 60 * 60 * 1000;

/// Wall-clock milliseconds used by the local host and CLI. Store transitions
/// use the host's injected clock where determinism matters.
pub use aster_exec::unix_millis as now_ms;

/// Human-readable forwarding deadline used by owner status output. It is
/// platform-neutral so the Windows CLI reports the same retained state.
pub fn format_deadline(deadline: u64) -> String {
    let now = now_ms();
    if deadline <= now {
        return "passed".into();
    }
    let seconds = (deadline - now).div_ceil(1000);
    if seconds >= 86400 {
        format!("in {}d {}h", seconds / 86400, (seconds % 86400) / 3600)
    } else if seconds >= 3600 {
        format!("in {}h", seconds / 3600)
    } else if seconds >= 60 {
        format!("in {}m", seconds / 60)
    } else {
        format!("in {seconds}s")
    }
}

/// Render a Unix millisecond timestamp as a compact UTC instant
/// (`YYYY-MM-DDTHH:MM:SSZ`). The CLI has no calendar dependency; the civil
/// conversion below is the standard days-to-date algorithm so human status and
/// watch output can name the same instant the structured form carries in
/// milliseconds.
pub fn format_time(ms: u64) -> String {
    let seconds = ms / 1000;
    let days = i64::try_from(seconds / 86_400).unwrap_or(i64::MAX);
    let (year, month, day) = civil_date(days);
    let day_seconds = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60
    )
}

/// Civil date for a count of days since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
fn civil_date(days: i64) -> (i64, u64, u64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = u64::try_from(days - era * 146_097).unwrap_or_default();
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = i64::try_from(year_of_era).unwrap_or_default() + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}
