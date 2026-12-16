//! Line-oriented deployment feedback. Never includes remote output or credentials.
use aster_cli_kit::Ctx;
use std::{future::Future, io::Write, time::Duration};
use tokio::time::{Instant, MissedTickBehavior};

pub(super) struct Progress {
    enabled: bool,
}

impl Progress {
    pub(super) fn new(ctx: &Ctx, quiet: bool) -> Self {
        Self {
            enabled: !quiet && !ctx.structured(),
        }
    }

    pub(super) fn note(&self, message: &'static str) {
        if self.enabled {
            write_line(message);
        }
    }

    pub(super) async fn stage<T>(
        &self,
        message: &'static str,
        future: impl Future<Output = T>,
    ) -> T {
        if !self.enabled {
            return future.await;
        }
        track(message, future, write_line).await
    }
}

fn write_line(message: &str) {
    // A closed stderr must not change the deployment outcome.
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{message}…");
    let _ = stderr.flush();
}

async fn track<T>(message: &str, future: impl Future<Output = T>, mut emit: impl FnMut(&str)) -> T {
    emit(message);
    let started = Instant::now();
    let mut reminders =
        tokio::time::interval_at(started + Duration::from_secs(15), Duration::from_secs(30));
    reminders.set_missed_tick_behavior(MissedTickBehavior::Skip);
    tokio::pin!(future);
    loop {
        tokio::select! {
            biased;
            result = &mut future => return result,
            _ = reminders.tick() => emit(&format!("Still waiting: {message} ({}s elapsed)", started.elapsed().as_secs())),
        }
    }
}
