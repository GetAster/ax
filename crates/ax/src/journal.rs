//! Private, serialized local journal transactions. No locks across network calls.
pub(crate) mod jobs;
#[cfg(unix)]
use aster_cli_kit::ErrorKind;
use aster_cli_kit::{Ctx, Error, Result};
use fs2::FileExt;
use redb::{Database, TableDefinition};
use std::path::{Path, PathBuf};

// The private directory also protects the database's rename/reopen operations.
fn directory(home: &Path) -> Result<PathBuf> {
    let path = home.join("exec-jobs");
    std::fs::create_dir_all(home)?;
    #[cfg(unix)]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(not(unix))]
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(&path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let metadata = std::fs::symlink_metadata(&path)?;
    if !metadata.is_dir() {
        return Err(Error::usage(
            "job journal must be a directory, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != crate::platform::euid() || metadata.mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "job journal must be owned by this user with mode 0700",
            ));
        }
    }
    Ok(path)
}

fn private_file(path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(Error::usage("job journal files must be regular files"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != crate::platform::euid() || metadata.mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::Denied,
                "job journal files must be owned by this user with mode 0600",
            ));
        }
    }
    Ok(file)
}

// Serialize short local operations across processes. Never hold a lock over RPC.
#[track_caller]
pub(crate) fn with_table<T>(
    ctx: &Ctx,
    definition: TableDefinition<&str, &[u8]>,
    operation: impl FnOnce(&mut redb::Table<&str, &[u8]>) -> Result<T>,
) -> Result<T> {
    let started = std::time::Instant::now();
    let caller = std::panic::Location::caller();
    let dir = directory(&ctx.home)?;
    let lock = private_file(&dir.join("journal.lock"))?;
    lock.lock_exclusive()?;
    let locked = started.elapsed();
    let path = dir.join("jobs.redb");
    drop(private_file(&path)?);
    let db = Database::create(path)?;
    let opened = started.elapsed();
    let tx = db.begin_write()?;
    let value = {
        let mut table = tx.open_table(definition)?;
        operation(&mut table)?
    };
    let prepared = started.elapsed();
    tx.commit()?;
    let committed = started.elapsed();
    drop(db);
    tracing::debug!(
        target: "ax_exec_profile",
        source = %caller,
        lock_ms = locked.as_secs_f64() * 1000.0,
        open_ms = (opened - locked).as_secs_f64() * 1000.0,
        operation_ms = (prepared - opened).as_secs_f64() * 1000.0,
        commit_ms = (committed - prepared).as_secs_f64() * 1000.0,
        close_ms = (started.elapsed() - committed).as_secs_f64() * 1000.0,
        "local journal transaction"
    );
    Ok(value)
}
