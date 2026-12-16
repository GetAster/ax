use super::*;
use fs2::FileExt;
use std::time::Instant;

fn database(error: turso::Error) -> Error {
    Error::new(ErrorKind::Failure, format!("job journal: {error}"))
}

pub(super) struct Store {
    pub(super) conn: turso::Connection,
    _db: turso::Database,
    _lock: crate::files::LockedFile,
    poisoned: bool,
}
impl Store {
    pub(super) async fn open(ctx: &Ctx) -> Result<Self> {
        let path = path(ctx)?;
        let dir = path.parent().unwrap();
        super::super::directory(&ctx.home)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            match std::fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
            let meta = std::fs::symlink_metadata(dir)?;
            if !meta.is_dir() || meta.uid() != crate::platform::euid() || meta.mode() & 0o077 != 0 {
                return Err(Error::new(
                    ErrorKind::Denied,
                    "job journal directory must be private and owned by this user",
                ));
            }
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir)?;
        let lock = super::super::private_file(&dir.join("jobs.lock"))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match lock.try_lock_exclusive() {
                Ok(()) => break,
                Err(e)
                    // Windows reports a held lock as a lock violation, not
                    // as "would block".
                    if (e.kind() == std::io::ErrorKind::WouldBlock
                        || e.raw_os_error() == fs2::lock_contended_error().raw_os_error())
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => {
                    return Err(unavailable(
                        "job journal is owned by another process; retry after the broker becomes ready",
                    ));
                }
            }
        }
        drop(super::super::private_file(&path)?);
        for suffix in ["-wal", "-shm"] {
            let side = PathBuf::from(format!("{}{suffix}", path.display()));
            if std::fs::symlink_metadata(&side).is_ok() {
                drop(super::super::private_file(&side)?);
            }
        }
        // Turso otherwise creates a WAL with its default file permissions.
        drop(super::super::private_file(&PathBuf::from(format!(
            "{}-wal",
            path.display()
        )))?);
        let db = turso::Builder::new_local(
            path.to_str()
                .ok_or_else(|| Error::usage("journal path must be UTF-8"))?,
        )
        .build()
        .await
        .map_err(database)?;
        let conn = db.connect().map_err(database)?;
        let mut mode = conn
            .query("PRAGMA journal_mode=WAL", ())
            .await
            .map_err(database)?;
        let row = mode
            .next()
            .await
            .map_err(database)?
            .ok_or_else(|| unavailable("journal mode unavailable"))?;
        if !row
            .get::<String>(0)
            .map_err(database)?
            .eq_ignore_ascii_case("wal")
        {
            return Err(unavailable("job journal requires WAL"));
        }
        while mode.next().await.map_err(database)?.is_some() {}
        drop(mode);
        conn.execute("PRAGMA synchronous=FULL", ())
            .await
            .map_err(database)?;
        // Turso exposes fullfsync only on Apple platforms.
        #[cfg(target_vendor = "apple")]
        conn.execute("PRAGMA fullfsync=ON", ())
            .await
            .map_err(database)?;
        for (pragma, expected) in [
            ("synchronous", 2),
            #[cfg(target_vendor = "apple")]
            ("fullfsync", 1),
        ] {
            let mut rows = conn
                .query(format!("PRAGMA {pragma}"), ())
                .await
                .map_err(database)?;
            let row = rows.next().await.map_err(database)?.ok_or_else(|| {
                unavailable(&format!("journal durability setting {pragma} unavailable"))
            })?;
            if row.get::<i64>(0).map_err(database)? != expected {
                return Err(unavailable(&format!(
                    "job journal durability setting {pragma} not effective"
                )));
            }
        }
        conn.execute_batch("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, caller TEXT NOT NULL, node TEXT NOT NULL, request_id TEXT NOT NULL, job_id TEXT, target_id TEXT, workspace TEXT NOT NULL, state TEXT, created_at_ms INTEGER NOT NULL, command TEXT NOT NULL, entry TEXT NOT NULL); CREATE INDEX IF NOT EXISTS jobs_caller_workspace ON jobs(caller,workspace); CREATE INDEX IF NOT EXISTS jobs_caller_job ON jobs(caller,job_id,node,target_id);").await.map_err(database)?;
        Ok(Self {
            conn,
            _db: db,
            _lock: crate::files::LockedFile(lock),
            poisoned: false,
        })
    }
    async fn entries(&self, sql: &str, params: Vec<turso::Value>) -> Result<Vec<Entry>> {
        let mut rows = self.conn.query(sql, params).await.map_err(database)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().await.map_err(database)? {
            out.push(serde_json::from_str(
                &row.get::<String>(0).map_err(database)?,
            )?);
        }
        Ok(out)
    }
    async fn get(&self, id: &str) -> Result<Entry> {
        self.entries(
            "SELECT entry FROM jobs WHERE id=?1",
            vec![id.to_owned().into()],
        )
        .await?
        .pop()
        .ok_or_else(|| Error::not_found("job journal entry missing"))
    }
    async fn save(&self, e: &Entry) -> Result<()> {
        let command = std::iter::once(e.request.executable.as_str())
            .chain(e.request.argv.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        let state = e
            .status
            .as_ref()
            .map(|s| serde_json::to_value(s.state))
            .transpose()?
            .and_then(|v| v.as_str().map(str::to_owned));
        let text = |v: Option<String>| v.map(turso::Value::Text).unwrap_or(turso::Value::Null);
        let values = vec![
            key(e).into(),
            e.caller.clone().into(),
            e.node.clone().into(),
            e.request.request_id.clone().into(),
            text(e.job.as_ref().map(|j| j.job_id.clone())),
            text(e.job.as_ref().map(|j| j.target_id.clone())),
            e.local_cwd.to_string_lossy().to_string().into(),
            text(state),
            turso::Value::Integer(
                i64::try_from(e.created_at_ms)
                    .map_err(|_| Error::usage("invalid journal timestamp"))?,
            ),
            command.into(),
            serde_json::to_string(e)?.into(),
        ];
        self.conn.execute("INSERT INTO jobs VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11) ON CONFLICT(id) DO UPDATE SET job_id=excluded.job_id,target_id=excluded.target_id,state=excluded.state,entry=excluded.entry",values).await.map_err(database)?;
        Ok(())
    }
    async fn apply(&self, command: Command) -> Result<Value> {
        match command {
            Command::Reserve { entry } => {
                let existing = self
                    .entries(
                        "SELECT entry FROM jobs WHERE id=?1",
                        vec![key(&entry).into()],
                    )
                    .await?;
                if let Some(existing) = existing.into_iter().next() {
                    if serde_json::to_value(&existing.request)?
                        != serde_json::to_value(&entry.request)?
                    {
                        return Err(Error::usage(
                            "request ID is already recorded with different arguments; recover the original request",
                        ));
                    }
                    return Ok(serde_json::to_value(existing)?);
                }
                self.save(&entry).await?;
                Ok(serde_json::to_value(entry)?)
            }
            Command::Get { id } => Ok(serde_json::to_value(self.get(&id).await?)?),
            Command::Horizon { id, until_ms } => {
                let mut e = self.get(&id).await?;
                if e.retry_until_ms.is_none() {
                    e.retry_until_ms = Some(until_ms);
                    self.save(&e).await?;
                }
                Ok(Value::Null)
            }
            Command::Attach { id, job } => {
                let mut e = self.get(&id).await?;
                if job.target_id != e.request.target_id
                    || e.job.as_ref().is_some_and(|old| old != &job)
                {
                    return Err(Error::usage(
                        "job reference conflicts with recorded request",
                    ));
                }
                e.job = Some(job);
                self.save(&e).await?;
                Ok(Value::Null)
            }
            Command::Observe {
                caller,
                node,
                status,
                at_ms,
            } => {
                let entries=self.entries("SELECT entry FROM jobs WHERE caller=?1 AND job_id=?2 AND node=?3 AND target_id=?4",vec![caller.into(),status.job.job_id.clone().into(),node.into(),status.job.target_id.clone().into()]).await?;
                for mut e in entries {
                    e.status = Some(*status.clone());
                    e.observed_at_ms = Some(at_ms);
                    self.save(&e).await?;
                }
                Ok(Value::Null)
            }
            Command::List {
                caller,
                cwd,
                job_id,
            } => {
                let (sql, params) = if let Some(job_id) = job_id {
                    (
                        "SELECT entry FROM jobs WHERE caller=?1 AND job_id=?2",
                        vec![caller.into(), job_id.into()],
                    )
                } else if let Some(cwd) = cwd {
                    (
                        "SELECT entry FROM jobs WHERE caller=?1 AND workspace=?2",
                        vec![caller.into(), cwd.to_string_lossy().to_string().into()],
                    )
                } else {
                    (
                        "SELECT entry FROM jobs WHERE caller=?1",
                        vec![caller.into()],
                    )
                };
                let mut entries = self.entries(sql, params).await?;
                for entry in &mut entries {
                    entry.request.stdin_bytes = None;
                    entry.request.on_behalf_of = None;
                    entry.request.environment_overrides.clear();
                }
                Ok(serde_json::to_value(entries)?)
            }
        }
    }
    pub(super) async fn execute(&mut self, command: Command) -> Result<Value> {
        if self.poisoned {
            return Err(unavailable("job journal connection must be restarted"));
        }
        if matches!(command, Command::Get { .. } | Command::List { .. }) {
            return self.apply(command).await;
        }
        self.conn
            .execute("BEGIN IMMEDIATE", ())
            .await
            .map_err(database)?;
        let result = self.apply(command).await;
        match result {
            Ok(value) => match self.conn.execute("COMMIT", ()).await.map_err(database) {
                Ok(_) => Ok(value),
                Err(error) => {
                    if self.conn.execute("ROLLBACK", ()).await.is_err() {
                        self.poisoned = true;
                    }
                    Err(error)
                }
            },
            Err(error) => {
                if self.conn.execute("ROLLBACK", ()).await.is_err() {
                    self.poisoned = true;
                }
                Err(error)
            }
        }
    }
}
