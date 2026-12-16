use anyhow::{Result, bail, ensure};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};
const TABLE: TableDefinition<&str, &str> = TableDefinition::new("jobs");
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS jobs (key TEXT PRIMARY KEY, value TEXT NOT NULL)";
const UPSERT: &str = "INSERT INTO jobs(key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value";
enum Db {
    Redb(redb::Database),
    Turso {
        conn: turso::Connection,
        _db: turso::Database,
    },
    Sqlite(rusqlite::Connection),
}
fn entry(key: &str) -> Value {
    json!({"request_id":key,"caller":"synthetic-caller","node":"synthetic-runner","cwd":"/work","request":{"executable":"/usr/bin/grep","argv":["-n","pattern","source.rs"],"environment":{},"metadata_padding":"x".repeat(1400)},"retry_until_ms":null,"job":null,"status":null})
}
fn next_value(key: &str, step: usize, old: Option<String>) -> Result<Option<String>> {
    let mut value = if step == 0 {
        ensure!(old.is_none(), "duplicate request");
        entry(key)
    } else {
        serde_json::from_str(&old.ok_or_else(|| anyhow::anyhow!("missing request"))?)?
    };
    match step {
        0 => {}
        1 => value["retry_until_ms"] = json!(123456789),
        2 => {
            ensure!(value["retry_until_ms"] == 123456789);
            return Ok(None);
        }
        3 => value["job"] = json!({"job_id":key,"target_id":"synthetic-runner"}),
        4 => {
            ensure!(value["job"]["job_id"] == key);
            value["status"] = json!({"state":"succeeded","exit_code":0});
        }
        _ => bail!("invalid step"),
    }
    Ok(Some(serde_json::to_string(&value)?))
}
impl Db {
    async fn open(kind: &str, path: &Path) -> Result<Self> {
        Ok(match kind {
            "redb" => Self::Redb(redb::Database::create(path)?),
            "turso" => {
                let db = turso::Builder::new_local(path.to_str().unwrap())
                    .build()
                    .await?;
                let conn = db.connect()?;
                let mut mode = conn.query("PRAGMA journal_mode=WAL", ()).await?;
                let row = mode
                    .next()
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("missing journal mode"))?;
                ensure!(row.get::<String>(0)?.eq_ignore_ascii_case("wal"));
                while mode.next().await?.is_some() {}
                drop(mode);
                conn.execute("PRAGMA synchronous=FULL", ()).await?;
                conn.execute("PRAGMA fullfsync=ON", ()).await?;
                for (pragma, expected) in [("synchronous", 2), ("fullfsync", 1)] {
                    let mut rows = conn.query(format!("PRAGMA {pragma}"), ()).await?;
                    let row = rows
                        .next()
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("missing pragma {pragma}"))?;
                    ensure!(
                        row.get::<i64>(0)? == expected,
                        "pragma {pragma} not effective"
                    );
                }
                Self::Turso { conn, _db: db }
            }
            "sqlite" => {
                let conn = rusqlite::Connection::open(path)?;
                conn.execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON;",
                )?;
                ensure!(conn.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))? == 2);
                ensure!(conn.query_row("PRAGMA fullfsync", [], |r| r.get::<_, i64>(0))? == 1);
                Self::Sqlite(conn)
            }
            _ => bail!("unknown backend"),
        })
    }
    async fn seed(&self, count: usize) -> Result<()> {
        match self {
            Self::Redb(db) => {
                let mut tx = db.begin_write()?;
                tx.set_durability(redb::Durability::Immediate)?;
                {
                    let mut t = tx.open_table(TABLE)?;
                    for i in 0..count {
                        let key = format!("seed-{i:08}");
                        let text = entry(&key).to_string();
                        t.insert(key.as_str(), text.as_str())?;
                    }
                }
                tx.commit()?;
            }
            Self::Turso { conn, .. } => {
                conn.execute(SCHEMA, ()).await?;
                conn.execute("BEGIN IMMEDIATE", ()).await?;
                let mut stmt = conn.prepare(UPSERT).await?;
                for i in 0..count {
                    let key = format!("seed-{i:08}");
                    stmt.execute([key.clone(), entry(&key).to_string()]).await?;
                }
                drop(stmt);
                conn.execute("COMMIT", ()).await?;
            }
            Self::Sqlite(conn) => {
                conn.execute_batch(SCHEMA)?;
                conn.execute_batch("BEGIN IMMEDIATE")?;
                {
                    let mut stmt = conn.prepare(UPSERT)?;
                    for i in 0..count {
                        let key = format!("seed-{i:08}");
                        stmt.execute([key.clone(), entry(&key).to_string()])?;
                    }
                }
                conn.execute_batch("COMMIT")?;
            }
        }
        Ok(())
    }
    async fn step(&self, key: &str, step: usize) -> Result<()> {
        match self {
            Self::Redb(db) => {
                let mut tx = db.begin_write()?;
                tx.set_durability(redb::Durability::Immediate)?;
                {
                    let mut t = tx.open_table(TABLE)?;
                    let old = if step == 4 {
                        let mut found = None;
                        for row in t.iter()? {
                            let (k, v) = row?;
                            let parsed: Value = serde_json::from_str(v.value())?;
                            if parsed["request_id"] == key {
                                ensure!(k.value() == key);
                                found = Some(v.value().to_owned());
                            }
                        }
                        found
                    } else {
                        t.get(key)?.map(|v| v.value().to_owned())
                    };
                    if let Some(text) = next_value(key, step, old)? {
                        t.insert(key, text.as_str())?;
                    }
                }
                tx.commit()?;
            }
            Self::Turso { conn, .. } => {
                conn.execute("BEGIN IMMEDIATE", ()).await?;
                let old = if step == 4 {
                    let mut rows = conn.query("SELECT key,value FROM jobs", ()).await?;
                    let mut found = None;
                    while let Some(row) = rows.next().await? {
                        let text = row.get::<String>(1)?;
                        let parsed: Value = serde_json::from_str(&text)?;
                        if parsed["request_id"] == key {
                            ensure!(row.get::<String>(0)? == key);
                            found = Some(text);
                        }
                    }
                    found
                } else {
                    let mut rows = conn
                        .query("SELECT value FROM jobs WHERE key=?1", [key])
                        .await?;
                    rows.next().await?.map(|r| r.get::<String>(0)).transpose()?
                };
                if let Some(text) = next_value(key, step, old)? {
                    conn.execute(UPSERT, [key, text.as_str()]).await?;
                }
                conn.execute("COMMIT", ()).await?;
            }
            Self::Sqlite(conn) => {
                conn.execute_batch("BEGIN IMMEDIATE")?;
                let old = if step == 4 {
                    let mut stmt = conn.prepare("SELECT key,value FROM jobs")?;
                    let mut rows = stmt.query([])?;
                    let mut found = None;
                    while let Some(row) = rows.next()? {
                        let text = row.get::<_, String>(1)?;
                        let parsed: Value = serde_json::from_str(&text)?;
                        if parsed["request_id"] == key {
                            ensure!(row.get::<_, String>(0)? == key);
                            found = Some(text);
                        }
                    }
                    found
                } else {
                    use rusqlite::OptionalExtension;
                    conn.query_row("SELECT value FROM jobs WHERE key=?1", [key], |r| {
                        r.get::<_, String>(0)
                    })
                    .optional()?
                };
                if let Some(text) = next_value(key, step, old)? {
                    conn.execute(UPSERT, [key, text.as_str()])?;
                }
                conn.execute_batch("COMMIT")?;
            }
        }
        Ok(())
    }
    async fn verify(&self, count: usize, cycles: usize) -> Result<()> {
        let mut values = Vec::new();
        match self {
            Self::Redb(db) => {
                let tx = db.begin_read()?;
                let t = tx.open_table(TABLE)?;
                for r in t.iter()? {
                    let (_, v) = r?;
                    values.push(v.value().to_owned());
                }
            }
            Self::Turso { conn, .. } => {
                let mut rows = conn.query("SELECT value FROM jobs", ()).await?;
                while let Some(row) = rows.next().await? {
                    values.push(row.get::<String>(0)?);
                }
            }
            Self::Sqlite(conn) => {
                let mut stmt = conn.prepare("SELECT value FROM jobs")?;
                for r in stmt.query_map([], |r| r.get::<_, String>(0))? {
                    values.push(r?);
                }
            }
        }
        ensure!(values.len() == count + cycles, "row count mismatch");
        let mut finished = 0;
        for text in values {
            let v: Value = serde_json::from_str(&text)?;
            if v["request_id"].as_str().unwrap().starts_with("run-") {
                ensure!(v["status"]["state"] == "succeeded" && v["status"]["exit_code"] == 0);
                finished += 1;
            }
        }
        ensure!(finished == cycles, "terminal count mismatch");
        Ok(())
    }
    async fn pending_then_wait(&self) -> Result<()> {
        let text = entry("uncommitted").to_string();
        match self {
            Self::Redb(db) => {
                let tx = db.begin_write()?;
                {
                    let mut table = tx.open_table(TABLE)?;
                    table.insert("uncommitted", text.as_str())?;
                }
                println!("pending");
                std::io::stdout().flush()?;
                loop {
                    std::thread::park();
                }
            }
            Self::Turso { conn, .. } => {
                conn.execute("BEGIN IMMEDIATE", ()).await?;
                conn.execute(UPSERT, ["uncommitted", text.as_str()]).await?;
            }
            Self::Sqlite(conn) => {
                conn.execute_batch("BEGIN IMMEDIATE")?;
                conn.execute(UPSERT, ["uncommitted", text.as_str()])?;
            }
        }
        println!("pending");
        std::io::stdout().flush()?;
        loop {
            std::thread::park();
        }
    }
    async fn checkpoint(&self) -> Result<()> {
        match self {
            Self::Turso { conn, .. } => {
                let mut r = conn.query("PRAGMA wal_checkpoint(TRUNCATE)", ()).await?;
                while r.next().await?.is_some() {}
            }
            Self::Sqlite(conn) => {
                conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
            }
            Self::Redb(_) => {}
        }
        Ok(())
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1].starts_with("crash-") {
        let path = PathBuf::from(&args[3]);
        if args[1] == "crash-write" {
            ensure!(!path.exists());
            let db = Db::open(&args[2], &path).await?;
            db.seed(0).await?;
            for step in 0..5 {
                db.step("run-00000000", step).await?;
            }
            db.pending_then_wait().await?;
        } else if args[1] == "crash-verify" {
            ensure!(path.is_file());
            let db = Db::open(&args[2], &path).await?;
            db.verify(0, 1).await?;
            println!("verified committed job and rolled back uncommitted row");
        } else {
            bail!("unknown crash mode");
        }
        return Ok(());
    }
    ensure!(
        args.len() == 6,
        "usage: backend reopen|persistent directory cycles seed_rows"
    );
    let kind = &args[1];
    let mode = &args[2];
    ensure!(mode == "reopen" || mode == "persistent");
    let dir = PathBuf::from(&args[3]);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("jobs.db");
    ensure!(!path.exists(), "benchmark requires a fresh directory");
    let cycles: usize = args[4].parse()?;
    let count: usize = args[5].parse()?;
    ensure!(cycles > 0);
    let db = Db::open(kind, &path).await?;
    db.seed(count).await?;
    db.checkpoint().await?;
    drop(db);
    let opened = Instant::now();
    let retained = if mode == "persistent" {
        Some(Db::open(kind, &path).await?)
    } else {
        None
    };
    let initial_open_ms = opened.elapsed().as_secs_f64() * 1000.;
    for cycle in 0..cycles {
        let key = format!("run-{cycle:08}");
        let started = Instant::now();
        let mut phases = Vec::new();
        for step in 0..5 {
            let phase = Instant::now();
            if let Some(db) = retained.as_ref() {
                db.step(&key, step).await?;
            } else {
                let db = Db::open(kind, &path).await?;
                db.step(&key, step).await?;
                drop(db);
            }
            phases.push(phase.elapsed().as_secs_f64() * 1000.);
        }
        println!(
            "{}",
            json!({"backend":kind,"mode":mode,"cycle":cycle,"wall_ms":started.elapsed().as_secs_f64()*1000.,"phase_ms":phases})
        );
        std::io::stdout().flush()?;
    }
    let finish = Instant::now();
    if let Some(db) = retained.as_ref() {
        db.checkpoint().await?;
    }
    drop(retained);
    let final_close_ms = finish.elapsed().as_secs_f64() * 1000.;
    let db = Db::open(kind, &path).await?;
    db.verify(count, cycles).await?;
    drop(db);
    println!(
        "{}",
        json!({"kind":"verification","backend":kind,"mode":mode,"verified":true,"seed_rows":count,"cycles":cycles,"initial_open_ms":initial_open_ms,"final_checkpoint_and_close_ms":final_close_ms,"redb_durability":if kind=="redb"{json!("Immediate")}else{Value::Null},"sql_synchronous":if kind!="redb"{json!("FULL")}else{Value::Null},"sql_fullfsync":if kind!="redb"{json!(true)}else{Value::Null}})
    );
    Ok(())
}
