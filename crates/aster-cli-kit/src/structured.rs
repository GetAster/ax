//! Shared lossless JSON output and quoted delimited records.
use crate::{Ctx, OutputFormat, Result};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn cell(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        _ => value.to_string(),
    }
}

/// Top-level arrays become records. Objects/arrays within a cell stay JSON.
/// Column hints keep empty lists usable and permit a stable domain column order.
pub fn delimited(value: &Value, delimiter: u8, columns: &[&str]) -> Result<String> {
    let records: Vec<_> = match value {
        Value::Array(items) => items.iter().map(record).collect(),
        _ => vec![record(value)],
    };
    let mut keys: BTreeSet<_> = records.iter().flat_map(|r| r.keys().cloned()).collect();
    let mut headers: Vec<String> = columns.iter().map(|s| (*s).into()).collect();
    for header in &headers {
        keys.remove(header);
    }
    headers.extend(keys);
    if headers.is_empty() {
        headers.push("value".into());
    }
    let mut out = csv::WriterBuilder::new()
        .delimiter(delimiter)
        .from_writer(Vec::new());
    out.write_record(&headers)?;
    for row in records {
        out.write_record(
            headers
                .iter()
                .map(|key| row.get(key).map(cell).unwrap_or_default()),
        )?;
    }
    Ok(String::from_utf8(
        out.into_inner().map_err(|e| e.into_error())?,
    )?)
}

fn record(value: &Value) -> serde_json::Map<String, Value> {
    match value {
        Value::Object(object) => object.clone(),
        _ => serde_json::Map::from_iter([("value".into(), value.clone())]),
    }
}

impl Ctx {
    /// Render a structured result. Commands with human views should use `emit`.
    pub fn emit_value(&self, value: &Value) -> Result<()> {
        self.emit_value_columns(value, &[])
    }

    /// Render a structured result with an explicit leading column order for CSV and TSV.
    pub fn emit_value_columns(&self, value: &Value, columns: &[&str]) -> Result<()> {
        let text = match self.format {
            Some(OutputFormat::Csv) => delimited(value, b',', columns)?,
            Some(OutputFormat::Tsv) => delimited(value, b'\t', columns)?,
            _ => serde_json::to_string_pretty(value)?,
        };
        self.print(text.trim_end_matches('\n'))
    }
}

/// One header for a whole event stream, including run acceptance and watch data.
pub struct EventWriter<'a> {
    ctx: &'a Ctx,
    started: bool,
}

impl<'a> EventWriter<'a> {
    /// Start a stream whose entries share a single delimited header.
    pub fn new(ctx: &'a Ctx) -> Self {
        Self {
            ctx,
            started: false,
        }
    }

    /// Write and flush one event using the invocation’s selected format.
    pub fn emit(&mut self, event: &impl Serialize) -> Result<()> {
        let text = self.encode(event)?;
        self.ctx.print(text.trim_end_matches('\n'))
    }

    fn encode(&mut self, event: &impl Serialize) -> Result<String> {
        let value = serde_json::to_value(event)?;
        let text = match self.ctx.format {
            Some(format @ (OutputFormat::Csv | OutputFormat::Tsv)) => {
                let delimiter = if format == OutputFormat::Csv {
                    b','
                } else {
                    b'\t'
                };
                let mut out = csv::WriterBuilder::new()
                    .delimiter(delimiter)
                    .from_writer(Vec::new());
                if !self.started {
                    out.write_record(["event", "data"])?;
                }
                let kind = value
                    .get("kind")
                    .or_else(|| value.get("event"))
                    .and_then(Value::as_str)
                    .unwrap_or("event");
                out.write_record([kind, &value.to_string()])?;
                String::from_utf8(out.into_inner().map_err(|e| e.into_error())?)?
            }
            _ => serde_json::to_string(&value)?,
        };
        self.started = true;
        Ok(text)
    }

    /// Emit the submission receipt at the start of an Exec event stream.
    pub fn submitted(&mut self, job: &Value) -> Result<()> {
        self.emit(&json!({"kind": "submitted", "value": job}))
    }
}
