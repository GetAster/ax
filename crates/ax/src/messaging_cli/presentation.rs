//! Terminal presentation is separate from searchable metadata and exact targets.
use crate::messaging::harness::{SessionInfo, visible};
use aster_cli_kit::{Error, Result};
use console::{Alignment, measure_text_width as width, pad_str, truncate_str};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) struct Row {
    pub search: String,
    pub display: String,
}
pub(super) struct Table {
    pub header: String,
    pub rows: Vec<Row>,
}
pub(super) fn terminal_width() -> usize {
    display_width(console::Term::stderr().size().1)
}
pub(super) fn display_width(columns: u16) -> usize {
    // Reserve the final column consistently for tables, warnings and picker frames.
    usize::from(columns).saturating_sub(1)
}
fn clipped(text: &str, columns: usize, keep_suffix: bool) -> String {
    if width(text) <= columns {
        return text.into();
    }
    if columns == 0 {
        return String::new();
    }
    if !keep_suffix {
        return truncate_str(text, columns, "…").into_owned();
    }
    let mut tail = String::new();
    for c in text.chars().rev() {
        let candidate = format!("{c}{tail}");
        if width(&candidate) + 1 > columns {
            break;
        }
        tail = candidate;
    }
    format!("…{tail}")
}
fn cell(text: &str, columns: usize, suffix: bool) -> String {
    pad_str(
        &clipped(text, columns, suffix),
        columns,
        Alignment::Left,
        None,
    )
    .into_owned()
}
fn columns(fields: &[[String; 5]], total: usize, id_width: usize) -> [usize; 5] {
    let headers = ["Harness", "Workspace", "Session", "Context", "Mailbox"];
    let caps = [12, 32, 36, 28, 24];
    let mut sizes = std::array::from_fn(|i| {
        fields
            .iter()
            .map(|r| width(&r[i]))
            .max()
            .unwrap_or(0)
            .max(width(headers[i]))
            .min(caps[i])
    });
    // Five columns have four two-space separators; the caller indents the
    // table by two columns, so reserve both before sizing the cells.
    let budget = total.saturating_sub(10).max(4);
    // Prefer a readable mailbox column; relax it before truncating identity
    // columns when the terminal is narrow.
    let mut minimum = [7, 9, 7.max(id_width), 7, 14];
    if minimum.iter().sum::<usize>() > budget {
        minimum = [7, 9, 7.max(id_width), 1, 7];
    }
    if minimum.iter().sum::<usize>() > budget {
        minimum = [1, 1, id_width.max(1), 1, 1];
    }
    sizes[2] = sizes[2].max(id_width);
    while sizes.iter().sum::<usize>() > budget {
        let Some(index) = (0..5)
            .filter(|i| sizes[*i] > minimum[*i])
            .max_by_key(|i| sizes[*i])
        else {
            break;
        };
        sizes[index] -= 1;
    }
    sizes
}
fn render(fields: &[String; 5], sizes: &[usize; 5], id: Option<&str>) -> String {
    (0..5)
        .map(|i| {
            if i == 2
                && let Some(id) = id
            {
                // The disambiguating suffix is the reason the ID exists, so it
                // is never the part that gets clipped. Pad through the cell
                // path so later columns stay aligned with the header.
                let suffix = format!(" #{id}");
                let title = clipped(&fields[i], sizes[i].saturating_sub(width(&suffix)), false);
                return cell(&format!("{title}{suffix}"), sizes[i], false);
            }
            cell(&fields[i], sizes[i], i == 1 || i == 3)
        })
        .collect::<Vec<_>>()
        .join("  ")
}
fn workspace(path: &Path, home: Option<&Path>) -> String {
    if let Some(home) = home
        && let Ok(relative) = path.strip_prefix(home)
    {
        return visible(&if relative.as_os_str().is_empty() {
            "~".into()
        } else {
            format!("~/{}", relative.display())
        });
    }
    visible(&path.to_string_lossy())
}
pub(super) fn sessions(sessions: &[SessionInfo], home: Option<&Path>, total: usize) -> Table {
    let fields: Vec<[String; 5]> = sessions
        .iter()
        .map(|s| {
            [
                match s.target.harness.as_str() {
                    "claude" => "Claude".into(),
                    "codex" => "Codex".into(),
                    h => visible(h),
                },
                workspace(&s.target.workspace, home),
                visible(s.name.as_deref().unwrap_or("Unnamed")),
                visible(s.context.as_deref().unwrap_or("default")),
                s.mailbox
                    .as_ref()
                    .map(|m| visible(&m.name))
                    .unwrap_or_else(|| {
                        if s.ambiguous_mailboxes.is_empty() {
                            "Not registered".into()
                        } else {
                            format!(
                                "Ambiguous: {}",
                                s.ambiguous_mailboxes
                                    .iter()
                                    .map(|n| visible(n))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        }
                    }),
            ]
        })
        .collect();
    let mut sizes = columns(&fields, total, 0);
    let mut ids = BTreeMap::<usize, String>::new();
    // Adding an ID can change column widths, so detect collisions on the final
    // rendering again until every distinguishable target has a distinct row.
    for _ in 0..=sessions.len() {
        let mut groups = BTreeMap::<String, Vec<usize>>::new();
        for (index, row) in fields.iter().enumerate() {
            groups
                .entry(render(row, &sizes, ids.get(&index).map(String::as_str)))
                .or_default()
                .push(index);
        }
        let before = ids.clone();
        for indices in groups.values().filter(|g| g.len() > 1) {
            let mut length = 6;
            loop {
                let values: Vec<_> = indices
                    .iter()
                    .map(|i| {
                        let id = &sessions[*i].target.session_id;
                        id[id.len().saturating_sub(length)..].to_owned()
                    })
                    .collect();
                if values.iter().collect::<BTreeSet<_>>().len() == values.len() || length == 36 {
                    for (&index, id) in indices.iter().zip(values) {
                        ids.insert(index, id);
                    }
                    break;
                }
                length += 1;
            }
        }
        if ids == before {
            break;
        }
        sizes = columns(
            &fields,
            total,
            ids.values().map(|s| width(s) + 2).max().unwrap_or(0),
        );
    }
    let header = render(
        &[
            "Harness".into(),
            "Workspace".into(),
            "Session".into(),
            "Context".into(),
            "Mailbox".into(),
        ],
        &sizes,
        None,
    );
    let rows = fields
        .iter()
        .enumerate()
        .map(|(i, row)| Row {
            // Full metadata remains searchable even when its display is abbreviated.
            search: format!(
                "{} {} {}",
                row.join(" "),
                visible(&sessions[i].target.workspace.to_string_lossy()),
                sessions[i].target.session_id
            ),
            display: render(row, &sizes, ids.get(&i).map(String::as_str)),
        })
        .collect();
    Table { header, rows }
}
pub(super) fn choose(prompt: &str, table: &Table, back: bool) -> Result<Option<usize>> {
    crate::messaging_cli::picker::choose(prompt, table, back).map_err(|e| {
        if e.kind() == std::io::ErrorKind::Interrupted {
            Error::new(aster_cli_kit::ErrorKind::Cancelled, "Send cancelled")
        } else {
            Error::usage(format!("terminal selection failed: {e}"))
        }
    })
}
