//! Bounded local picker: own displayed lines, console keys, and existing fuzzy matching.
use crate::{messaging::harness::visible, messaging_cli::presentation::Table};
use console::{Key, Term, measure_text_width as width, style, truncate_str};
use fuzzy_matcher::{FuzzyMatcher, skim::SkimMatcherV2};
use std::{cmp::Reverse, io};

struct State {
    query: Vec<char>,
    cursor: usize,
    selected: usize,
    top: usize,
    matches: Vec<usize>,
}
enum Action {
    Continue,
    Finish(Option<usize>),
    Interrupt,
}
impl State {
    fn new(count: usize) -> Self {
        Self {
            query: Vec::new(),
            cursor: 0,
            selected: 0,
            top: 0,
            matches: (0..count).collect(),
        }
    }
    fn key(
        &mut self,
        key: Key,
        back: bool,
        page: usize,
        table: &Table,
        matcher: &SkimMatcherV2,
    ) -> Action {
        let count = self.matches.len();
        let mut edited = false;
        match key {
            Key::Escape => return Action::Finish(None),
            Key::CtrlC => return Action::Interrupt,
            Key::Enter if count > 0 => return Action::Finish(Some(self.matches[self.selected])),
            Key::ArrowDown | Key::Tab if count > 0 => self.selected = (self.selected + 1) % count,
            Key::ArrowUp | Key::BackTab if count > 0 => {
                self.selected = (self.selected + count - 1) % count
            }
            Key::PageDown if count > 0 => self.selected = (self.selected + page).min(count - 1),
            Key::PageUp => self.selected = self.selected.saturating_sub(page),
            Key::ArrowLeft => self.cursor = self.cursor.saturating_sub(1),
            Key::ArrowRight => self.cursor = (self.cursor + 1).min(self.query.len()),
            Key::Home => self.cursor = 0,
            Key::End => self.cursor = self.query.len(),
            Key::Backspace if self.query.is_empty() && back => return Action::Finish(None),
            Key::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.query.remove(self.cursor);
                edited = true;
            }
            Key::Del if self.cursor < self.query.len() => {
                self.query.remove(self.cursor);
                edited = true;
            }
            Key::Char(c) if !c.is_control() => {
                self.query.insert(self.cursor, c);
                self.cursor += 1;
                edited = true;
            }
            _ => {}
        }
        if edited {
            let query: String = self.query.iter().collect();
            let mut matches: Vec<_> = table
                .rows
                .iter()
                .enumerate()
                .filter_map(|(i, row)| {
                    matcher
                        .fuzzy_match(&row.search, &query)
                        .map(|score| (Reverse(score), i))
                })
                .collect();
            matches.sort_unstable();
            self.matches = matches.into_iter().map(|(_, i)| i).collect();
            self.selected = 0;
            self.top = 0;
        }
        Action::Continue
    }
    fn search(&self, columns: usize) -> String {
        if self.query.is_empty() {
            return format!("Search: {}", style("Type to filter…").for_stderr().dim());
        }
        let room = columns.saturating_sub(8);
        if room < 2 {
            return "Search:".into();
        }
        let mut start = self.cursor;
        let mut left_width = 0;
        while start > 0 {
            let next = width(&self.query[start - 1].to_string());
            if left_width + next + 1 > room / 2 {
                break;
            }
            start -= 1;
            left_width += next;
        }
        let left = format!(
            "{}{}",
            if start > 0 { "…" } else { "" },
            self.query[start..self.cursor].iter().collect::<String>()
        );
        let next = self.query.get(self.cursor).copied();
        let (cell, rest) = match next {
            Some(c) if width(&c.to_string()) > 0 => (c.to_string(), self.cursor + 1),
            _ => (" ".into(), self.cursor),
        };
        let tail: String = self.query[rest..].iter().collect();
        let remaining = room.saturating_sub(width(&left) + width(&cell));
        // Cursor visibility is independent of ordinary colour preferences.
        format!(
            "Search: {left}{}{}",
            style(cell).reverse().force_styling(true),
            truncate_str(&tail, remaining, "…")
        )
    }
    fn frame(&mut self, title: &str, table: &Table, back: bool, size: (u16, u16)) -> Vec<String> {
        let columns = crate::messaging_cli::presentation::display_width(size.1);
        let page = page_size(size);
        self.top = self.top.min(self.selected);
        if self.selected >= self.top + page {
            self.top = self.selected + 1 - page;
        }
        let help = if back && self.query.is_empty() {
            "↑↓ Move  Enter Select  Esc/Backspace Back"
        } else if back {
            "↑↓ Move  Enter Select  Esc Back  ⌫ Delete"
        } else {
            "↑↓ Move  Enter Select  Esc Cancel  ⌫ Delete"
        };
        let mut lines = vec![
            style(visible(title)).for_stderr().cyan().bold().to_string(),
            self.search(columns),
            style(help).for_stderr().dim().to_string(),
            style(format!("  {}", table.header))
                .for_stderr()
                .dim()
                .to_string(),
        ];
        if self.matches.is_empty() {
            lines.push(
                style("No matches. Edit search or press Esc.")
                    .for_stderr()
                    .yellow()
                    .to_string(),
            );
        } else {
            for position in self.top..(self.top + page).min(self.matches.len()) {
                let active = position == self.selected;
                let row = format!(
                    "{} {}",
                    if active { ">" } else { " " },
                    table.rows[self.matches[position]].display
                );
                lines.push(if active {
                    style(row).for_stderr().cyan().bold().to_string()
                } else {
                    row
                });
            }
            if self.matches.len() > page {
                lines.push(
                    style(format!(
                        "{}–{} of {} · PgUp/PgDn",
                        self.top + 1,
                        (self.top + page).min(self.matches.len()),
                        self.matches.len()
                    ))
                    .for_stderr()
                    .dim()
                    .to_string(),
                );
            }
        }
        // Leave one column unused to avoid terminal auto-wrap adding hidden lines.
        lines
            .into_iter()
            .take(usize::from(size.0).saturating_sub(1))
            .map(|line| truncate_str(&line, columns, "…").into_owned())
            .collect()
    }
}
fn page_size(size: (u16, u16)) -> usize {
    // Reserve prompt/footer space and some preceding discovery context.
    usize::from(size.0).saturating_sub(11).clamp(1, 12)
}
struct Screen<'a> {
    term: &'a Term,
    lines: usize,
    size: (u16, u16),
}
impl Screen<'_> {
    fn clear(&mut self) -> io::Result<()> {
        let size = self.term.size();
        if size != self.size {
            // Terminal reflow is unknowable here: never clear guessed old rows.
            self.lines = 0;
            self.term.write_line("")?;
        } else {
            self.term.clear_last_lines(self.lines)?;
            self.lines = 0;
        }
        self.size = size;
        Ok(())
    }
    fn draw(&mut self, lines: &[String]) -> io::Result<()> {
        for line in lines {
            self.term.write_line(line)?;
            self.lines += 1;
        }
        self.term.flush()
    }
}
impl Drop for Screen<'_> {
    fn drop(&mut self) {
        let _ = self.term.show_cursor();
        let _ = self.term.flush();
    }
}
pub(super) fn choose(title: &str, table: &Table, back: bool) -> io::Result<Option<usize>> {
    if table.rows.is_empty() {
        return Ok(None);
    }
    let term = Term::stderr();
    if !term.is_term() {
        return Err(io::Error::other("picker requires a terminal"));
    }
    let mut screen = Screen {
        term: &term,
        lines: 0,
        size: term.size(),
    };
    term.hide_cursor()?;
    let matcher = SkimMatcherV2::default();
    let mut state = State::new(table.rows.len());
    loop {
        screen.clear()?;
        screen.draw(&state.frame(title, table, back, screen.size))?;
        let key = term.read_key_raw()?;
        match state.key(key, back, page_size(term.size()), table, &matcher) {
            Action::Finish(selected) => {
                screen.clear()?;
                return Ok(selected);
            }
            Action::Interrupt => {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "Send cancelled"));
            }
            Action::Continue => {}
        }
    }
}
