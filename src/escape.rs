//! Makes text from a checked server safe to print (#258, #267, #275).
//!
//! Certificate names, SANs and URLs are whatever the server's operator put in
//! them, newlines and terminal escape sequences included. Printed as they are,
//! they could forge report lines about other hosts, drive the terminal, or
//! issue workflow commands from a CI log.
//!
//! The library keeps every value exactly as presented; each output escapes on
//! the way out, at one place no field can bypass:
//!
//! - text and summary: [`Report`], which escapes whole lines, and table cells
//!   built with [`escape`] or, for certificate text, [`escape_cell`];
//! - stderr: `diagnostics::CliFormat`, which every log line goes through;
//! - JSON: [`escape_json`], which only changes how a character is spelled, so
//!   a parser still reads the exact value.
//!
//! The dashboard relies on ratatui, which drops control characters when it
//! writes to its buffer (a test in `tui::view` pins that).

use std::borrow::Cow;
use std::fmt;

/// Whether `c` could act on a terminal or a log, or hide in it, instead of
/// being shown: control characters (C0 with CR and LF, DEL, C1), the Unicode
/// line and paragraph separators, the bidirectional controls, which reorder
/// the text around them, and invisible characters, which make two different
/// names look the same.
///
/// U+200C and U+200D are left alone: some scripts need them. Look-alike
/// letters are not covered either.
fn is_active(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{200b}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// Whether [`mark`] would mark anything in `text`.
fn needs_escape(text: &str) -> bool {
    text.contains("##") || text.contains(is_active)
}

/// Each character of `text`, with whether it must be escaped: the active ones,
/// and a `#` followed by another. CI runners take `##[…]` (GitHub),
/// `##vso[…]` (Azure Pipelines) and `##teamcity[…]` as commands, the first two
/// even in the middle of a line.
fn mark(text: &str) -> impl Iterator<Item = (char, bool)> + '_ {
    let mut chars = text.chars().peekable();
    std::iter::from_fn(move || {
        let c = chars.next()?;
        Some((c, is_active(c) || (c == '#' && chars.peek() == Some(&'#'))))
    })
}

/// `text` with every character [`mark`] picks spelled out the way Rust's
/// `{:?}` does (`\n`, `\u{1b}`). A backslash is left alone: this is for
/// reading, not for parsing back.
pub(crate) fn escape(text: &str) -> Cow<'_, str> {
    if !needs_escape(text) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len() + 16);
    for (c, marked) in mark(text) {
        match c {
            _ if !marked => escaped.push(c),
            // `escape_default` would keep it: it is printable.
            '#' => escaped.extend(c.escape_unicode()),
            _ => escaped.extend(c.escape_default()),
        }
    }
    Cow::Owned(escaped)
}

/// Longest certificate text in a table cell, in characters: the X.509 limit
/// for an organization or common name. Rows are as wide as the widest cell, so
/// without a limit one host could push every other host's status out of sight.
const MAX_CELL_CHARS: usize = 64;

/// [`escape`] for a table cell holding certificate text: box-drawing
/// characters are escaped too, so that one cell cannot pass for several, and
/// the result is cut to [`MAX_CELL_CHARS`].
pub(crate) fn escape_cell(text: &str) -> String {
    let mut cell = String::new();
    for c in escape(text).chars() {
        if matches!(c, '\u{2500}'..='\u{257f}') {
            cell.extend(c.escape_unicode());
        } else {
            cell.push(c);
        }
    }
    if let Some((end, _)) = cell.char_indices().nth(MAX_CELL_CHARS) {
        cell.truncate(end);
        cell.push('…');
    }
    cell
}

/// Serialized JSON with what [`escape`] escapes, and serde_json leaves as is
/// (it escapes only characters below U+0020), written as `\uXXXX`.
///
/// Works on the finished document: JSON's own syntax is ASCII without `#`, so
/// any such character is inside a string, where the escape means the same
/// character. The document's newlines are kept.
pub(crate) fn escape_json(json: String) -> String {
    let mut escaped = String::with_capacity(json.len() + 16);
    for (c, marked) in mark(&json) {
        if marked && c > '\u{1f}' {
            for unit in c.encode_utf16(&mut [0; 2]) {
                escaped.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            escaped.push(c);
        }
    }
    escaped
}

/// A plain-text report. `writeln!` to it adds exactly one line, whatever the
/// values contain, so a field cannot start a line of its own and a new one
/// cannot be printed unescaped by mistake.
///
/// Tabs that indent the line are kept. A blank line is `writeln!(report)`; a
/// `\n` inside a format string would come out escaped.
#[derive(Default)]
pub(crate) struct Report(String);

impl Report {
    /// What `write!` and `writeln!` call. Both end the line.
    pub(crate) fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> fmt::Result {
        let text = args.to_string();
        let line = text.strip_suffix('\n').unwrap_or(&text);
        let body = line.trim_start_matches('\t');
        self.0.push_str(&line[..line.len() - body.len()]);
        self.0.push_str(&escape(body));
        self.0.push('\n');
        Ok(())
    }

    /// Adds a rendered table as is, with its line breaks and colours. Its
    /// cells must have been built with [`escape`] or [`escape_cell`].
    pub(crate) fn push_table(&mut self, table: &comfy_table::Table) {
        self.0.push_str(&table.to_string());
        self.0.push('\n');
    }

    pub(crate) fn into_string(self) -> String {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_leaves_ordinary_text_alone() {
        // The last one has a ZWNJ, which Persian needs.
        for text in [
            "",
            "Let's Encrypt",
            "Agência Española 日本 ✓",
            r"back\slash",
            "Unit #1 # 2",
            "می\u{200c}خواهم",
        ] {
            assert!(
                matches!(escape(text), Cow::Borrowed(t) if t == text),
                "{text:?}"
            );
        }
    }

    #[test]
    fn test_escape_spells_out_active_characters() {
        assert_eq!(escape("a\nb\r\tc"), r"a\nb\r\tc");
        assert_eq!(escape("\u{1b}[2A\u{7}"), r"\u{1b}[2A\u{7}");
        assert_eq!(escape("\u{7f}\u{85}\u{9b}"), r"\u{7f}\u{85}\u{9b}");
        assert_eq!(
            escape("\u{2028}\u{202e}\u{2066}"),
            r"\u{2028}\u{202e}\u{2066}"
        );
    }

    #[test]
    fn test_escape_spells_out_invisible_characters() {
        assert_eq!(escape("Let's\u{200b} Encrypt"), r"Let's\u{200b} Encrypt");
        assert_eq!(
            escape("\u{ad}\u{2060}\u{feff}\u{e0041}"),
            r"\u{ad}\u{2060}\u{feff}\u{e0041}"
        );
    }

    #[test]
    fn test_escape_breaks_up_ci_commands() {
        assert_eq!(escape("a##[error]x"), r"a\u{23}#[error]x");
        assert_eq!(escape("a##vso[x]"), r"a\u{23}#vso[x]");
        assert_eq!(escape("###"), r"\u{23}\u{23}#");
    }

    #[test]
    fn test_escape_cell_keeps_one_cell_of_bounded_width() {
        assert_eq!(escape_cell("Test CA"), "Test CA");
        assert_eq!(escape_cell("a │ b\n"), r"a \u{2502} b\n");
        let full = "é".repeat(64);
        assert_eq!(escape_cell(&full), full);
        assert_eq!(escape_cell(&"é".repeat(65)), format!("{full}…"));
        // The limit applies to what is printed, not to what came in.
        assert_eq!(escape_cell(&"\u{1b}".repeat(64)).chars().count(), 65);
    }

    #[test]
    fn test_escape_json_changes_spelling_only() {
        let value = "é\u{1b}\n\"\\\u{7f}\u{9b}\u{202e}##[\u{e0041}";
        let json = serde_json::to_string_pretty(&[value]).unwrap();
        let escaped = escape_json(json);
        assert_eq!(
            escaped,
            "[\n  \"é\\u001b\\n\\\"\\\\\\u007f\\u009b\\u202e\\u0023#[\\udb40\\udc41\"\n]"
        );
        let parsed: Vec<String> = serde_json::from_str(&escaped).unwrap();
        assert_eq!(parsed, [value]);

        // Nothing to escape: the document is untouched.
        assert_eq!(escape_json("[\n  \"é #1\"\n]".into()), "[\n  \"é #1\"\n]");
    }

    #[test]
    fn test_report_writes_one_line_per_call() {
        let mut report = Report::default();
        let [inside, around, end] = ["a\nStatus: Healthy\t\n", "\n\nx", "y\n"];
        writeln!(report, "\tName: {inside}").unwrap();
        writeln!(report).unwrap();
        // A value cannot begin or end the line either.
        writeln!(report, "{around}").unwrap();
        write!(report, "{end}").unwrap();
        assert_eq!(
            report.into_string(),
            "\tName: a\\nStatus: Healthy\\t\\n\n\n\\n\\nx\ny\n"
        );
    }
}
