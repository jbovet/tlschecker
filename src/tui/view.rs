//! Pure rendering for the dashboard: `draw` paints an [`App`] onto a frame.
//!
//! Every function here takes `&App` and draws into a `Frame`, with no I/O or
//! state mutation, so the whole view is testable with `TestBackend`.

use ratatui::layout::{Constraint, Layout, Margin, Rect, Size};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Clear, Gauge, LineGauge, List, ListItem, ListState, Paragraph, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Wrap,
};
use ratatui::Frame;

use tlschecker::verdict::{Assessment, Finding, FindingCode, Severity};
use tlschecker::TLS;

use super::state::{unverified_checks, App, ExportPrompt, FlashKind, OnDemand, Screen, Verdict};
use crate::{
    ct_label, key_exchange_text, revocation_label, revocation_label_of, HostOutcome, StatusLabel,
    Tone,
};

const DIM: Style = Style::new().fg(Color::DarkGray);

/// A host that could not be checked: its own mark and colour, never the
/// critical `✗`, because "no answer" says nothing about the certificate and
/// a revoked certificate must not hide among unreachable hosts.
const FAILED_MARK: &str = "⊘";
const FAILED: Style = Style::new().fg(Color::Magenta);

/// The mark a warning line starts with, by the severity of its finding.
fn severity_mark(severity: Severity) -> (&'static str, Style) {
    match severity {
        Severity::Critical => ("✗", Style::new().fg(Color::Red)),
        Severity::Warning => ("⚠", Style::new().fg(Color::Yellow)),
        Severity::Info => ("·", DIM),
    }
}

/// One "Findings" line: severity mark and label, the message, and an
/// `(allowed)` note when `--allow` accepted the finding. `indent` is the
/// explorer's left margin (the fleet pane has none).
///
/// Every finding of the host's assessment is listed, not only its security
/// warnings: expired, revoked, expiring soon and self-signed are findings
/// without a warning behind them, and a Critical host must say why.
fn finding_line(finding: &Finding, indent: &str) -> Line<'static> {
    let (mark, style) = severity_mark(finding.severity);
    let mut spans = vec![
        Span::styled(format!("{indent}{mark} {}: ", finding.code.label()), style),
        Span::raw(finding.message.clone()),
    ];
    if finding.allowed {
        spans.push(Span::styled(" (allowed)", DIM));
    }
    Line::from(spans)
}

fn verdict_color(verdict: Verdict) -> Color {
    match verdict {
        Verdict::Healthy => Color::Green,
        Verdict::Warning => Color::Yellow,
        Verdict::Critical => Color::Red,
    }
}

fn verdict_symbol(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Healthy => "✓",
        Verdict::Warning => "⚠",
        Verdict::Critical => "✗",
    }
}

/// Renders the whole dashboard.
pub fn draw(frame: &mut Frame, app: &App) {
    match app.screen {
        Screen::Fleet => draw_fleet(frame, app),
        Screen::Detail => draw_explorer(frame, app),
    }

    if let Some(prompt) = &app.export_prompt {
        draw_export_prompt(frame, prompt);
    } else if app.help_open {
        draw_help(frame);
    }
}

/// Fleet overview: host list + compact detail pane.
fn draw_fleet(frame: &mut Frame, app: &App) {
    let [header, main, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .areas(frame.area());

    draw_header(frame, app, header);

    // Once per frame: sorting and filtering assess every host.
    let hosts = app.visible_hosts();
    match fleet_list_width(main.width) {
        Some(list_width) => {
            let [left, right] =
                Layout::horizontal([Constraint::Length(list_width), Constraint::Min(0)])
                    .areas(main);
            draw_host_list(frame, app, &hosts, left);
            // The export prompt writes the selected host: show it, listed or not.
            let listed = hosts.contains(&app.selected) || app.export_prompt.is_some();
            draw_detail(frame, app, listed, right);
        }
        // Too narrow for both: the list alone, the detail a ⏎ away.
        None => draw_host_list(frame, app, &hosts, main),
    }

    draw_footer(frame, app, footer);
}

/// Narrowest terminal that shows the detail pane beside the list: below
/// it, the two would squeeze each other until neither read well.
const MIN_SPLIT_WIDTH: u16 = 72;

/// The fleet list's width beside the detail pane on a terminal `width`
/// columns wide: a third or so of it, at least 36 (the width an 80-column
/// terminal always had) and at most 56, past which a name is rarely longer
/// and the pane makes better use of the room. `None` below
/// [`MIN_SPLIT_WIDTH`], where the list takes the whole width alone.
fn fleet_list_width(width: u16) -> Option<u16> {
    if width < MIN_SPLIT_WIDTH {
        return None;
    }
    Some((u32::from(width) * 35 / 100).clamp(36, 56) as u16)
}

/// Header: progress gauge while checks are running, plain title when done.
fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let done = app.done();
    let total = app.total();
    if done < total {
        let gauge = Gauge::default()
            .ratio(done as f64 / total.max(1) as f64)
            .label(format!("tlschecker — {}/{} checked", done, total))
            .gauge_style(Style::new().fg(Color::Cyan).bg(Color::Black));
        frame.render_widget(gauge, area);
    } else {
        frame.render_widget(
            Line::from(format!(" tlschecker — {} hosts checked", total))
                .style(Style::new().add_modifier(Modifier::BOLD)),
            area,
        );
    }
}

/// Marks what "not verified" looks like everywhere in the dashboard: a
/// requested revocation / CT check that could not reach a verdict.
const UNVERIFIED: Style = Style::new().fg(Color::Yellow);

/// A key in the detail pane's facts block, padded to one shared width so
/// every value starts in the same column — including "Revocation", the
/// longest key, which used to need an extra space of its own.
fn fact_key(key: &str) -> Span<'static> {
    Span::styled(format!("{key:<11}"), DIM)
}

/// The negotiated key exchange, green when post-quantum and red when weak.
fn key_exchange_span(kex: Option<&tlschecker::kex::KeyExchange>) -> Span<'static> {
    match kex {
        Some(kex) if kex.weakness().is_some() => {
            Span::styled(kex.label(), Style::new().fg(Color::Red))
        }
        Some(kex) if kex.is_post_quantum() => {
            Span::styled(kex.label(), Style::new().fg(Color::Green))
        }
        Some(kex) => Span::raw(kex.label()),
        None => Span::styled("unknown", DIM),
    }
}

/// How an on-demand check in flight is shown in place of its status.
const CHECKING: &str = "checking…";
const CHECKING_STYLE: Style = Style::new().fg(Color::Cyan);

/// Footer hints for the on-demand checks the selected host can still use
/// (see [`App::check_hints`]), e.g. `" · r revocation · c CT"`.
/// One footer hint: a key, what it does, and how much it matters (0 is kept
/// whatever the width; higher numbers are dropped first).
#[derive(Clone, Copy)]
struct Hint {
    key: &'static str,
    action: &'static str,
    keep: u8,
}

const fn hint(key: &'static str, action: &'static str, keep: u8) -> Hint {
    Hint { key, action, keep }
}

/// The footer hints for the current screen, in the order they are shown:
/// the on-demand checks worth offering for the selected host after export,
/// then `?` (which lists every key) and `q`.
fn footer_hints(app: &App) -> Vec<Hint> {
    let checks = app.check_hints().into_iter().map(|kind| match kind {
        OnDemand::Revocation => hint("r", "revocation", 3),
        OnDemand::Ct => hint("c", "CT", 3),
    });
    let mut hints = match app.screen {
        Screen::Fleet => vec![hint("j/k", "move", 2), hint("⏎", "explore", 1)],
        Screen::Detail => {
            let mut hints = vec![hint("j/k", "scroll", 2)];
            // Only when there is another host to go to.
            if app.explore_order.len() > 1 {
                hints.push(hint("n/p", "host", 4));
            }
            hints.push(hint("g/G", "top/bottom", 5));
            hints
        }
    };
    hints.push(hint("e", "export", 4));
    hints.extend(checks);
    match app.screen {
        Screen::Fleet => hints.extend([
            hint("/", "search", 3),
            hint("f", "filter", 5),
            hint("s", "sort", 5),
            hint("g/G", "first/last", 6),
        ]),
        Screen::Detail => hints.push(hint("esc", "back", 1)),
    }
    hints.extend([hint("?", "help", 0), hint("q", "quit", 0)]);
    hints
}

/// Display width of a footer made of `hints`: ` key action` each, joined by
/// ` ·`.
fn hints_width(hints: &[Hint]) -> usize {
    hints
        .iter()
        .map(|h| 1 + Span::raw(h.key).width() + 1 + h.action.len())
        .sum::<usize>()
        + 2 * hints.len().saturating_sub(1)
}

/// The footer line for `width` columns: every hint that fits, dropping the
/// least needed first (the last of them when they tie), so it never runs off
/// the edge; `?` lists the rest. Keys stand out, actions are dimmed.
fn footer_line(mut hints: Vec<Hint>, width: usize) -> Line<'static> {
    while hints_width(&hints) > width {
        let Some((at, _)) = hints
            .iter()
            .enumerate()
            .filter(|(_, h)| h.keep > 0)
            .max_by_key(|(i, h)| (h.keep, *i))
        else {
            break; // Only `?` and `q` left: they stay, cut by the edge.
        };
        hints.remove(at);
    }
    let mut spans = Vec::new();
    for (i, h) in hints.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" ·", DIM));
        }
        spans.push(Span::raw(format!(" {}", h.key)));
        spans.push(Span::styled(format!(" {}", h.action), DIM));
    }
    Line::from(spans)
}

/// The dashboard's rendering of a status [`Tone`].
fn tone_style(tone: Tone) -> Style {
    match tone {
        Tone::Good => Style::new().fg(Color::Green),
        Tone::Bad => Style::new().fg(Color::Red),
        Tone::Unverified => UNVERIFIED,
        Tone::Muted => DIM,
    }
}

/// A status label as one line of text: the text, plus its detail when that is
/// a short fact (revocation time/reason, crt.sh link). An `Unknown`'s reason
/// is left out — it is long, and shown in full where there is room for it.
fn status_text(label: &StatusLabel) -> String {
    match (label.tone, label.detail) {
        (Tone::Unverified, _) | (_, None) => label.text.to_string(),
        (Tone::Bad, Some(detail)) => format!("{} ({})", label.text, detail),
        (_, Some(detail)) => format!("{} · {}", label.text, detail),
    }
}

/// Why a host could not be checked: the plain-language hint for a common
/// error (bold), then the raw error (dimmed), or just the raw error.
fn failure_lines(detail: &str) -> Vec<Line<'static>> {
    match crate::diagnostics::failure_hint(detail) {
        Some(hint) => vec![
            Line::from(Span::styled(
                hint,
                Style::new().add_modifier(Modifier::BOLD),
            )),
            Line::from(Span::styled(
                detail.to_string(),
                Style::new().fg(Color::DarkGray),
            )),
        ],
        None => vec![Line::from(detail.to_string())],
    }
}

/// The first line about a host that could not be checked, in the pane and
/// the explorer.
fn failed_headline(kind: &str) -> Line<'static> {
    Line::from(Span::styled(
        format!("{FAILED_MARK} Could not check ({kind})"),
        FAILED.add_modifier(Modifier::BOLD),
    ))
}

/// `label` cut to `room` columns, ending in `…` when it had to be cut.
fn fit_label(label: &str, room: usize) -> String {
    if Span::raw(label).width() <= room {
        return label.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in label.chars() {
        let w = Span::raw(c.to_string()).width();
        if used + w + 1 > room {
            break;
        }
        out.push(c);
        used += w;
    }
    out.push('…');
    out
}

/// One list row, at most `width` columns: state symbol + label + grade
/// letter, plus a `?` when a requested check could not be verified. A label
/// too long for the row is cut with `…`, so what follows it (the grade, why
/// a check failed) stays on screen.
fn host_row(app: &App, index: usize, width: usize) -> Line<'static> {
    let label = app.labels[index].as_str();
    // The mark and what follows the label, to fit the label between, then
    // what is right-aligned at the row's end, at least a space away.
    let row = |mark: Span<'static>,
               label_style: Style,
               suffix: Vec<Span<'static>>,
               right: Option<Span<'static>>| {
        let right_width = right.as_ref().map_or(0, |r| r.width() + 1);
        let taken = mark.width() + suffix.iter().map(Span::width).sum::<usize>() + right_width;
        let label = fit_label(label, width.saturating_sub(taken));
        let mut spans = vec![mark, Span::styled(label, label_style)];
        spans.extend(suffix);
        if let Some(right) = right {
            let used: usize = spans.iter().map(Span::width).sum();
            let gap = width.saturating_sub(used + right.width()).max(1);
            spans.push(Span::raw(" ".repeat(gap)));
            spans.push(right);
        }
        Line::from(spans)
    };
    match &app.slots[index] {
        None => row(Span::styled("⋯ ", DIM), DIM, vec![], None),
        Some(HostOutcome::Failed { kind, .. }) => row(
            Span::styled(format!("{FAILED_MARK} "), FAILED),
            Style::new(),
            vec![Span::styled(format!("  ({})", kind), FAILED)],
            None,
        ),
        Some(HostOutcome::Checked(tls)) => {
            let assessment = app.assessment_of(tls);
            let v = assessment.verdict;
            let color = verdict_color(v);
            let grade = tls
                .grade
                .as_ref()
                .map(|g| format!("  {}", g.grade))
                .unwrap_or_default();
            let unverified = if unverified_checks(tls).is_empty() {
                Span::raw("")
            } else {
                Span::styled("  ?", UNVERIFIED.add_modifier(Modifier::BOLD))
            };
            row(
                Span::styled(format!("{} ", verdict_symbol(v)), Style::new().fg(color)),
                Style::new(),
                vec![
                    Span::styled(grade, Style::new().fg(color).add_modifier(Modifier::BOLD)),
                    unverified,
                ],
                days_left(tls, &assessment),
            )
        }
    }
}

/// A fleet row's time left: `52d`, `5h` under a day, `expired`; `None` when
/// the end of validity could not be read. Coloured by the expiry finding of
/// the host's assessment, so it agrees with the status whatever the window
/// (scaled to a short lifetime, or `--min-validity`): red when it is
/// critical, yellow when it is a warning, dimmed when there is none.
fn days_left(tls: &TLS, assessment: &Assessment) -> Option<Span<'static>> {
    let cert = &tls.certificate;
    if cert.valid_to_unix == 0 {
        return None;
    }
    let text = if cert.is_expired || cert.validity_hours < 0 {
        "expired".to_string()
    } else if cert.validity_days == 0 {
        format!("{}h", cert.validity_hours)
    } else {
        format!("{}d", cert.validity_days)
    };
    let severity = assessment
        .findings
        .iter()
        .filter(|f| matches!(f.code, FindingCode::Expired | FindingCode::ExpiresSoon))
        .map(|f| f.severity)
        .max();
    let style = match severity {
        Some(Severity::Critical) => Style::new().fg(Color::Red),
        Some(Severity::Warning) => Style::new().fg(Color::Yellow),
        _ => DIM,
    };
    Some(Span::styled(text, style))
}

/// The Tally box's height, borders included.
const TALLY_HEIGHT: u16 = 6;

/// Host rows the fleet list shows on a terminal `height` rows tall: less the
/// header, the footer, the Tally, the list's borders and, when a sort, filter
/// or search is on, the line saying so. At least one.
pub fn fleet_list_rows(app: &App, height: u16) -> usize {
    let status = view_status(app, usize::MAX).is_some();
    list_rows_in(height.saturating_sub(2 + TALLY_HEIGHT), status).max(1)
}

/// Host rows in a list box `height` rows tall, borders included.
fn list_rows_in(height: u16, status: bool) -> usize {
    usize::from(height.saturating_sub(2 + u16::from(status)))
}

/// The line above the host list saying how it is sorted, filtered and
/// searched, at most `width` columns; `None` when it shows every host in
/// input order. While typing a search it ends in a cursor, and a search too
/// long for the line keeps its end, the part being typed. (How many hosts
/// that leaves is in the list's title.)
fn view_status(app: &App, width: usize) -> Option<Line<'static>> {
    let mut parts: Vec<Span<'static>> = Vec::new();
    let add = |parts: &mut Vec<Span<'static>>, span: Span<'static>| {
        if !parts.is_empty() {
            parts.push(Span::styled(" · ", DIM));
        }
        parts.push(span);
    };
    if let Some(sort) = app.sort.label() {
        add(&mut parts, Span::styled(sort, DIM));
    }
    if app.problems_only {
        add(&mut parts, Span::styled("problems only", DIM));
    }
    if app.search_open || !app.query.is_empty() {
        let cursor = if app.search_open { "█" } else { "" };
        let used: usize =
            parts.iter().map(Span::width).sum::<usize>() + if parts.is_empty() { 0 } else { 3 };
        // "/", the cursor, and what is left for the query.
        let room = width.saturating_sub(used + 1 + cursor.len().min(1));
        let query = if Span::raw(app.query.as_str()).width() <= room {
            app.query.clone()
        } else {
            let tail: String = fit_label(&app.query.chars().rev().collect::<String>(), room)
                .chars()
                .rev()
                .collect();
            tail
        };
        add(
            &mut parts,
            Span::styled(format!("/{query}{cursor}"), Style::new().fg(Color::Yellow)),
        );
    }
    (!parts.is_empty()).then(|| Line::from(parts))
}

fn draw_host_list(frame: &mut Frame, app: &App, hosts: &[usize], area: Rect) {
    let [list_area, tally_area] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(TALLY_HEIGHT)]).areas(area);

    let row_width = usize::from(list_area.width.saturating_sub(2));
    let items: Vec<ListItem> = hosts
        .iter()
        .map(|&i| ListItem::new(host_row(app, i, row_width)))
        .collect();
    // When some hosts are out of sight, say where the selection is, so a
    // host past the bottom is not taken for missing.
    let status = view_status(app, row_width);
    let visible = list_rows_in(list_area.height, status.is_some());
    let overflows = hosts.len() > visible;
    let filtered = hosts.len() < app.total();
    let selected_row = hosts.iter().position(|&i| i == app.selected);
    let mut block = Block::bordered().title(" Hosts ");
    if overflows || filtered {
        let position = selected_row.map_or("–".to_string(), |row| (row + 1).to_string());
        let of_total = if filtered {
            format!(" of {}", app.total())
        } else {
            String::new()
        };
        block = block.title(
            Line::from(format!(" {}/{}{of_total} ", position, hosts.len()))
                .style(DIM)
                .right_aligned(),
        );
    }
    let inner = block.inner(list_area);
    frame.render_widget(block, list_area);
    let rows_area = match status {
        Some(status) => {
            let [status_area, rows_area] =
                Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
            frame.render_widget(status, status_area);
            rows_area
        }
        None => inner,
    };
    if hosts.is_empty() {
        frame.render_widget(
            Line::from(Span::styled("No host matches · Esc clears", DIM)),
            rows_area,
        );
    }
    let list = List::new(items).highlight_style(Style::new().add_modifier(Modifier::REVERSED));
    let mut list_state = ListState::default().with_selected(selected_row);
    frame.render_stateful_widget(list, rows_area, &mut list_state);
    if overflows {
        // On the right border, between the corners.
        let mut scroll =
            ScrollbarState::new(hosts.len().saturating_sub(visible)).position(list_state.offset());
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None),
            list_area.inner(Margin::new(0, 1)),
            &mut scroll,
        );
    }

    let tally = app.tally();
    let lines = vec![
        Line::from(vec![
            Span::styled("  ✓ ", Style::new().fg(Color::Green)),
            Span::raw(format!("{} healthy", tally.healthy)),
        ]),
        Line::from(vec![
            Span::styled("  ⚠ ", Style::new().fg(Color::Yellow)),
            Span::raw(format!("{} warning", tally.warning)),
            // Shares the warning line so the box keeps its fixed height.
            if tally.unverified > 0 {
                Span::styled(format!(" · ? {} unverified", tally.unverified), UNVERIFIED)
            } else {
                Span::raw("")
            },
        ]),
        Line::from(vec![
            Span::styled("  ✗ ", Style::new().fg(Color::Red)),
            Span::raw(format!("{} critical", tally.critical)),
        ]),
        Line::from(vec![
            Span::styled(format!("  {FAILED_MARK} "), FAILED),
            Span::raw(format!("{} failed", tally.failed)),
            // Not checked, or not yet: shares the line, so the box keeps its
            // fixed height.
            if tally.pending > 0 {
                Span::styled(format!(" · ⋯ {} pending", tally.pending), DIM)
            } else {
                Span::raw("")
            },
        ]),
    ];
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" Tally ")),
        tally_area,
    );
}

/// Right pane: detail for the selected host.
fn draw_detail(frame: &mut Frame, app: &App, listed: bool, area: Rect) {
    if !listed {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "No host matches the filter or search. Esc clears them.",
                DIM,
            )))
            .wrap(Wrap { trim: true })
            .block(Block::bordered()),
            area,
        );
        return;
    }
    let label = app.labels.get(app.selected).cloned().unwrap_or_default();
    match app.slots.get(app.selected).and_then(|s| s.as_ref()) {
        None => {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled("⋯ checking…", DIM)))
                    .block(Block::bordered().title(format!(" {} ", label))),
                area,
            );
        }
        Some(HostOutcome::Failed { kind, detail }) => {
            let mut lines = vec![failed_headline(kind), Line::default()];
            lines.extend(failure_lines(detail));
            let block = Block::bordered().title(format!(" {} ", label)).title(
                Line::from(format!(" {FAILED_MARK} Not checked "))
                    .style(FAILED.add_modifier(Modifier::BOLD))
                    .right_aligned(),
            );
            frame.render_widget(
                Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
                area,
            );
        }
        Some(HostOutcome::Checked(tls)) => draw_checked_detail(frame, app, tls, &label, area),
    }
}

/// Human-friendly "time until expiry" for the detail pane.
fn expiry_text(tls: &TLS) -> String {
    let days = tls.certificate.validity_days;
    if days < 0 {
        format!("expired {}d ago · {}", -days, tls.certificate.valid_to)
    } else if days == 0 {
        let hours = tls.certificate.validity_hours.max(0);
        format!("expires in {}h · {}", hours, tls.certificate.valid_to)
    } else {
        format!("expires in {}d · {}", days, tls.certificate.valid_to)
    }
}

/// Fraction of the certificate's lifetime already consumed (0.0–1.0).
fn lifetime_consumed(tls: &TLS) -> f64 {
    let from = tls.certificate.valid_from_unix;
    let to = tls.certificate.valid_to_unix;
    // `from == 0` is the fallback `asn1_time_to_unix` returns on a parse
    // failure; `to <= from` covers `to == 0` and any inverted/degenerate range.
    if from == 0 || to <= from {
        return 1.0; // unknown or degenerate; render as fully consumed
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    ((now - from) as f64 / (to - from) as f64).clamp(0.0, 1.0)
}

fn draw_checked_detail(frame: &mut Frame, app: &App, tls: &TLS, label: &str, area: Rect) {
    let checking = |kind| app.is_running(app.selected, kind);
    let v = app.verdict_of(tls);
    let color = verdict_color(v);
    let cert = &tls.certificate;

    let block = Block::bordered().title(format!(" {} ", label)).title(
        Line::from(format!(" {} {} ", verdict_symbol(v), v.label()))
            .style(Style::new().fg(color).add_modifier(Modifier::BOLD))
            .right_aligned(),
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    // Only the categories that cost points: a perfect one says nothing.
    let short_of_full: Vec<_> = tls
        .grade
        .iter()
        .flat_map(|g| &g.categories)
        .filter(|c| c.score < 100)
        .collect();
    let width = usize::from(inner.width);
    let findings_rows = pane_findings_rows(app, tls, width);
    let unverified_rows = pane_unverified_rows(tls, width);
    let ct = ct_label(tls);
    let ct_checking = checking(OnDemand::Ct);

    // Trust is always computed; show it red when the chain doesn't verify.
    let (trust_text, trust_style) = match &cert.trust {
        tlschecker::TrustStatus::Trusted => ("trusted".to_string(), Style::new().fg(Color::Green)),
        tlschecker::TrustStatus::Untrusted { reason } => (
            format!("untrusted · {}", reason),
            Style::new().fg(Color::Red),
        ),
        tlschecker::TrustStatus::Unknown => ("unknown".to_string(), DIM),
    };

    // Basic facts.
    let revocation = revocation_label(cert);
    let mut info = vec![
        Line::from(vec![
            fact_key("Protocol"),
            Span::raw(match &tls.cipher.alpn {
                Some(alpn) => format!("{} · {} · {}", tls.cipher.version, tls.cipher.name, alpn),
                None => format!("{} · {}", tls.cipher.version, tls.cipher.name),
            }),
        ]),
        Line::from(vec![
            fact_key("Exchange"),
            key_exchange_span(tls.cipher.key_exchange.as_ref()),
        ]),
        Line::from(vec![
            fact_key("Issuer"),
            Span::raw(format!(
                "{} ({})",
                cert.issued.organization, cert.issued.common_name
            )),
        ]),
        Line::from(vec![
            fact_key("Key"),
            Span::raw(format!(
                "{} {}-bit · {}",
                cert.cert_key_algorithm, cert.cert_key_bits, cert.cert_alg
            )),
        ]),
        Line::from(vec![
            fact_key("Revocation"),
            if checking(OnDemand::Revocation) {
                Span::styled(CHECKING, CHECKING_STYLE)
            } else {
                Span::styled(status_text(&revocation), tone_style(revocation.tone))
            },
            // The way to an answer, where the line asks the question.
            if cert.revocation_status == tlschecker::RevocationStatus::NotChecked
                && app.check_hints().contains(&OnDemand::Revocation)
            {
                Span::styled(" · r to check", DIM)
            } else {
                Span::raw("")
            },
        ]),
        Line::from(vec![
            fact_key("Trust"),
            Span::styled(trust_text, trust_style),
        ]),
        Line::from(vec![
            fact_key("SHA-256"),
            Span::raw(cert.cert_sha256.clone()),
        ]),
    ];
    // Only once CT was requested (flag or `c`), like the summary's CT column.
    let ct_value = match &ct {
        _ if ct_checking => Some(Span::styled(CHECKING, CHECKING_STYLE)),
        Some(ct) => Some(Span::styled(status_text(ct), tone_style(ct.tone))),
        None => None,
    };
    if let Some(value) = ct_value {
        // After Revocation, the other lookup.
        let at = info.len() - 2;
        info.insert(at, Line::from(vec![fact_key("CT"), value]));
    }
    // Rows by priority, so that what does not fit is cut from its end and
    // says so, never dropped by the layout from the middle of a section.
    let budget = pane_budget(
        inner.height,
        PaneNeeds {
            facts: info.len(),
            graded: tls.grade.is_some(),
            findings: findings_rows.len(),
            unverified: unverified_rows.len(),
            categories: short_of_full.len(),
        },
    );
    let mut rows = RowCursor::new(inner);
    rows.lines(frame, fit_rows(findings_rows, budget.findings));
    rows.lines(frame, info);

    // Lifetime gauge: how much of notBefore→notAfter has elapsed.
    let gauge = LineGauge::default()
        .ratio(lifetime_consumed(tls))
        .label(expiry_text(tls))
        .filled_style(Style::new().fg(color))
        .unfilled_style(DIM);
    rows.widget(frame, gauge);

    // Requested checks that could not complete, next to the facts they are
    // about and apart from the findings: "not verified" says nothing about
    // the certificate.
    rows.lines(frame, fit_rows(unverified_rows, budget.unverified));

    // The grade, then a mini-gauge per category short of full marks.
    if let Some(grade) = &tls.grade {
        rows.lines(
            frame,
            vec![
                Line::from(format!("Grade {} ({}/100)", grade.grade, grade.score))
                    .style(Style::new().fg(color).add_modifier(Modifier::BOLD)),
            ],
        );
        let shown = if budget.categories < short_of_full.len() {
            budget.categories.saturating_sub(1)
        } else {
            budget.categories
        };
        for cat in &short_of_full[..shown] {
            let cat_gauge = LineGauge::default()
                .ratio(f64::from(cat.score) / 100.0)
                .label(format!("{:<22} {:>3}", cat.category, cat.score))
                .filled_style(Style::new().fg(score_color(cat.score)))
                .unfilled_style(DIM);
            rows.widget(frame, cat_gauge);
        }
        if shown < short_of_full.len() && budget.categories > 0 {
            rows.lines(frame, vec![more_row()]);
        }
    }
}

/// What the detail pane would show, in rows: each wrapped to its width.
#[derive(Debug, Clone, Copy)]
struct PaneNeeds {
    facts: usize,
    graded: bool,
    findings: usize,
    unverified: usize,
    categories: usize,
}

/// The rows each section of the detail pane gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PaneBudget {
    findings: usize,
    unverified: usize,
    categories: usize,
}

/// Shares the detail pane's `height` by priority. The facts, the expiry
/// gauge and the grade line come first. The findings get what they need up
/// to half the pane (three rows at least), leaving two rows for "Not
/// verified" when there is any. Then "Not verified" gets the rest of what it
/// needs, and the grade's categories whatever is left. No section is given
/// more than it needs, and together they never exceed `height`.
fn pane_budget(height: u16, needs: PaneNeeds) -> PaneBudget {
    let height = usize::from(height);
    let fixed = needs.facts + 1 + usize::from(needs.graded);
    let mut left = height.saturating_sub(fixed);
    let unverified_floor = needs.unverified.min(2).min(left);
    let findings = needs
        .findings
        .min((height / 2).max(3))
        .min(left - unverified_floor);
    left -= findings;
    let unverified = needs.unverified.min(left);
    left -= unverified;
    let categories = if needs.graded {
        needs.categories.min(left)
    } else {
        0
    };
    PaneBudget {
        findings,
        unverified,
        categories,
    }
}

/// `rows` cut to `room`: when they do not fit, the last row left says so
/// and where to read them all.
fn fit_rows(mut rows: Vec<Line<'static>>, room: usize) -> Vec<Line<'static>> {
    if rows.len() > room {
        rows.truncate(room.saturating_sub(1));
        if room > 0 {
            rows.push(more_row());
        }
    }
    rows
}

/// The row that stands for what the pane had no room for.
fn more_row() -> Line<'static> {
    Line::from(Span::styled("… more · ⏎ shows all", DIM))
}

/// Draws one row after another down an area, each at most one row, and
/// nothing past its bottom.
struct RowCursor {
    area: Rect,
    y: u16,
}

impl RowCursor {
    fn new(area: Rect) -> Self {
        RowCursor { area, y: area.y }
    }

    /// The next row, or `None` past the area's bottom.
    fn next(&mut self) -> Option<Rect> {
        if self.y >= self.area.bottom() {
            return None;
        }
        let row = Rect::new(self.area.x, self.y, self.area.width, 1);
        self.y += 1;
        Some(row)
    }

    fn lines(&mut self, frame: &mut Frame, lines: Vec<Line<'static>>) {
        for line in lines {
            let Some(row) = self.next() else { return };
            frame.render_widget(line, row);
        }
    }

    fn widget(&mut self, frame: &mut Frame, widget: impl ratatui::widgets::Widget) {
        if let Some(row) = self.next() {
            frame.render_widget(widget, row);
        }
    }
}

/// The detail pane's "Not verified" rows: why a requested revocation or CT
/// check came back Unknown, wrapped two columns in.
fn pane_unverified_rows(tls: &TLS, width: usize) -> Vec<Line<'static>> {
    let unverified = unverified_checks(tls);
    if unverified.is_empty() {
        return Vec::new();
    }
    let heading = Line::from(Span::styled(
        "Not verified",
        UNVERIFIED.add_modifier(Modifier::BOLD),
    ));
    std::iter::once(heading)
        .chain(unverified.iter().map(|check| {
            Line::from(vec![
                Span::styled(format!("? {}: ", check.check), UNVERIFIED),
                Span::raw(check.reason.unwrap_or("no reason recorded").to_string()),
            ])
        }))
        .flat_map(|line| wrap_line_hanging(line, width, 2))
        .collect()
}

/// The detail pane's findings, first since they are what to act on: a
/// heading and each finding, wrapped to the pane's `width`. How many rows
/// they get is [`pane_budget`]'s to say.
fn pane_findings_rows(app: &App, tls: &TLS, width: usize) -> Vec<Line<'static>> {
    let findings = app.assessment_of(tls).findings;
    if findings.is_empty() {
        return Vec::new();
    }
    let heading = Line::from(Span::styled(
        "Findings",
        Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
    ));
    std::iter::once(heading)
        .chain(findings.iter().map(|f| finding_line(f, "")))
        // Two columns in: under the label, the pane is too narrow for the
        // message to read as more than a word or two per row.
        .flat_map(|line| wrap_line_hanging(line, width, 2))
        .collect()
}

/// Explorer lines for a "why unverified" reason, one per `; `-separated
/// failure (each OCSP responder / CRL distribution point), under its key.
fn reason_lines(detail: &str) -> impl Iterator<Item = Line<'static>> + '_ {
    detail.split("; ").map(|part| {
        Line::from(vec![
            Span::raw(format!("  {:<22}", "")),
            Span::styled(format!("↳ {}", part), UNVERIFIED),
        ])
    })
}

/// Section heading for the explorer.
fn section(title: &str) -> Line<'static> {
    Line::from(Span::styled(
        format!("── {} ", title),
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
    ))
}

/// Key/value line for the explorer ("None" values are dimmed).
fn kv(key: &str, value: impl Into<String>) -> Line<'static> {
    let value = value.into();
    let value_style = if value == "None" || value.is_empty() {
        DIM
    } else {
        Style::new()
    };
    Line::from(vec![
        Span::styled(format!("  {:<22}", key), DIM),
        Span::styled(value, value_style),
    ])
}

/// An explorer key/value line for a status label, colored by its tone.
fn kv_status(key: &str, label: &StatusLabel) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {:<22}", key), DIM),
        Span::styled(status_text(label), tone_style(label.tone)),
    ])
}

/// An explorer key/value line for an on-demand check still in flight.
fn kv_checking(key: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {:<22}", key), DIM),
        Span::styled(CHECKING, CHECKING_STYLE),
    ])
}

/// Where a wrapped explorer line continues: under its value for a key/value
/// line (the first of several spans: a key, a severity label, a bullet), else
/// under its own first character. Capped at half the width, or a long label
/// would leave the value a sliver of a narrow terminal.
fn hanging_indent(line: &Line, width: usize) -> usize {
    let hang = match line.spans.as_slice() {
        [first, _, ..] => first.width(),
        [only] => only.content.len() - only.content.trim_start().len(),
        [] => 0,
    };
    if hang <= width / 2 {
        hang
    } else {
        // Under the label instead, past its indentation.
        let text = line.spans.first().map_or("", |s| s.content.as_ref());
        (text.len() - text.trim_start().len() + 2).min(width / 2)
    }
}

/// Splits one explorer line into rows of at most `width` columns, keeping its
/// styles: at the last space that fits, else anywhere (fingerprints, URLs and
/// log ids have no spaces), with continuation rows indented by
/// [`hanging_indent`]. The explorer scrolls by row, so it wraps here rather
/// than with `Paragraph::wrap`, whose row count it could not know.
fn wrap_line(line: Line<'static>, width: usize) -> Vec<Line<'static>> {
    let hang = hanging_indent(&line, width);
    wrap_line_hanging(line, width, hang)
}

/// [`wrap_line`] with continuation rows indented by `hang` columns.
fn wrap_line_hanging(line: Line<'static>, width: usize, hang: usize) -> Vec<Line<'static>> {
    if width == 0 || line.width() <= width {
        return vec![line];
    }
    let hang = hang.min(width / 2);
    let line_style = line.style;
    // One cell per character, with its span's style.
    let cells: Vec<(char, Style, usize)> = line
        .spans
        .iter()
        .flat_map(|span| {
            span.content
                .chars()
                .map(move |c| (c, span.style, Span::raw(c.to_string()).width()))
        })
        .collect();

    type Cell = (char, Style, usize);
    let width_of = |row: &[Cell]| row.iter().map(|c| c.2).sum::<usize>();
    let mut rows: Vec<Vec<Cell>> = Vec::new();
    let mut row: Vec<Cell> = Vec::new();
    for cell in cells {
        // A row holding only its indent takes the cell even if it overflows
        // (a wide character in a sliver of a terminal), or this never ends.
        while width_of(&row) + cell.2 > width && row.len() > hang {
            // At the last space past the indent (on the first row, past the
            // key), so a key stays with its value; else right here.
            let mut col = 0;
            let mut at = None;
            for (i, c) in row.iter().enumerate() {
                if c.0 == ' ' && col >= hang {
                    at = Some(i);
                }
                col += c.2;
            }
            let carried = match at {
                Some(i) => row.split_off(i).split_off(1),
                None => Vec::new(),
            };
            rows.push(std::mem::take(&mut row));
            row.extend(std::iter::repeat_n((' ', Style::new(), 1), hang));
            row.extend(carried);
        }
        if cell.0 == ' ' && !rows.is_empty() && row.len() == hang {
            continue; // No leading spaces on a continuation row.
        }
        row.push(cell);
    }
    rows.push(row);

    rows.into_iter()
        .map(|cells| {
            let mut spans: Vec<Span<'static>> = Vec::new();
            for (c, style, _) in cells {
                match spans.last_mut() {
                    Some(last) if last.style == style => last.content.to_mut().push(c),
                    _ => spans.push(Span::styled(c.to_string(), style)),
                }
            }
            Line::from(spans).style(line_style)
        })
        .collect()
}

/// The explorer's rows for a content `width` (inside the borders): every
/// line of [`detail_lines`], wrapped. The source of truth for both what is
/// drawn and the maximum scroll position (`detail_line_count`).
fn detail_rows(app: &App, width: u16) -> Vec<Line<'static>> {
    detail_lines(app)
        .into_iter()
        .flat_map(|line| wrap_line(line, usize::from(width)))
        .collect()
}

/// Builds the full certificate report shown by the explorer, one logical
/// line each: [`detail_rows`] wraps them to the terminal's width.
fn detail_lines(app: &App) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    match app.slots.get(app.selected).and_then(|s| s.as_ref()) {
        None => lines.push(Line::from(Span::styled("⋯ checking…", DIM))),
        Some(HostOutcome::Failed { kind, detail }) => {
            lines.push(failed_headline(kind));
            lines.push(Line::default());
            lines.extend(failure_lines(detail));
        }
        Some(HostOutcome::Checked(tls)) => {
            let cert = &tls.certificate;
            let v = app.verdict_of(tls);
            let color = verdict_color(v);

            let mut headline = vec![Span::styled(
                format!("{} {}", verdict_symbol(v), v.label()),
                Style::new().fg(color).add_modifier(Modifier::BOLD),
            )];
            if let Some(grade) = &tls.grade {
                headline.push(Span::styled(
                    format!("  ·  Grade {} ({}/100)", grade.grade, grade.score),
                    Style::new().fg(color).add_modifier(Modifier::BOLD),
                ));
            }
            lines.push(Line::from(headline));

            // What to act on first, before the facts behind it.
            let findings = app.assessment_of(tls).findings;
            if !findings.is_empty() {
                lines.push(section(&format!("Findings ({})", findings.len())));
                for finding in &findings {
                    lines.push(finding_line(finding, "  "));
                }
            }

            let subject = &cert.subject;
            lines.push(section("Subject"));
            lines.push(common_name_line(&subject.common_name));
            lines.extend(name_attributes([
                ("Organization", &subject.organization),
                ("Org. Unit", &subject.organization_unit),
                ("Locality", &subject.locality),
                ("State/Province", &subject.state_or_province),
                ("Country", &subject.country_or_region),
            ]));

            lines.push(section("Issuer"));
            lines.push(common_name_line(&cert.issued.common_name));
            lines.extend(name_attributes([
                ("Organization", &cert.issued.organization),
                ("Country", &cert.issued.country_or_region),
            ]));

            lines.push(section("Validity"));
            lines.push(kv("Not Before", cert.valid_from.clone()));
            lines.push(kv("Not After", cert.valid_to.clone()));
            lines.push(kv(
                "Remaining",
                if cert.is_expired {
                    format!("expired {}d ago", -cert.validity_days)
                } else {
                    format!("{}d ({}h)", cert.validity_days, cert.validity_hours)
                },
            ));

            lines.push(section("Trust & Revocation"));
            lines.push(kv(
                "Self-signed",
                if cert.is_self_signed { "yes" } else { "no" },
            ));
            lines.push(kv(
                "Trust",
                match &cert.trust {
                    tlschecker::TrustStatus::Trusted => "trusted".to_string(),
                    tlschecker::TrustStatus::Untrusted { reason } => {
                        format!("untrusted · {}", reason)
                    }
                    tlschecker::TrustStatus::Unknown => "unknown".to_string(),
                },
            ));
            // An Unknown's reason gets one line per `; `-separated part (one
            // per OCSP responder or CRL distribution point), easier to read
            // than one wrapped run.
            let revocation = revocation_label(cert);
            if app.is_running(app.selected, OnDemand::Revocation) {
                lines.push(kv_checking("Revocation"));
            } else {
                lines.push(kv_status("Revocation", &revocation));
                if revocation.tone == Tone::Unverified {
                    lines.extend(revocation.detail.into_iter().flat_map(reason_lines));
                }
            }
            if app.is_running(app.selected, OnDemand::Ct) {
                lines.push(kv_checking("CT (crt.sh)"));
            } else if let Some(ct) = ct_label(tls) {
                lines.push(kv_status("CT (crt.sh)", &ct));
                if ct.tone == Tone::Unverified {
                    lines.extend(ct.detail.into_iter().flat_map(reason_lines));
                }
            }

            lines.push(section("Certificate"));
            lines.push(kv("Serial Number", cert.cert_sn.clone()));
            lines.push(kv(
                "Version",
                cert.x509_version()
                    .map_or_else(|| "unknown".to_string(), |v| v.to_string()),
            ));
            lines.push(kv("Signature Alg.", cert.cert_alg.clone()));
            lines.push(kv(
                "Public Key",
                format!("{} {}-bit", cert.cert_key_algorithm, cert.cert_key_bits),
            ));
            lines.push(kv("SHA-256", cert.cert_sha256.clone()));
            lines.push(kv("SHA-1", cert.cert_sha1.clone()));
            if let Some(skid) = &cert.subject_key_id {
                lines.push(kv("Subject Key ID", skid.clone()));
            }
            if let Some(akid) = &cert.authority_key_id {
                lines.push(kv("Authority Key ID", akid.clone()));
            }
            if let Some(level) = &cert.validation_level {
                lines.push(kv("Validation Level", level.clone()));
            }
            if !cert.key_usage.is_empty() {
                lines.push(kv("Key Usage", cert.key_usage.join(", ")));
            }
            if !cert.ext_key_usage.is_empty() {
                lines.push(kv("Ext Key Usage", cert.ext_key_usage.join(", ")));
            }
            lines.push(kv(
                "Basic Constraints",
                match cert.path_len {
                    Some(n) => format!("CA:{}, pathlen:{}", cert.is_ca, n),
                    None => format!("CA:{}", cert.is_ca),
                },
            ));

            if !cert.ocsp_urls.is_empty()
                || !cert.ca_issuer_urls.is_empty()
                || !cert.crl_urls.is_empty()
            {
                lines.push(section("Issuer & Revocation URLs"));
                for url in &cert.ocsp_urls {
                    lines.push(kv("OCSP", url.clone()));
                }
                for url in &cert.ca_issuer_urls {
                    lines.push(kv("CA Issuers", url.clone()));
                }
                for url in &cert.crl_urls {
                    lines.push(kv("CRL", url.clone()));
                }
            }

            lines.push(section("Connection"));
            lines.push(kv("Protocol", tls.cipher.version.clone()));
            lines.push(kv(
                "Cipher Suite",
                format!("{} ({}-bit)", tls.cipher.name, tls.cipher.bits),
            ));
            lines.push(kv("Key Exchange", key_exchange_text(&tls.cipher)));
            if let Some(alpn) = &tls.cipher.alpn {
                lines.push(kv("ALPN", alpn.clone()));
            }

            lines.push(section(&format!(
                "Subject Alternative Names ({})",
                cert.sans.len()
            )));
            for san in &cert.sans {
                lines.push(kv("DNS", san.clone()));
            }

            if !cert.scts.is_empty() {
                lines.push(section(&format!("Embedded SCTs ({})", cert.scts.len())));
                // Two lines each: a 64-hex log id and its timestamp.
                for sct in &cert.scts {
                    lines.push(kv("Log", sct.log_id.clone()));
                    lines.push(kv("  Submitted", sct.timestamp.clone()));
                }
            }

            if let Some(chain) = &cert.chain {
                lines.push(section(&format!("Certificate Chain ({})", chain.len())));
                for (i, link) in chain.iter().enumerate() {
                    lines.push(Line::from(Span::styled(
                        format!("  #{} {}", i + 1, link.subject),
                        Style::new().add_modifier(Modifier::BOLD),
                    )));
                    lines.push(kv("  Issuer", link.issuer.clone()));
                    lines.push(kv(
                        "  Valid",
                        format!("{} → {}", link.valid_from, link.valid_to),
                    ));
                    lines.push(kv("  Signature", link.signature_algorithm.clone()));
                    lines.push(kv("  Key", link.key_label()));
                    // Only intermediates have one: the leaf's is above.
                    if link.revocation_status != tlschecker::RevocationStatus::NotChecked {
                        let label = revocation_label_of(
                            &link.revocation_status,
                            link.revocation_detail.as_deref(),
                        );
                        lines.push(kv_status("  Revocation", &label));
                    }
                }
            }

            if let Some(grade) = &tls.grade {
                lines.push(section("Grade Breakdown"));
                for cat in &grade.categories {
                    lines.push(Line::from(vec![
                        Span::styled(format!("  {:<22}", cat.category), DIM),
                        Span::styled(
                            format!("{:>3}  ", cat.score),
                            Style::new().fg(score_color(cat.score)),
                        ),
                        Span::raw(cat.reason.clone()),
                    ]));
                }
            }

            if let Some(scan) = &tls.scan {
                lines.push(section(if scan.timed_out {
                    "Protocol & Cipher Scan (ran out of time, may be incomplete)"
                } else {
                    "Protocol & Cipher Scan"
                }));
                for proto in &scan.protocols {
                    if !proto.tested {
                        // This build's OpenSSL cannot offer it (e.g. SSLv3),
                        // or the scan ran out of time first.
                        lines.push(kv(proto.version.label(), "not tested"));
                    } else if proto.supported && !proto.ciphers_complete {
                        // A probe got no answer: the list may be missing some.
                        let value = "supported (cipher list may be incomplete)";
                        lines.push(kv(proto.version.label(), value));
                        for cipher in &proto.ciphers {
                            lines.push(Line::from(Span::raw(format!("      · {}", cipher))));
                        }
                    } else if proto.supported {
                        lines.push(kv(proto.version.label(), "supported"));
                        for cipher in &proto.ciphers {
                            lines.push(Line::from(Span::raw(format!("      · {}", cipher))));
                        }
                    } else {
                        lines.push(kv(proto.version.label(), "not supported".to_string()));
                    }
                }

                // Only TLS 1.2 and 1.3 are enumerated (see ProtocolSupport).
                let enumerated: Vec<_> = scan
                    .protocols
                    .iter()
                    .filter_map(|p| {
                        Some((
                            p.version,
                            p.key_exchanges_complete,
                            p.key_exchanges.as_ref()?,
                        ))
                    })
                    .collect();
                if !enumerated.is_empty() {
                    lines.push(section("Key Exchange Scan"));
                    for (version, complete, kexes) in enumerated {
                        // A probe got no answer: the list may be missing some.
                        let partial = if complete { "" } else { "may be incomplete" };
                        if kexes.is_empty() {
                            let none = if complete {
                                "none identified".to_string()
                            } else {
                                format!("none identified ({partial})")
                            };
                            lines.push(kv(version.label(), none));
                            continue;
                        }
                        lines.push(kv(version.label(), partial));
                        for kex in kexes {
                            lines.push(Line::from(vec![
                                Span::raw("      · "),
                                key_exchange_span(Some(kex)),
                            ]));
                        }
                    }
                }
            }
        }
    }
    lines
}

/// The library's placeholder for a name attribute the certificate lacks
/// (the JSON output maps it to `null`).
const ABSENT: &str = "None";

/// A name's Common Name, always shown: one that is absent (a certificate
/// named by its SANs only) says so.
fn common_name_line(value: &str) -> Line<'static> {
    if value == ABSENT {
        Line::from(vec![
            Span::styled(format!("  {:<22}", "Common Name"), DIM),
            Span::styled("(none)", DIM),
        ])
    } else {
        kv("Common Name", value)
    }
}

/// The attributes of a name the certificate has, one line each; absent
/// ones are left out rather than listed as `None`.
fn name_attributes<const N: usize>(attributes: [(&str, &String); N]) -> Vec<Line<'static>> {
    attributes
        .into_iter()
        .filter(|(_, value)| value.as_str() != ABSENT)
        .map(|(key, value)| kv(key, value.clone()))
        .collect()
}

/// Number of rows in the explorer's content, wrapped to the content width
/// of a terminal `width` columns wide: the scroll clamp bound.
pub fn detail_line_count(app: &App, width: u16) -> usize {
    detail_rows(app, explorer_content_width(width)).len()
}

/// The explorer's text width inside its borders, for a `width`-column area.
fn explorer_content_width(width: u16) -> u16 {
    width.saturating_sub(2)
}

/// The last scroll offset that still shows a full page of the explorer on a
/// terminal of `size`: its rows, wrapped to that width, less the rows that
/// fit between its borders and above the footer. The row count depends on
/// the width, so this changes when the terminal is resized.
pub fn scroll_max(app: &App, size: Size) -> usize {
    detail_line_count(app, size.width).saturating_sub(explorer_visible_rows(size.height))
}

/// Rows of content the explorer shows on a terminal `height` rows tall:
/// less the footer and the two borders.
pub fn explorer_visible_rows(height: u16) -> usize {
    usize::from(height.saturating_sub(3))
}

/// Full-screen certificate explorer for the selected host.
fn draw_explorer(frame: &mut Frame, app: &App) {
    let [main, footer] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(frame.area());

    let label = app.labels.get(app.selected).cloned().unwrap_or_default();
    let lines = detail_rows(app, explorer_content_width(main.width));
    let total = lines.len();
    let visible = explorer_visible_rows(frame.area().height);
    // The event loop clamps the offset before drawing, but a narrower content
    // (a wider terminal) must never scroll it past the end.
    let scroll = app.detail_scroll.min(total.saturating_sub(visible));
    let position = if total > visible {
        format!(
            " {}–{}/{} ",
            scroll + 1,
            (scroll + visible).min(total),
            total
        )
    } else {
        String::new()
    };

    // Where this host is in the list `n`/`p` walk.
    let hosts = &app.explore_order;
    let place = match hosts.iter().position(|&i| i == app.selected) {
        Some(row) if hosts.len() > 1 => format!("· {}/{} ", row + 1, hosts.len()),
        _ => String::new(),
    };
    let block = Block::bordered()
        .title(format!(" {} — certificate {place}", label))
        .title(Line::from(position).style(DIM).right_aligned());
    frame.render_widget(
        Paragraph::new(lines)
            .scroll((u16::try_from(scroll).unwrap_or(u16::MAX), 0))
            .block(block),
        main,
    );

    draw_footer(frame, app, footer);
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    if let Some(flash) = &app.flash {
        let color = match flash.kind {
            FlashKind::Success => Color::Green,
            FlashKind::Error => Color::Red,
        };
        frame.render_widget(
            Line::from(format!(" {} ", flash.text))
                .style(Style::new().fg(color).add_modifier(Modifier::BOLD)),
            area,
        );
    } else {
        frame.render_widget(
            footer_line(footer_hints(app), usize::from(area.width)),
            area,
        );
    }
}

/// Every key, for the `?` overlay: key, on the fleet list, in the explorer.
/// The README's key table says the same.
const HELP_KEYS: [(&str, &str, &str); 14] = [
    ("j/k, ↑/↓", "move", "scroll"),
    ("PgUp/PgDn", "a page of hosts", "page"),
    ("Space", "", "page down"),
    ("g/G, Home/End", "first / last host", "top / bottom"),
    ("⏎", "open the explorer", "back"),
    ("Esc, ⌫", "clear filter / quit", "back"),
    ("r / c", "check revocation / CT", "same"),
    ("e", "export the chain as PEM", "same"),
    ("/", "search host names", ""),
    ("f", "only hosts with problems", ""),
    ("s", "sort: severity, expiry", ""),
    ("?", "this help", "same"),
    ("n / p", "", "next / previous host"),
    ("q, Ctrl+C", "quit", "quit"),
];

/// The `?` overlay: every key on both screens, and what the marks mean.
fn draw_help(frame: &mut Frame) {
    let head = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
    let mut lines = vec![Line::from(vec![
        Span::styled(format!(" {:<15}", "Key"), head),
        Span::styled(format!("{:<25}", "Fleet list"), head),
        Span::styled("Explorer", head),
    ])];
    for (key, fleet, explorer) in HELP_KEYS {
        lines.push(Line::from(vec![
            Span::raw(format!(" {key:<15}")),
            Span::styled(format!("{fleet:<25}"), DIM),
            Span::styled(explorer, DIM),
        ]));
    }
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(" Marks", head)));
    let mark = |symbol: &'static str, style: Style, meaning: &'static str| {
        [
            Span::styled(format!(" {symbol} "), style),
            Span::styled(meaning, DIM),
        ]
    };
    let marks = [
        mark("✓", Style::new().fg(Color::Green), "healthy "),
        mark("⚠", Style::new().fg(Color::Yellow), "warning "),
        mark("✗", Style::new().fg(Color::Red), "critical "),
        mark(FAILED_MARK, FAILED, "not checked "),
        mark("⋯", DIM, "pending"),
    ];
    lines.push(Line::from(marks.into_iter().flatten().collect::<Vec<_>>()));
    lines.push(Line::from(
        [
            mark(
                "?",
                UNVERIFIED.add_modifier(Modifier::BOLD),
                "a requested check got no answer ",
            ),
            mark("·", DIM, "info finding"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>(),
    ));

    let height = lines.len() as u16 + 2;
    let area = centered_rect(64, height, frame.area());
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .title(" Keys ")
        .title_bottom(Line::from(" any key closes ").style(DIM).right_aligned())
        .border_style(Style::new().fg(Color::Cyan));
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    let popup_layout = Layout::vertical([
        Constraint::Length(r.height.saturating_sub(height) / 2),
        Constraint::Length(height),
        Constraint::Min(0),
    ])
    .split(r);

    Layout::horizontal([
        Constraint::Length(r.width.saturating_sub(width) / 2),
        Constraint::Length(width),
        Constraint::Min(0),
    ])
    .split(popup_layout[1])[1]
}

fn draw_export_prompt(frame: &mut Frame, prompt: &ExportPrompt) {
    // Grow by a line for the error, so the failure is attached to the input it
    // refers to instead of sitting in the footer rows away.
    let height = if prompt.error.is_some() { 4 } else { 3 };
    let area = centered_rect(60, height, frame.area());
    frame.render_widget(Clear, area);
    let border = if prompt.error.is_some() {
        Color::Red
    } else {
        Color::Cyan
    };
    let block = Block::bordered()
        .title(" Export Certificate ")
        .border_style(Style::new().fg(border));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = vec![Line::from(vec![
        Span::raw(" Path: "),
        Span::styled(prompt.path.as_str(), Style::new().fg(Color::Yellow)),
        Span::styled("█", Style::new().fg(Color::Cyan)),
    ])];
    if let Some(error) = &prompt.error {
        lines.push(Line::from(Span::styled(
            format!(" {} — edit and retry, Esc cancels", error),
            Style::new().fg(Color::Red),
        )));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

fn score_color(score: u8) -> Color {
    match score {
        80..=100 => Color::Green,
        50..=79 => Color::Yellow,
        _ => Color::Red,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::make_test_tls;
    use crate::tui::state::Flash;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    /// Renders the app into a test buffer of the given size and returns its
    /// text content.
    fn render_sized(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer.content().iter().map(|cell| cell.symbol()).collect()
    }

    /// Renders the app at the default test size.
    fn render(app: &App) -> String {
        render_sized(app, 110, 32)
    }

    /// Foreground color of the footer (the frame's last row), which is what
    /// distinguishes a success flash from an error one.
    fn footer_fg(app: &App) -> Color {
        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..110)
            .filter_map(|x| buffer.cell((x, 31)))
            .find(|cell| cell.symbol() != " ")
            .expect("footer row should have content")
            .fg
    }

    fn app_with(outcomes: Vec<(usize, HostOutcome)>, labels: &[&str]) -> App {
        let labels: Vec<String> = labels.iter().map(|s| s.to_string()).collect();
        let mut app = App::new(&labels);
        for (index, outcome) in outcomes {
            app.record(index, outcome);
        }
        app
    }

    /// A host whose requested revocation and CT checks both came back
    /// `Unknown`, with the reasons the library records.
    fn unverified_tls() -> TLS {
        let mut tls = make_test_tls();
        tls.certificate.revocation_status = tlschecker::RevocationStatus::Unknown;
        tls.certificate.revocation_detail = Some(
            "OCSP: http://ocsp.example.com: response signature verification failed; \
             CRL: certificate lists no CRL distribution point"
                .to_string(),
        );
        tls.apply_ct_lookup(Err(tlschecker::TLSError::Unknown(
            "CT lookup returned HTTP 502 Bad Gateway".to_string(),
        )));
        tls
    }

    #[test]
    fn test_unverified_checks_are_marked_and_explained() {
        let mut ok = make_test_tls();
        ok.certificate.revocation_status = tlschecker::RevocationStatus::Good;
        let app = app_with(
            vec![
                (0, HostOutcome::Checked(Box::new(unverified_tls()))),
                (1, HostOutcome::Checked(Box::new(ok))),
            ],
            &["outage.example", "good.example"],
        );
        let content = render(&app);

        // Marked in the list and counted in the tally...
        assert!(content.contains("outage.example  ?"));
        assert!(!content.contains("good.example  ?"));
        assert!(content.contains("? 1 unverified"));
        // ...and explained in the detail pane, not just shown as "Unknown".
        assert!(content.contains("Not verified"));
        assert!(content.contains("? Revocation: OCSP: http://ocsp.example.com: response"));
        assert!(content.contains("? CT: CT lookup returned HTTP 502 Bad Gateway"));
    }

    #[test]
    fn test_certificate_text_cannot_reach_the_terminal_as_control_characters() {
        // ratatui drops them; the dashboard relies on it (see `crate::escape`).
        let hostile = "evil\n\r\u{1b}[2J\u{7}\u{7f}\u{9b}2K";
        let mut tls = make_test_tls();
        tls.certificate.subject.common_name = hostile.to_string();
        tls.certificate.issued.organization = hostile.to_string();
        tls.certificate.sans = vec![hostile.to_string()];
        tls.certificate.ocsp_urls = vec![hostile.to_string()];
        tls.certificate.chain.as_mut().unwrap()[0].subject = hostile.to_string();
        tls.certificate.security_warnings =
            vec![tlschecker::SecurityWarning::ExpiringIntermediate(
                hostile.to_string(),
            )];
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["hostile.example"],
        );
        let fleet = render(&app);
        app.open_detail();
        for content in [fleet, render_sized(&app, 110, 80)] {
            assert!(content.contains("evil"), "{content}");
            assert!(!content.contains(char::is_control), "{content:?}");
        }
    }

    #[test]
    fn test_verified_host_shows_no_unverified_marks() {
        let mut ok = make_test_tls();
        ok.certificate.revocation_status = tlschecker::RevocationStatus::Good;
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(ok)))],
            &["verified.example"],
        );
        let content = render(&app);
        assert!(!content.contains("Not verified"));
        assert!(!content.contains("unverified"));
    }

    #[test]
    fn test_explorer_lists_each_unverified_reason() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(unverified_tls())))],
            &["unverified.example"],
        );
        app.open_detail();
        let content = render_sized(&app, 110, 60);
        assert!(content
            .contains("↳ OCSP: http://ocsp.example.com: response signature verification failed"));
        assert!(content.contains("↳ CRL: certificate lists no CRL distribution point"));
        assert!(content.contains("↳ CT lookup returned HTTP 502 Bad Gateway"));
    }

    #[test]
    fn test_detail_pane_shows_readable_revocation_and_ct() {
        let mut tls = make_test_tls();
        tls.certificate.revocation_status = tlschecker::RevocationStatus::Revoked(
            "Revoked at Sep  1 12:00:00 2026 GMT".to_string(),
        );
        tls.apply_ct(tlschecker::ct::CtStatus::Logged {
            crtsh_id: 1,
            crtsh_url: "https://crt.sh/?id=1".to_string(),
        });
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["revoked.example"],
        );
        let content = render(&app);
        assert!(content.contains("Revocation Revoked (at Sep  1 12:00:00 2026 GMT)"));
        assert!(!content.contains("Revoked(\""), "no Debug formatting");
        assert!(content.contains(&format!("{:<11}Logged · https://crt.sh/?id=1", "CT")));
    }

    /// Foreground color of the first cell of `needle` on screen.
    fn fg_of(app: &App, needle: &str) -> Color {
        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        for y in 0..32 {
            let row: String = (0..110)
                .map(|x| buffer[(x, y)].symbol().to_string())
                .collect();
            if let Some(byte) = row.find(needle) {
                let x = row[..byte].chars().count() as u16;
                return buffer[(x, y)].fg;
            }
        }
        panic!("{needle:?} not on screen");
    }

    #[test]
    fn test_revocation_color_follows_its_tone() {
        let mut revoked = make_test_tls();
        revoked.certificate.revocation_status =
            tlschecker::RevocationStatus::Revoked("Revoked via CRL".to_string());
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(revoked)))],
            &["revoked.example"],
        );
        assert_eq!(fg_of(&app, "Revoked (via CRL)"), Color::Red);

        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(unverified_tls())))],
            &["unverified.example"],
        );
        assert_eq!(fg_of(&app, "Unknown"), Color::Yellow);
    }

    #[test]
    fn test_key_exchange_color_says_post_quantum_or_weak() {
        let tls = make_test_tls(); // X25519MLKEM768
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls.clone())))],
            &["pq.example"],
        );
        assert_eq!(fg_of(&app, "X25519MLKEM768 (post-quantum)"), Color::Green);

        let mut weak = tls.clone();
        weak.cipher.key_exchange = Some(tlschecker::kex::KeyExchange {
            method: tlschecker::kex::KexMethod::Dhe,
            group: None,
            bits: Some(1024),
            dh_prime: None,
        });
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(weak)))],
            &["dhe.example"],
        );
        assert_eq!(fg_of(&app, "DHE 1024-bit"), Color::Red);

        let mut unknown = tls;
        unknown.cipher.key_exchange = None;
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(unknown)))],
            &["unknown.example"],
        );
        assert!(render(&app).contains(&format!("{:<11}unknown", "Exchange")));
    }

    #[test]
    fn test_detail_pane_values_share_one_column() {
        let mut tls = make_test_tls();
        tls.certificate.revocation_status = tlschecker::RevocationStatus::Good;
        tls.apply_ct(tlschecker::ct::CtStatus::Unknown);
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["aligned.example"],
        );
        let content = render(&app);
        let rows: Vec<String> = content
            .chars()
            .collect::<Vec<_>>()
            .chunks(110)
            .map(|r| r.iter().collect())
            .collect();
        // (key, first characters of its value) for every line of the facts block.
        let facts = [
            ("Protocol", "TLSv1.3"),
            ("Exchange", "X25519MLKEM768"),
            ("Issuer", "Test CA"),
            ("Key", "RSA"),
            ("Revocation", "Not revoked"),
            ("CT", "Unknown"),
            ("Trust", "unknown"),
            ("SHA-256", "AB:CD:EF"),
        ];
        let columns: Vec<(&str, usize)> = facts
            .iter()
            .map(|(key, value)| {
                let row = rows
                    .iter()
                    .find(|r| r.contains(&format!("│{key} ")))
                    .unwrap_or_else(|| panic!("no {key} line"));
                let byte = row
                    .find(value)
                    .unwrap_or_else(|| panic!("no {value} on {row}"));
                (*key, row[..byte].chars().count())
            })
            .collect();
        assert!(
            columns.iter().all(|(_, col)| *col == columns[0].1),
            "values must start in one column: {columns:?}"
        );
    }

    #[test]
    fn test_detail_pane_omits_ct_when_not_requested() {
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["plain.example"],
        );
        let content = render(&app);
        assert!(content.contains("Revocation Not checked"));
        assert!(!content.contains("│CT "));
    }

    /// The explorer gives the X.509 version, as JSON and text do: 3, not 2.
    #[test]
    fn test_explorer_shows_the_x509_version() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(unverified_tls())))],
            &["unverified.example"],
        );
        app.open_detail();
        let version = detail_lines(&app)
            .iter()
            .map(|line| line.to_string())
            .find(|line| line.contains("Version"))
            .expect("a Version line");
        assert!(version.trim_end().ends_with(" 3"), "{version}");
    }

    #[test]
    fn test_explorer_groups_trust_revocation_and_ct() {
        let mut tls = unverified_tls();
        tls.certificate.scts = vec![tlschecker::sct::Sct {
            version: 0,
            log_id: "ab".repeat(32),
            timestamp_ms: 0,
            timestamp: "2026-09-10T20:21:55Z".to_string(),
        }];
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["unverified.example"],
        );
        app.open_detail();
        let content = render_sized(&app, 110, 70);
        let section = content
            .split("── Trust & Revocation")
            .nth(1)
            .and_then(|rest| rest.split("── ").next())
            .expect("a Trust & Revocation section");
        for needle in ["Self-signed", "Trust", "Revocation", "CT (crt.sh)"] {
            assert!(section.contains(needle), "{needle} belongs in the section");
        }
        let validity = content
            .split("── Validity")
            .nth(1)
            .unwrap()
            .split("── ")
            .next()
            .unwrap();
        assert!(!validity.contains("Revocation"));
        // SCT log id and timestamp on separate lines, so neither is cut off.
        assert!(content.contains(&"ab".repeat(32)));
        assert!(content.contains("2026-09-10T20:21:55Z"));
    }

    #[test]
    fn test_footer_offers_checks_not_yet_run() {
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["plain.example"],
        );
        assert!(render(&app).contains("e export · r revocation · c CT · / search"));

        let mut done = make_test_tls();
        done.certificate.revocation_status = tlschecker::RevocationStatus::Good;
        done.apply_ct(tlschecker::ct::CtStatus::Logged {
            crtsh_id: 1,
            crtsh_url: "https://crt.sh/?id=1".to_string(),
        });
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(done)))],
            &["done.example"],
        );
        let content = render(&app);
        assert!(content.contains("e export · / search"));
        assert!(!content.contains("r revocation"));
    }

    #[test]
    fn test_running_checks_show_checking_in_pane_and_explorer() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["plain.example"],
        );
        app.begin_check(OnDemand::Revocation).unwrap();
        app.begin_check(OnDemand::Ct).unwrap();

        let content = render(&app);
        assert!(content.contains(&format!("{:<11}checking…", "Revocation")));
        assert!(content.contains(&format!("{:<11}checking…", "CT")));
        // Nothing left to offer while both run.
        assert!(!content.contains("r revocation"));

        app.open_detail();
        let content = render_sized(&app, 110, 60);
        assert!(content.contains(&format!("  {:<22}checking…", "Revocation")));
        assert!(content.contains(&format!("  {:<22}checking…", "CT (crt.sh)")));
    }

    #[test]
    fn test_draw_pending_and_progress() {
        let app = app_with(vec![], &["example.com", "other.example"]);
        let content = render(&app);
        assert!(content.contains("0/2 checked"));
        assert!(content.contains("example.com"));
        assert!(content.contains("checking"));
        assert!(content.contains("2 pending"));
    }

    #[test]
    fn test_draw_checked_host_shows_grade_and_facts() {
        let mut tls = make_test_tls();
        tls.grade = Some(tlschecker::grading::TLSGrade {
            grade: "A+".to_string(),
            score: 97,
            categories: vec![
                tlschecker::grading::CategoryScore {
                    category: "Protocol Version".to_string(),
                    score: 100,
                    reason: "TLS 1.3".to_string(),
                },
                tlschecker::grading::CategoryScore {
                    category: "Certificate Key Size".to_string(),
                    score: 90,
                    reason: "EC 256-bit".to_string(),
                },
            ],
        });
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["test.example.com"],
        );
        let content = render(&app);
        assert!(content.contains("1 hosts checked"));
        assert!(content.contains("test.example.com"));
        assert!(content.contains("Grade A+ (97/100)"));
        // Only the category that cost points gets a gauge.
        assert!(content.contains("Certificate Key Size    90"), "{content}");
        assert!(!content.contains("Protocol Version"), "{content}");
        assert!(content.contains("TLSv1.3"));
        assert!(content.contains("1 healthy"));
        assert!(content.contains("Healthy"));
    }

    #[test]
    fn test_draw_untrusted_host_shows_trust_fact() {
        let mut tls = make_test_tls();
        tls.certificate.trust = tlschecker::TrustStatus::Untrusted {
            reason: "self-signed certificate".to_string(),
        };
        // TLS::from appends this alongside setting the trust field; mirror that
        // so the fleet verdict reflects it too.
        tls.certificate
            .security_warnings
            .push(tlschecker::SecurityWarning::Untrusted(
                "Certificate chain is not trusted: self-signed certificate".to_string(),
            ));
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["test.example.com"],
        );
        let content = render(&app);
        assert!(content.contains("Trust"));
        assert!(content.contains("untrusted"));
        // A trust failure downgrades the fleet verdict out of Healthy.
        assert!(content.contains("1 warning"));
    }

    #[test]
    fn test_draw_failed_host() {
        let app = app_with(
            vec![(
                0,
                HostOutcome::Failed {
                    kind: "DNS",
                    detail: "no such host".to_string(),
                },
            )],
            &["nope.invalid"],
        );
        let content = render(&app);
        assert!(content.contains("nope.invalid"));
        assert!(content.contains("(DNS)"));
        assert!(content.contains("Could not check (DNS)"));
        assert!(content.contains("no such host"));
        assert!(content.contains("1 failed"));
    }

    /// The last row of a rendering: the footer.
    fn footer_row(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..width)
            .map(|x| buffer[(x, height - 1)].symbol().to_string())
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[test]
    fn test_footer_fits_80_columns_on_both_screens() {
        // A host that offers both on-demand checks: the longest footers.
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["example.com"],
        );
        assert_eq!(app.check_hints().len(), 2);
        for screen in ["fleet", "explorer"] {
            let footer = footer_row(&app, 80, 24);
            assert!(
                Span::raw(footer.as_str()).width() <= 80,
                "{screen}: {footer}"
            );
            // Ends on a whole hint, and the way to every other key is there.
            assert!(footer.ends_with("? help · q quit"), "{screen}: {footer}");
            assert!(footer.contains("r revocation · c CT"), "{screen}: {footer}");
            // Wide enough, nothing is dropped.
            let wide = footer_row(&app, 140, 24);
            assert!(wide.contains("g/G"), "{screen}: {wide}");
            app.open_detail();
        }
    }

    #[test]
    fn test_footer_drops_the_least_needed_hints_first() {
        let hints = || {
            vec![
                hint("j/k", "move", 2),
                hint("⏎", "explore", 1),
                hint("e", "export", 4),
                hint("g/G", "first/last", 5),
                hint("?", "help", 0),
                hint("q", "quit", 0),
            ]
        };
        let full = footer_line(hints(), 200).to_string();
        assert_eq!(
            full,
            " j/k move · ⏎ explore · e export · g/G first/last · ? help · q quit"
        );
        assert_eq!(hints_width(&hints()), Span::raw(full.as_str()).width());

        let text = |width| footer_line(hints(), width).to_string();
        assert_eq!(
            text(50),
            " j/k move · ⏎ explore · e export · ? help · q quit"
        );
        assert_eq!(text(40), " j/k move · ⏎ explore · ? help · q quit");
        assert_eq!(text(30), " ⏎ explore · ? help · q quit");
        // Too narrow even for those: `?` and `q` stay.
        assert_eq!(text(5), " ? help · q quit");
    }

    #[test]
    fn test_help_lists_every_key_and_mark_on_both_screens() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["example.com"],
        );
        assert!(!render_sized(&app, 80, 24).contains("any key closes"));
        app.help_open = true;
        for screen in ["fleet", "explorer"] {
            let screen_text = render_sized(&app, 80, 24);
            for (key, _, explorer) in HELP_KEYS {
                assert!(screen_text.contains(key), "{screen}: {key} missing");
                assert!(
                    screen_text.contains(explorer),
                    "{screen}: {explorer} missing"
                );
            }
            for mark in [
                "✓ healthy",
                "⚠ warning",
                "✗ critical",
                "⊘ not checked",
                "⋯ pending",
            ] {
                assert!(screen_text.contains(mark), "{screen}: {mark} missing");
            }
            assert!(screen_text.contains("any key closes"), "{screen}");
            app.open_detail();
        }
        // The export prompt wins: it is the one taking the keys.
        app.begin_export();
        let screen_text = render_sized(&app, 80, 24);
        assert!(screen_text.contains("Export Certificate"));
        assert!(!screen_text.contains("any key closes"));
    }

    #[test]
    fn test_list_says_how_it_is_sorted_filtered_and_searched() {
        let mut app = app_with(
            vec![
                (0, HostOutcome::Checked(Box::new(make_test_tls()))),
                (
                    1,
                    HostOutcome::Failed {
                        kind: "DNS",
                        detail: "no such host".to_string(),
                    },
                ),
            ],
            &["good.example", "down.example"],
        );
        let plain = render_sized(&app, 100, 24);
        assert!(!plain.contains("by severity") && !plain.contains(" of 2"));

        // A search too long for the line keeps its end, the part being typed.
        for c in "a-very-long-search-that-does-not-fit".chars() {
            app.search_push(c);
        }
        app.open_search();
        let long = render_sized(&app, 100, 24);
        assert!(long.contains("/…"), "{long}");
        assert!(long.contains("not-fit█"), "{long}");
        app.cancel_search();

        app.cycle_sort();
        app.toggle_problems_only();
        app.open_search();
        app.search_push('d');
        let screen = render_sized(&app, 100, 24);
        assert!(
            screen.contains("by severity · problems only · /d█"),
            "{screen}"
        );
        assert!(screen.contains(" 1/1 of 2 "), "{screen}");
        assert!(screen.contains("down.example") && !screen.contains("good.example"));
        // The detail pane follows the selection to the listed host.
        assert!(screen.contains("Could not check (DNS)"), "{screen}");

        app.search_push('z');
        let none = render_sized(&app, 100, 24);
        assert!(none.contains("No host matches · Esc clears"), "{none}");
        assert!(none.contains("No host matches the filter"), "{none}");
    }

    #[test]
    fn test_list_position_counts_rows_not_input_order() {
        let names: Vec<String> = (1..=30).map(|i| format!("host{i:02}.example")).collect();
        let labels: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut app = app_with(vec![], &labels);
        app.search_push('2'); // host02, host12, host20–29: 12 rows
        app.select_last(); // host29, input index 28
        let screen = render_sized(&app, 80, 16);
        assert!(screen.contains(" 12/12 "), "{screen}");
    }

    /// A checked host whose certificate has `days` (and `hours`) left; its
    /// lifetime is two years, so the fixed 15/30-day windows apply.
    fn tls_with_days_left(days: i32, hours: i32) -> TLS {
        let mut tls = make_test_tls();
        tls.certificate.validity_days = days;
        tls.certificate.validity_hours = hours;
        tls.certificate.is_expired = hours < 0;
        tls
    }

    #[test]
    fn test_rows_end_with_the_time_left_coloured_by_the_verdict() {
        let cases = [
            (tls_with_days_left(365, 8760), "365d", DIM),
            (
                tls_with_days_left(20, 480),
                "20d",
                Style::new().fg(Color::Yellow),
            ),
            (
                tls_with_days_left(10, 240),
                "10d",
                Style::new().fg(Color::Red),
            ),
            (tls_with_days_left(0, 5), "5h", Style::new().fg(Color::Red)),
            (
                tls_with_days_left(-3, -72),
                "expired",
                Style::new().fg(Color::Red),
            ),
        ];
        for (tls, text, style) in cases {
            let app = app_with(
                vec![(0, HostOutcome::Checked(Box::new(tls)))],
                &["host.example"],
            );
            let row = host_row(&app, 0, 34);
            let last = row.spans.last().unwrap();
            assert_eq!(last.content, text);
            assert_eq!(last.style, style, "{text}");
            // Right-aligned: the row fills its width exactly.
            assert_eq!(row.width(), 34, "{:?}", row.to_string());
        }
    }

    #[test]
    fn test_the_name_gives_way_to_the_time_left() {
        let long = "a-rather-long-host-name.subdomain.example.com";
        let mut tls = tls_with_days_left(52, 1248);
        tls.grade = Some(tlschecker::grading::TLSGrade {
            grade: "A+".to_string(),
            score: 98,
            categories: vec![],
        });
        let app = app_with(vec![(0, HostOutcome::Checked(Box::new(tls)))], &[long]);
        let text = host_row(&app, 0, 34).to_string();
        assert!(text.ends_with(" 52d"), "{text}");
        assert!(text.contains("…  A+"), "{text}");
        assert_eq!(Span::raw(text.as_str()).width(), 34);

        // No readable end of validity: no time left, and nothing pads the row.
        let mut unknown = make_test_tls();
        unknown.certificate.valid_to_unix = 0;
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(unknown)))],
            &["host.example"],
        );
        assert_eq!(host_row(&app, 0, 34).to_string(), "✓ host.example");
    }

    #[test]
    fn test_explorer_says_where_the_host_is_and_offers_the_next() {
        let names = ["a.example", "b.example", "c.example"];
        let outcomes = (0..3)
            .map(|i| (i, HostOutcome::Checked(Box::new(make_test_tls()))))
            .collect();
        let mut app = app_with(outcomes, &names);
        app.select_next();
        app.open_detail();
        let screen = render_sized(&app, 100, 24);
        assert!(screen.contains("b.example — certificate · 2/3"), "{screen}");
        assert!(screen.contains("n/p host"), "{screen}");
        // At 80 columns too, with both on-demand checks offered.
        let footer = footer_row(&app, 80, 24);
        assert!(footer.contains("n/p host"), "{footer}");
        assert!(footer.contains("r revocation · c CT"), "{footer}");

        // A single host: nowhere to go, so neither is shown.
        let mut alone = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["only.example"],
        );
        alone.open_detail();
        let screen = render_sized(&alone, 100, 24);
        assert!(screen.contains("only.example — certificate ─"), "{screen}");
        assert!(!screen.contains("n/p"), "{screen}");
    }

    /// The explorer's report for `tls`, one string per logical line.
    fn explorer_text(tls: TLS) -> Vec<String> {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["x.example"],
        );
        app.open_detail();
        detail_lines(&app).iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn test_explorer_puts_the_findings_first() {
        let mut tls = make_test_tls();
        tls.certificate.is_self_signed = true;
        let lines = explorer_text(tls);
        let at = |prefix: &str| {
            lines
                .iter()
                .position(|l| l.starts_with(prefix))
                .unwrap_or_else(|| panic!("no {prefix:?} in {lines:#?}"))
        };
        // Right under the verdict, before every fact.
        assert_eq!(at("── Findings (1)"), 1, "{lines:#?}");
        assert_eq!(at("  ⚠ SELF-SIGNED"), 2);
        assert!(at("── Subject") > at("  ⚠ SELF-SIGNED"));
        assert_eq!(lines.iter().filter(|l| l.contains("Findings")).count(), 1);

        // No findings, no empty section.
        let healthy = explorer_text(make_test_tls());
        assert!(
            !healthy.iter().any(|l| l.contains("Findings")),
            "{healthy:#?}"
        );
        assert!(healthy[1].starts_with("── Subject"), "{healthy:#?}");
    }

    #[test]
    fn test_explorer_leaves_out_absent_name_attributes() {
        let mut tls = make_test_tls();
        let subject = &mut tls.certificate.subject;
        subject.common_name = "None".to_string();
        subject.organization_unit = "None".to_string();
        subject.locality = "None".to_string();
        let organization = subject.organization.clone();
        tls.certificate.issued.country_or_region = "None".to_string();
        let lines = explorer_text(tls);
        let section = |title: &str| -> Vec<String> {
            let start = lines.iter().position(|l| l.starts_with(title)).unwrap() + 1;
            lines[start..]
                .iter()
                .take_while(|l| !l.starts_with("──"))
                .cloned()
                .collect()
        };

        let subject = section("── Subject");
        // A certificate named by its SANs only says so.
        assert_eq!(subject[0], format!("  {:<22}(none)", "Common Name"));
        assert!(
            subject.iter().any(|l| l.contains(&organization)),
            "{subject:#?}"
        );
        for absent in ["Org. Unit", "Locality"] {
            assert!(!subject.iter().any(|l| l.contains(absent)), "{subject:#?}");
        }
        assert!(!lines.iter().any(|l| l.ends_with("None")), "{lines:#?}");

        let issuer = section("── Issuer");
        assert!(!issuer.iter().any(|l| l.contains("Country")), "{issuer:#?}");
        assert!(
            issuer.iter().any(|l| l.contains("Organization")),
            "{issuer:#?}"
        );
    }

    #[test]
    fn test_pane_lists_findings_before_the_facts() {
        let mut tls = make_test_tls();
        tls.certificate.is_self_signed = true;
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["self.example"],
        );
        let screen = render_sized(&app, 100, 30);
        let at = |text: &str| {
            screen
                .find(text)
                .unwrap_or_else(|| panic!("no {text:?} in {screen}"))
        };
        assert!(at("⚠ SELF-SIGNED") < at("Protocol   "), "{screen}");
        // Revocation not checked says how to check it.
        assert!(screen.contains("Not checked · r to check"), "{screen}");
    }

    /// A host with `findings` chain findings, `categories` grade categories
    /// short of full marks, and, if `unverified`, a revocation check that
    /// came back Unknown.
    fn crowded_host(findings: usize, categories: usize, unverified: bool) -> App {
        let mut tls = make_test_tls();
        tls.certificate.security_warnings = (0..findings)
            .map(|i| tlschecker::SecurityWarning::IncompleteChain(format!("issuer {i} missing")))
            .collect();
        tls.grade = Some(tlschecker::grading::TLSGrade {
            grade: "C".to_string(),
            score: 60,
            categories: (0..categories)
                .map(|i| tlschecker::grading::CategoryScore {
                    category: format!("Cat{i}"),
                    score: 40,
                    reason: String::new(),
                })
                .collect(),
        });
        if unverified {
            tls.certificate.revocation_status = tlschecker::RevocationStatus::Unknown;
            tls.certificate.revocation_detail = Some("OCSP: responder down".to_string());
        }
        app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["crowded.example"],
        )
    }

    #[test]
    fn test_pane_budget_never_exceeds_the_pane_nor_what_is_needed() {
        for height in 0..40 {
            for findings in [0, 2, 13, 40] {
                for unverified in [0, 2, 6] {
                    for categories in [0, 1, 5] {
                        let needs = PaneNeeds {
                            facts: 7,
                            graded: true,
                            findings,
                            unverified,
                            categories,
                        };
                        let b = pane_budget(height, needs);
                        let fixed = 7 + 1 + 1;
                        let total = b.findings + b.unverified + b.categories;
                        assert!(
                            total <= usize::from(height).saturating_sub(fixed),
                            "{height} {needs:?} → {b:?}"
                        );
                        assert!(b.findings <= findings && b.unverified <= unverified);
                        assert!(b.categories <= categories);
                        // "Not verified" is never crowded out by the findings.
                        if usize::from(height) >= fixed + 2 {
                            assert!(
                                b.unverified >= unverified.min(2),
                                "{height} {needs:?} → {b:?}"
                            );
                        }
                    }
                }
            }
        }
        // Room for everything: everything.
        let all = PaneNeeds {
            facts: 7,
            graded: true,
            findings: 3,
            unverified: 2,
            categories: 2,
        };
        assert_eq!(
            pane_budget(40, all),
            PaneBudget {
                findings: 3,
                unverified: 2,
                categories: 2
            }
        );
    }

    #[test]
    fn test_crowded_pane_cuts_sections_at_their_end_and_says_so() {
        // 12 findings and 5 categories on a short terminal.
        let screen = render_sized(&crowded_host(12, 5, false), 100, 20);
        assert!(screen.contains("… more · ⏎ shows all"), "{screen}");
        for fact in ["Revocation ", "Trust ", "SHA-256 ", "Grade C (60/100)"] {
            assert!(screen.contains(fact), "{fact} missing: {screen}");
        }
        // Shorter still: the facts before the findings.
        let screen = render_sized(&crowded_host(12, 5, false), 100, 14);
        for fact in ["Revocation ", "Trust ", "SHA-256 "] {
            assert!(screen.contains(fact), "{fact} missing: {screen}");
        }

        // Categories are never dropped from the middle: a prefix, then a mark.
        for height in [24, 26, 28, 30] {
            let screen = render_sized(&crowded_host(12, 5, false), 100, height);
            let shown: Vec<usize> = (0..5)
                .filter(|i| screen.contains(&format!("Cat{i} ")))
                .collect();
            assert_eq!(
                shown,
                (0..shown.len()).collect::<Vec<_>>(),
                "{height}: {screen}"
            );
            assert!(screen.contains("Grade C (60/100)"), "{height}: {screen}");
        }
    }

    #[test]
    fn test_crowded_pane_keeps_not_verified() {
        let screen = render_sized(&crowded_host(8, 5, true), 100, 30);
        assert!(screen.contains("Not verified"), "{screen}");
        assert!(
            screen.contains("? Revocation: OCSP: responder down"),
            "{screen}"
        );
    }

    #[test]
    fn test_pane_findings_wrap_two_columns_in() {
        // In a narrow pane a message wraps two columns in, not under its
        // label, which would leave it a word or two per row.
        let mismatch = Finding {
            code: tlschecker::verdict::FindingCode::HostnameMismatch,
            severity: Severity::Critical,
            allowed: false,
            message: "Certificate is not valid for 'wrong.host.badssl.com' (no matching \
                      Subject Alternative Name or Common Name)"
                .to_string(),
        };
        let rows: Vec<String> = wrap_line_hanging(finding_line(&mismatch, ""), 40, 2)
            .iter()
            .map(|r| r.to_string())
            .collect();
        assert!(rows.len() <= 4, "{rows:#?}");
        assert!(
            rows[1].starts_with("  ") && !rows[1].starts_with("   "),
            "{rows:#?}"
        );
    }

    #[test]
    fn test_fleet_list_width_follows_the_terminal() {
        assert_eq!(fleet_list_width(60), None);
        assert_eq!(fleet_list_width(71), None);
        assert_eq!(fleet_list_width(72), Some(36));
        assert_eq!(fleet_list_width(80), Some(36), "80 columns as before");
        assert_eq!(fleet_list_width(120), Some(42));
        assert_eq!(fleet_list_width(160), Some(56));
        assert_eq!(fleet_list_width(400), Some(56));
    }

    #[test]
    fn test_fleet_layout_adapts_to_the_width() {
        let long = "sha1-intermediate.badssl.com.example";
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &[long],
        );
        // Wide: the name fits whole, beside the pane.
        let wide = render_sized(&app, 160, 24);
        assert!(wide.contains(long), "{wide}");
        assert!(wide.contains("Protocol   "), "{wide}");
        // 80 columns: as before, the name cut and the pane beside it.
        let normal = render_sized(&app, 80, 24);
        assert!(
            !normal.contains(long) && normal.contains("Protocol   "),
            "{normal}"
        );
        // Narrow: the list alone, full width, and the explorer a ⏎ away.
        let narrow = render_sized(&app, 64, 24);
        assert!(narrow.contains(long), "{narrow}");
        assert!(!narrow.contains("Protocol   "), "{narrow}");
        assert!(narrow.contains("⏎ explore"), "{narrow}");
        app.open_detail();
        let explorer = render_sized(&app, 64, 24);
        assert!(explorer.contains("— certificate"), "{explorer}");
    }

    #[test]
    fn test_fit_label_cuts_with_an_ellipsis() {
        assert_eq!(fit_label("example.com", 20), "example.com");
        assert_eq!(fit_label("example.com", 11), "example.com");
        assert_eq!(fit_label("example.com", 8), "example…");
        // Wide characters count two columns: never past the room.
        let cut = fit_label("証明書.example", 6);
        assert_eq!(cut, "証明…");
        assert!(Span::raw(cut).width() <= 6);
        assert_eq!(fit_label("example.com", 0), "…");
    }

    #[test]
    fn test_long_host_names_keep_what_follows_them() {
        let long = "sha1-intermediate.badssl.com.example";
        let app = app_with(
            vec![(
                0,
                HostOutcome::Failed {
                    kind: "handshake",
                    detail: "reset".to_string(),
                },
            )],
            &[long],
        );
        let row = host_row(&app, 0, 34);
        let text = row.to_string();
        assert!(row.width() <= 34, "{text}");
        assert!(text.ends_with("  (handshake)"), "{text}");
        assert!(text.contains('…'), "{text}");
        // Room to spare: the name is whole.
        assert!(host_row(&app, 0, 80).to_string().contains(long));
    }

    #[test]
    fn test_a_long_fleet_shows_where_the_selection_is() {
        let names: Vec<String> = (1..=30).map(|i| format!("host{i:02}.example")).collect();
        let labels: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut app = app_with(vec![], &labels);

        let top = render_sized(&app, 80, 24);
        assert!(top.contains(" 1/30 "), "{top}");
        assert!(top.contains('█'), "no scrollbar thumb: {top}");
        // As many host rows as the paging step counts on.
        let shown = names.iter().filter(|n| top.contains(n.as_str())).count();
        assert_eq!(shown, fleet_list_rows(&app, 24));

        app.select_last();
        let bottom = render_sized(&app, 80, 24);
        assert!(bottom.contains(" 30/30 "), "{bottom}");
        assert!(bottom.contains("host30.example"));

        // Everything fits: no position, no scrollbar.
        let few = app_with(vec![], &["a.example", "b.example"]);
        let screen = render_sized(&few, 80, 24);
        assert!(!screen.contains(" 1/2 "), "{screen}");
        assert!(!screen.contains('█'), "{screen}");
    }

    #[test]
    fn test_explorer_page_matches_the_rows_drawn() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["page.example"],
        );
        app.open_detail();
        let screen = render_sized(&app, 80, 24);
        let rows = explorer_visible_rows(24);
        assert!(screen.contains(&format!(" 1–{rows}/")), "{screen}");
        // A page down keeps the last row of the previous page in sight.
        app.scroll_down(crate::tui::state::page_step(rows), usize::MAX);
        let next = render_sized(&app, 80, 24);
        assert!(next.contains(&format!(" {rows}–")), "{next}");
    }

    #[test]
    fn test_failed_and_critical_hosts_look_different() {
        let mut revoked = make_test_tls();
        revoked.certificate.revocation_status =
            tlschecker::RevocationStatus::Revoked("keyCompromise".to_string());
        let mut app = app_with(
            vec![
                (0, HostOutcome::Checked(Box::new(revoked))),
                (
                    1,
                    HostOutcome::Failed {
                        kind: "DNS",
                        detail: "no such host".to_string(),
                    },
                ),
            ],
            &["revoked.example", "nope.invalid"],
        );
        app.select_next(); // the failed host's pane

        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let row_text = |y: u16| -> String {
            (0..buffer.area.width)
                .map(|x| buffer[(x, y)].symbol())
                .collect()
        };
        // The colour of the first cell holding `mark` on the row with `text`.
        let mark_color = |text: &str, mark: &str| {
            let y = (0..buffer.area.height)
                .find(|&y| row_text(y).contains(text))
                .unwrap_or_else(|| panic!("no row with {text:?}"));
            let x = (0..buffer.area.width)
                .find(|&x| buffer[(x, y)].symbol() == mark)
                .unwrap_or_else(|| panic!("no {mark:?} on {:?}", row_text(y)));
            buffer[(x, y)].fg
        };

        // List rows: the failed host has its own mark and colour.
        assert_eq!(mark_color("revoked.example", "✗"), Color::Red);
        assert_eq!(mark_color("nope.invalid  (DNS)", "⊘"), Color::Magenta);
        // Tally: one line each, so neither count hides the other.
        assert_eq!(mark_color("1 critical", "✗"), Color::Red);
        assert_eq!(mark_color("1 failed", "⊘"), Color::Magenta);
        let screen: String = (0..buffer.area.height).map(row_text).collect();
        assert!(!screen.contains("critical ·"), "{screen}");
        // The pane says so in its title, as a checked host gives its verdict.
        assert!(screen.contains("⊘ Not checked"), "{screen}");
        assert!(screen.contains("⊘ Could not check (DNS)"), "{screen}");
    }

    #[test]
    fn test_explorer_shows_full_certificate_report() {
        let mut tls = make_test_tls();
        tls.scan = Some(tlschecker::probe::TlsScan {
            timed_out: false,
            protocols: vec![tlschecker::probe::ProtocolSupport {
                version: tlschecker::probe::ProtoVersion::Tls1_3,
                tested: true,
                supported: true,
                ciphers: vec!["TLS_AES_256_GCM_SHA384".to_string()],
                ciphers_complete: true,
                key_exchanges: Some(vec![tlschecker::kex::KeyExchange {
                    method: tlschecker::kex::KexMethod::Ecdhe,
                    group: Some("x25519".to_string()),
                    bits: Some(253),
                    dh_prime: None,
                }]),
                key_exchanges_complete: true,
            }],
        });
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["test.example.com"],
        );
        app.open_detail();

        // Tall enough to show the whole report without scrolling.
        let content = render_sized(&app, 110, 80);
        // Sections
        for heading in [
            "Subject",
            "Issuer",
            "Validity",
            "Certificate",
            "Connection",
            "Issuer & Revocation URLs",
            "Subject Alternative Names (2)",
            "Certificate Chain (1)",
            "Protocol & Cipher Scan",
            "Key Exchange Scan",
        ] {
            assert!(content.contains(heading), "missing section {heading:?}");
        }
        // Facts from make_test_tls
        assert!(content.contains("San Francisco")); // subject locality
        assert!(content.contains("1234567890")); // serial number
        assert!(content.contains("http://ocsp.example.com")); // AIA OCSP responder
        assert!(content.contains("http://i.example.com/ca.crt")); // AIA CA Issuers
        assert!(content.contains("http://c.example.com/ca.crl")); // CRL distribution point
        assert!(content.contains("www.example.com")); // SAN entry
        assert!(content.contains("Test CA Root")); // chain issuer
                                                   // The chain entry's own key line (indented under its entry, unlike the
                                                   // leaf's "Key" fact).
        assert!(content.contains(&format!("  {:<22}RSA 2048-bit", "  Key")));
        assert!(content.contains(&format!(
            "  {:<22}X25519MLKEM768 (post-quantum)",
            "Key Exchange"
        )));
        assert!(content.contains("      · ECDHE x25519")); // scanned key exchange
        assert!(!content.contains("may be incomplete")); // a complete listing
        assert!(content.contains("esc back")); // explorer footer

        // A listing cut short carries the caveat next to its version.
        if let HostOutcome::Checked(tls) = app.slots[0].as_mut().unwrap() {
            tls.scan.as_mut().unwrap().protocols[0].key_exchanges_complete = false;
        }
        let content = render_sized(&app, 110, 80);
        assert!(
            content.contains(&format!("  {:<22}may be incomplete", "TLSv1.3")),
            "{content}"
        );
        assert!(!content.contains("ran out of time"));

        // And so does a cipher list.
        if let HostOutcome::Checked(tls) = app.slots[0].as_mut().unwrap() {
            tls.scan.as_mut().unwrap().protocols[0].ciphers_complete = false;
        }
        let content = render_sized(&app, 110, 80);
        assert!(
            content.contains(&format!(
                "  {:<22}supported (cipher list may be incomplete)",
                "TLSv1.3"
            )),
            "{content}"
        );

        // So does a whole scan that ran out of time.
        if let HostOutcome::Checked(tls) = app.slots[0].as_mut().unwrap() {
            tls.scan.as_mut().unwrap().timed_out = true;
        }
        let content = render_sized(&app, 110, 80);
        assert!(
            content.contains("Protocol & Cipher Scan (ran out of time, may be incomplete)"),
            "{content}"
        );
    }

    #[test]
    fn test_explorer_scroll_moves_content() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["test.example.com"],
        );
        app.open_detail();
        let top = render(&app);
        assert!(top.contains("Common Name"));

        let max = detail_line_count(&app, 110).saturating_sub(1);
        app.scroll_down(1000, max); // clamped to the last line
        let bottom = render(&app);
        assert!(!bottom.contains("Common Name"), "top content still visible");
    }

    #[test]
    fn test_explorer_failed_host() {
        let mut app = app_with(
            vec![(
                0,
                HostOutcome::Failed {
                    kind: "DNS",
                    detail: "no such host".to_string(),
                },
            )],
            &["nope.invalid"],
        );
        app.open_detail();
        let content = render(&app);
        assert!(content.contains("Could not check (DNS)"));
        assert!(content.contains("no such host"));
    }

    #[test]
    fn test_draw_mismatch_host_is_critical() {
        let mut tls = make_test_tls();
        tls.certificate
            .security_warnings
            .push(tlschecker::SecurityWarning::HostnameMismatch(
                "not valid for host".to_string(),
            ));
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["wrong.example"],
        );
        let content = render(&app);
        // The warning line carries the critical mark, and so does the row.
        assert!(content.contains("✗ HOSTNAME MISMATCH: not valid for host"));
        assert!(content.contains("✗ wrong.example"));
        assert!(content.contains("1 critical"));
        assert!(content.contains("0 warning"));
        assert!(content.contains("✗ Critical"));
    }

    /// Every frontend reads one status (#205). Lives here because the
    /// dashboard's renderer is private to `tui`, while the CLI formatters,
    /// `collect` and the Prometheus families are visible crate-wide.
    #[test]
    fn test_every_frontend_agrees_on_the_status() {
        use crate::{Formatter, JsonFormat, SummaryFormat};
        use tlschecker::verdict::{FindingCode, VerdictPolicy};

        let mut self_signed = make_test_tls();
        self_signed.certificate.is_self_signed = true;
        let mut mismatch = make_test_tls();
        mismatch
            .certificate
            .security_warnings
            .push(tlschecker::SecurityWarning::HostnameMismatch(
                "not valid for this name".to_string(),
            ));
        let mut not_in_ct = make_test_tls();
        not_in_ct.apply_ct(tlschecker::ct::CtStatus::NotLogged);
        let default = VerdictPolicy::default();
        let allow_mismatch = VerdictPolicy {
            allow: vec![FindingCode::HostnameMismatch],
            ..VerdictPolicy::default()
        };

        let fixtures = [
            ("healthy", make_test_tls(), &default, Verdict::Healthy),
            ("self-signed", self_signed, &default, Verdict::Warning),
            ("mismatch", mismatch.clone(), &default, Verdict::Critical),
            ("not-in-ct only", not_in_ct, &default, Verdict::Healthy),
            (
                "allowed mismatch",
                mismatch,
                &allow_mismatch,
                Verdict::Healthy,
            ),
        ];

        for (name, tls, policy, expected) in fixtures {
            let label = "fixture.example".to_string();

            // Library.
            let verdict = tls.assess(policy).verdict;
            assert_eq!(verdict, expected, "{name}: assess");

            // Summary table.
            let (reports, _, tally) = crate::collect(
                vec![Some(HostOutcome::Checked(Box::new(tls.clone())))],
                std::slice::from_ref(&label),
                policy,
            );
            let summary = SummaryFormat::default().format(&reports);
            let shown: Vec<&str> = ["Healthy", "Warning", "Critical"]
                .into_iter()
                .filter(|status| summary.contains(status))
                .collect();
            assert_eq!(shown, vec![verdict.label()], "{name}: summary\n{summary}");

            // JSON.
            let json: serde_json::Value =
                serde_json::from_str(&JsonFormat.format(&reports)).unwrap();
            assert_eq!(
                json["results"][0]["status"]["verdict"],
                verdict.label().to_lowercase(),
                "{name}: json"
            );

            // Dashboard: row symbol and detail-pane title.
            let mut app = App::with_policy(std::slice::from_ref(&label), policy.clone());
            app.record(0, HostOutcome::Checked(Box::new(tls)));
            let content = render(&app);
            let symbol = verdict_symbol(verdict);
            assert!(
                content.contains(&format!("{symbol} {label}")),
                "{name}: dashboard row"
            );
            assert!(
                content.contains(&format!("{symbol} {}", verdict.label())),
                "{name}: dashboard title"
            );

            // Prometheus.
            let families =
                crate::metrics::prom::host_metric_families(&reports[0].tls, &reports[0].status, 0);
            let gauge = families
                .iter()
                .find(|f| f.name() == "tlschecker_verdict")
                .unwrap()
                .get_metric()[0]
                .get_gauge()
                .value();
            let expected_gauge = match verdict {
                Verdict::Healthy => 0.0,
                Verdict::Warning => 1.0,
                Verdict::Critical => 2.0,
            };
            assert_eq!(gauge, expected_gauge, "{name}: prometheus");

            // Exit status input.
            assert_eq!(tally.worst(), Some(verdict), "{name}: exit tally");
        }
    }

    #[test]
    fn test_warning_lines_carry_severity_and_allowed_marks() {
        let mut tls = make_test_tls();
        tls.certificate.security_warnings = vec![
            tlschecker::SecurityWarning::IncompleteChain("issuer missing".to_string()),
            tlschecker::SecurityWarning::NotInCertificateTransparency("not logged".to_string()),
        ];
        let mut app = App::with_policy(
            &["chain.example".to_string()],
            tlschecker::verdict::VerdictPolicy {
                allow: vec![tlschecker::verdict::FindingCode::IncompleteChain],
                ..Default::default()
            },
        );
        app.record(0, HostOutcome::Checked(Box::new(tls)));

        let content = render(&app);
        assert!(content.contains("⚠ INCOMPLETE CHAIN: issuer missing (allowed)"));
        assert!(content.contains("· NOT IN CT LOG: not logged"));
        assert!(!content.contains("not logged (allowed)"));
        // Allowed and Info findings leave the host Healthy.
        assert!(content.contains("1 healthy"));

        app.open_detail();
        let explorer = render_sized(&app, 110, 70);
        assert!(explorer.contains("  ⚠ INCOMPLETE CHAIN: issuer missing (allowed)"));
        assert!(explorer.contains("  · NOT IN CT LOG: not logged"));
    }

    /// The text of each row, trailing spaces dropped.
    fn row_texts(rows: &[Line]) -> Vec<String> {
        rows.iter()
            .map(|r| r.to_string().trim_end().to_string())
            .collect()
    }

    #[test]
    fn test_wrap_line_continues_a_value_under_its_column() {
        let fingerprint = "AB:".repeat(31) + "AB";
        let rows = wrap_line(kv("SHA-256", fingerprint.clone()), 60);
        let texts = row_texts(&rows);
        assert!(texts.len() > 1, "{texts:?}");
        assert!(texts[0].starts_with("  SHA-256"));
        for (i, row) in rows.iter().enumerate() {
            assert!(row.width() <= 60, "row {i} is {} wide", row.width());
            if i > 0 {
                // Under the value, which starts after the 24-column key.
                assert!(texts[i].starts_with(&" ".repeat(24)), "{texts:?}");
                assert_ne!(texts[i].as_bytes()[24], b' ', "{texts:?}");
            }
        }
        // Nothing is lost: the value reads the same once the rows are joined.
        let joined: String = texts.concat().split_whitespace().collect();
        assert_eq!(joined, format!("SHA-256{fingerprint}"));
        // The value keeps its style on every row; the key stays dim.
        assert_eq!(rows[0].spans[0].style, DIM);
        assert_eq!(rows[1].spans.last().unwrap().style, Style::new());
    }

    #[test]
    fn test_wrap_line_breaks_a_message_between_words() {
        let finding = Finding {
            code: tlschecker::verdict::FindingCode::HostnameMismatch,
            severity: Severity::Critical,
            allowed: false,
            message: "Certificate is not valid for 'wrong.host.badssl.com' (no matching \
                      Subject Alternative Name or Common Name)"
                .to_string(),
        };
        let line = finding_line(&finding, "  ");
        let rows = wrap_line(line.clone(), 78);
        let texts = row_texts(&rows);
        assert!(texts.len() > 1, "{texts:?}");
        // Words are whole, and the message ends on screen.
        let words: Vec<&str> = texts.iter().flat_map(|t| t.split_whitespace()).collect();
        let original = line.to_string();
        assert_eq!(words, original.split_whitespace().collect::<Vec<_>>());
        assert!(texts.last().unwrap().ends_with("Common Name)"), "{texts:?}");
        // Continuation rows hang under the message, past "  ✗ HOSTNAME MISMATCH: ".
        let hang = Span::raw("  ✗ HOSTNAME MISMATCH: ").width();
        assert!(texts[1].starts_with(&" ".repeat(hang)), "{texts:?}");
    }

    #[test]
    fn test_wrap_line_terminates_in_a_sliver_of_a_terminal() {
        // Wide characters in a width narrower than one of them, and a long
        // key: every cell is placed and the call returns.
        for width in 1..6 {
            let rows = wrap_line(kv("Common Name", "証明書証明書"), width);
            // Spaces may go where a row breaks; every other cell is kept.
            let joined: String = row_texts(&rows).concat().split_whitespace().collect();
            assert_eq!(joined, "CommonName証明書証明書", "width {width}");
        }
        assert_eq!(wrap_line(kv("Key", "short"), 0).len(), 1);
    }

    #[test]
    fn test_explorer_wraps_long_values_at_80_columns() {
        let mut tls = make_test_tls();
        tls.certificate.cert_sha256 = "C2:".repeat(31) + "FF";
        tls.certificate.security_warnings = vec![tlschecker::SecurityWarning::HostnameMismatch(
            "Certificate is not valid for 'wrong.host.badssl.com' (no matching \
             Subject Alternative Name or Common Name)"
                .to_string(),
        )];
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["wrong.host.badssl.com"],
        );
        app.open_detail();
        // Tall enough to show every row: the end of each long value is there.
        let rows = detail_line_count(&app, 80);
        let screen = render_sized(&app, 80, rows as u16 + 3);
        assert!(screen.contains("C2:FF"), "the fingerprint's end is cut off");
        assert!(
            screen.contains("Common Name)"),
            "the finding's end is cut off"
        );
        // The row count is what is drawn, so the scroll reaches the last row.
        assert!(rows > detail_lines(&app).len());
    }

    #[test]
    fn test_explorer_scrolled_to_the_end_survives_a_wider_terminal() {
        let mut tls = make_test_tls();
        tls.certificate.cert_sha256 = "C2:".repeat(31) + "FF";
        // Values that wrap at 60 columns and not at 200, by more than a page.
        tls.certificate.sans = (0..40)
            .map(|i| format!("{}{i}.example", "host-".repeat(10)))
            .collect();
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["resize.example"],
        );
        app.open_detail();
        let narrow = Size::new(60, 20);
        let wide = Size::new(200, 20);
        app.scroll_down(usize::MAX, scroll_max(&app, narrow)); // G
                                                               // Past the wide explorer's end by more than a page: unclamped, it
                                                               // would draw nothing.
        let past = app.detail_scroll - scroll_max(&app, wide);
        assert!(
            past > explorer_visible_rows(wide.height),
            "only {past} rows past"
        );

        // Drawn before the event loop clamps: the view still shows the end.
        let screen = render_sized(&app, wide.width, wide.height);
        let rows = detail_rows(&app, explorer_content_width(wide.width));
        let last = rows.last().unwrap().to_string();
        assert!(screen.contains(last.trim_end()), "{screen}");
        let total = detail_line_count(&app, wide.width);
        assert!(screen.contains(&format!("/{total} ")), "{screen}");
        assert!(!screen.contains(&format!(" {}–", total + 1)), "{screen}");

        // And the loop's clamp brings the offset back to the last page, so
        // scrolling up moves at once.
        app.clamp_scroll(scroll_max(&app, wide));
        assert_eq!(app.detail_scroll, scroll_max(&app, wide));
    }

    #[test]
    fn test_findings_without_a_warning_are_listed() {
        // Revoked, expired and self-signed are findings of the assessment with
        // no `SecurityWarning` behind them: a Critical host must still say why.
        let mut tls = make_test_tls();
        tls.certificate.revocation_status =
            tlschecker::RevocationStatus::Revoked("keyCompromise".to_string());
        tls.certificate.is_expired = true;
        tls.certificate.is_self_signed = true;
        assert!(tls.certificate.security_warnings.is_empty());
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(tls)))],
            &["revoked.example"],
        );

        let pane = render_sized(&app, 110, 40);
        assert!(pane.contains("Findings"), "{pane}");
        assert!(pane.contains("✗ EXPIRED: Certificate expired on"), "{pane}");
        assert!(pane.contains("✗ REVOKED: Certificate is revoked: keyCompromise"));
        assert!(pane.contains("⚠ SELF-SIGNED: Certificate is self-signed"));

        app.open_detail();
        let explorer = render_sized(&app, 110, 90);
        assert!(explorer.contains("── Findings (3)"), "{explorer}");
        assert!(explorer.contains("  ✗ REVOKED: Certificate is revoked: keyCompromise"));
        assert!(explorer.contains("  ⚠ SELF-SIGNED: Certificate is self-signed"));
    }

    #[test]
    fn test_require_pq_marks_a_classical_key_exchange_as_a_warning() {
        let classical = || {
            let mut tls = make_test_tls();
            tls.certificate.security_warnings =
                vec![tlschecker::SecurityWarning::ClassicalKeyExchange(
                    "classical x25519".to_string(),
                )];
            tls
        };
        let labels = ["pq.example".to_string()];

        let mut app = App::with_policy(&labels, tlschecker::verdict::VerdictPolicy::default());
        app.record(0, HostOutcome::Checked(Box::new(classical())));
        let content = render(&app);
        assert!(content.contains("· NOT POST-QUANTUM: classical x25519"));
        assert!(content.contains("1 healthy"));

        let mut app = App::with_policy(
            &labels,
            tlschecker::verdict::VerdictPolicy {
                require_pq: true,
                ..Default::default()
            },
        );
        app.record(0, HostOutcome::Checked(Box::new(classical())));
        let content = render(&app);
        // The mark agrees with the verdict it causes.
        assert!(content.contains("⚠ NOT POST-QUANTUM: classical x25519"));
        assert!(content.contains("1 warning"));
    }

    #[test]
    fn test_export_prompt_renders_path_and_error() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["example.com"],
        );

        app.begin_export();
        let clean = render(&app);
        assert!(clean.contains("Export Certificate"));
        assert!(clean.contains("example.com.pem"));
        assert!(!clean.contains("edit and retry"));

        // A failed attempt shows the reason inside the popup, next to the path
        // it refers to — not in the footer.
        app.export_prompt.as_mut().unwrap().error = Some("file already exists".to_string());
        let failed = render(&app);
        assert!(failed.contains("file already exists"));
        assert!(failed.contains("edit and retry"));
        // The path the user typed is still there to edit.
        assert!(failed.contains("example.com.pem"));
    }

    #[test]
    fn test_footer_shows_key_hints_without_a_flash() {
        let app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["example.com"],
        );
        assert!(render(&app).contains("e export"));
    }

    #[test]
    fn test_footer_flash_replaces_hints_on_both_screens() {
        // Drive the real path: `e` on a failed host reports why instead of
        // doing nothing. The state test covers `App.flash`; this covers the
        // message actually reaching the footer.
        let mut app = app_with(
            vec![(
                0,
                HostOutcome::Failed {
                    kind: "DNS",
                    detail: "no such host".to_string(),
                },
            )],
            &["broken.example"],
        );

        app.begin_export();
        let fleet = render(&app);
        assert!(fleet.contains("Nothing to export"));
        assert!(!fleet.contains("e export"), "flash must replace the hints");

        // The explorer has its own footer, so it needs its own assertion.
        app.open_detail();
        app.begin_export();
        let detail = render(&app);
        assert!(detail.contains("Nothing to export"));
        assert!(!detail.contains("e export"));
    }

    #[test]
    fn test_footer_flash_renders_success_and_error() {
        let mut app = app_with(
            vec![(0, HostOutcome::Checked(Box::new(make_test_tls())))],
            &["example.com"],
        );

        app.flash = Some(Flash {
            text: "Exported to example.com.pem".to_string(),
            kind: FlashKind::Success,
        });
        assert!(render(&app).contains("Exported to example.com.pem"));
        assert_eq!(footer_fg(&app), Color::Green);

        // The color must follow `kind`, not the wording — this is the whole
        // reason the kind is carried explicitly rather than sniffed from the
        // text, so assert it rather than just the message.
        app.flash = Some(Flash {
            text: "Failed to export: denied".to_string(),
            kind: FlashKind::Error,
        });
        assert!(render(&app).contains("Failed to export: denied"));
        assert_eq!(footer_fg(&app), Color::Red);

        // Same text, opposite kind: only the color may change.
        app.flash = Some(Flash {
            text: "Failed to export: denied".to_string(),
            kind: FlashKind::Success,
        });
        assert_eq!(footer_fg(&app), Color::Green);
    }
}
