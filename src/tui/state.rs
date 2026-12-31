//! Dashboard application state: the host list, selection, and the run's
//! verdict policy.
//!
//! Every on-screen verdict is [`App::verdict_of`] →
//! `tlschecker::verdict::assess`, the same rules the CLI formatters,
//! Prometheus and the exit code use.

use std::collections::HashSet;
use std::io::{ErrorKind, Write};

use tlschecker::ct::CtStatus;
use tlschecker::verdict::{Assessment, VerdictPolicy};
use tlschecker::{Reach, RevocationStatus, TLSError, TLS};

use crate::HostOutcome;

pub use tlschecker::verdict::Verdict;

/// A check the user asked for that ran but could not reach a verdict.
#[derive(Debug, PartialEq, Eq)]
pub struct Unverified<'a> {
    /// Which check ("Revocation" or "CT").
    pub check: &'static str,
    /// Why it could not complete, when the check recorded a reason.
    pub reason: Option<&'a str>,
}

/// The requested checks that came back `Unknown` for this host.
///
/// Deliberately separate from the verdict: an unreachable OCSP responder or a
/// crt.sh outage says nothing bad about the certificate, so it must not turn a
/// fleet Warning. But it must not read as a pass either — the user asked for
/// the check — so the dashboard marks it on its own.
pub fn unverified_checks(tls: &TLS) -> Vec<Unverified<'_>> {
    let mut out = Vec::new();
    if tls.certificate.revocation_status == RevocationStatus::Unknown {
        out.push(Unverified {
            check: "Revocation",
            reason: tls.certificate.revocation_detail.as_deref(),
        });
    }
    if tls.ct == Some(tlschecker::ct::CtStatus::Unknown) {
        out.push(Unverified {
            check: "CT",
            reason: tls.ct_detail.as_deref(),
        });
    }
    out
}

/// Builds the filename the export prompt is prefilled with.
///
/// Host labels are whatever the user typed on the command line, which
/// `parse_host_port` accepts in three shapes — `host`, `host:port`, and
/// `https://host:port` — so the label is parsed down to the bare hostname
/// first. Using it raw would produce `https://example.com.pem` (a path under a
/// nonexistent `https:` directory) or `example.com:443.pem` (illegal on
/// Windows). Whatever survives parsing is then reduced to characters that are
/// safe in a filename, which also flattens IPv6 colons and wildcard SAN names.
fn default_export_filename(label: &str) -> String {
    let host = crate::parse_host_port(label)
        .map(|hp| hp.host)
        .unwrap_or_else(|_| label.to_string());

    // `parse_host_port` keeps the brackets on an IPv6 literal when it resolves
    // through `Url::parse` (it only strips them on its fallback path).
    let host = host.trim_start_matches('[').trim_end_matches(']');

    let stem: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();

    // A stem of only separators (or nothing at all) would yield a dotfile or a
    // bare ".pem"; fall back to a neutral name instead.
    if stem.chars().all(|c| matches!(c, '.' | '-' | '_')) {
        "certificate.pem".to_string()
    } else {
        format!("{}.pem", stem)
    }
}

/// Which screen the dashboard is showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// The fleet overview: host list + compact detail pane.
    Fleet,
    /// Full-screen certificate explorer for the selected host.
    Detail,
}

/// The order the fleet list shows hosts in. Only the list changes: results,
/// the exit status and exports stay in input order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortBy {
    /// As given on the command line: hosts stay put while results stream in.
    #[default]
    Input,
    /// Critical, warning, not checked, healthy, then pending.
    Severity,
    /// Soonest to expire first (expired ones first of all); hosts without a
    /// certificate last.
    Expiry,
}

impl SortBy {
    /// The next order `s` switches to.
    pub fn next(self) -> Self {
        match self {
            SortBy::Input => SortBy::Severity,
            SortBy::Severity => SortBy::Expiry,
            SortBy::Expiry => SortBy::Input,
        }
    }

    /// How the list says it is sorted; `None` in input order.
    pub fn label(self) -> Option<&'static str> {
        match self {
            SortBy::Input => None,
            SortBy::Severity => Some("by severity"),
            SortBy::Expiry => Some("by expiry"),
        }
    }
}

/// Live dashboard state: one slot per host (input order), plus the selection
/// and the [`VerdictPolicy`] every on-screen verdict is computed under.
pub struct App {
    /// Host labels exactly as the user supplied them.
    pub labels: Vec<String>,
    /// Check outcomes as they stream in; `None` while still pending.
    pub slots: Vec<Option<HostOutcome>>,
    /// Index (into `slots`) of the selected host. A host, not a row: it stays
    /// selected when sorting or filtering moves it.
    pub selected: usize,
    /// The fleet list's order.
    pub sort: SortBy,
    /// Show only hosts with a problem: a warning, a critical finding, or no
    /// check at all.
    pub problems_only: bool,
    /// Show only hosts whose name contains this, ignoring case.
    pub query: String,
    /// The `/` search line is taking keys.
    pub search_open: bool,
    /// The list as it was when the explorer opened, which `n`/`p` walk: a
    /// result arriving meanwhile can re-sort or re-filter the live list, and
    /// stepping through that would skip hosts or show one twice.
    pub explore_order: Vec<usize>,
    /// Current screen.
    pub screen: Screen,
    /// Scroll offset (in lines) of the full-screen detail explorer.
    pub detail_scroll: usize,
    /// Export overlay state. When `Some`, the user is typing a filename and the
    /// overlay captures all input.
    pub export_prompt: Option<ExportPrompt>,
    /// Transient footer message reporting the last export attempt, replacing
    /// the key hints until the next keypress.
    pub flash: Option<Flash>,
    /// The `?` help overlay is open: the next key closes it.
    pub help_open: bool,
    /// On-demand checks in flight, by host index.
    pub running: HashSet<(usize, OnDemand)>,
    /// The run's policy (`--min-validity`, `--allow`, `--require-pq`), so the
    /// dashboard reads the same verdicts as the CLI output and the exit code.
    pub policy: VerdictPolicy,
}

/// A check the dashboard can run on demand for the selected host — the ones
/// that are opt-in on the command line because they cost network round trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OnDemand {
    Revocation,
    Ct,
}

impl OnDemand {
    fn name(self) -> &'static str {
        match self {
            OnDemand::Revocation => "Revocation",
            OnDemand::Ct => "CT",
        }
    }
}

/// An on-demand check ready to run, carrying only what it needs so it can
/// run on a worker thread while the dashboard keeps drawing.
#[derive(Debug, PartialEq, Eq)]
pub enum OnDemandJob {
    /// Revocation for the chain the check kept — no new TLS connection.
    Revocation {
        index: usize,
        pem: String,
        reach: Reach,
    },
    /// crt.sh lookup by the leaf's SHA-256 fingerprint.
    Ct { index: usize, sha256: String },
}

/// The outcome of an [`OnDemandJob`], applied with [`App::finish_check`].
#[derive(Debug)]
pub enum OnDemandResult {
    /// One result per presented certificate, leaf first.
    Revocation(Vec<(RevocationStatus, Option<String>)>),
    Ct(Result<CtStatus, TLSError>),
}

impl OnDemandJob {
    /// Runs the check. Blocking (OCSP/CRL/crt.sh requests): call it off the
    /// UI thread.
    pub fn run(self) -> (usize, OnDemandResult) {
        match self {
            OnDemandJob::Revocation { index, pem, reach } => {
                let results = tlschecker::check_chain_revocation_from_pem(&pem, reach);
                (index, OnDemandResult::Revocation(results))
            }
            OnDemandJob::Ct { index, sha256 } => (
                index,
                OnDemandResult::Ct(tlschecker::ct::check_ct_status(&sha256)),
            ),
        }
    }

    /// The result to record if [`run`](Self::run) panicked, so the host
    /// doesn't stay "checking…" forever.
    pub fn failed(index: usize, kind: OnDemand, reason: &str) -> (usize, OnDemandResult) {
        let reason = format!("internal error while checking: {reason}");
        match kind {
            OnDemand::Revocation => (
                index,
                OnDemandResult::Revocation(vec![(RevocationStatus::Unknown, Some(reason))]),
            ),
            OnDemand::Ct => (index, OnDemandResult::Ct(Err(TLSError::Unknown(reason)))),
        }
    }

    pub fn kind(&self) -> OnDemand {
        match self {
            OnDemandJob::Revocation { .. } => OnDemand::Revocation,
            OnDemandJob::Ct { .. } => OnDemand::Ct,
        }
    }

    pub fn index(&self) -> usize {
        match self {
            OnDemandJob::Revocation { index, .. } | OnDemandJob::Ct { index, .. } => *index,
        }
    }
}

/// How far PgUp/PgDn move in a view showing `rows` rows: a page, less one
/// row that stays on screen to read on from. At least one row.
pub fn page_step(rows: usize) -> usize {
    rows.saturating_sub(1).max(1)
}

/// The export overlay: the path being typed, plus why the last attempt failed.
///
/// The error lives here rather than in [`Flash`] so it renders inside the
/// popup the user is looking at, and so editing the path can clear it — a
/// footer message naming a path the input box no longer holds is worse than
/// no message.
pub struct ExportPrompt {
    pub path: String,
    pub error: Option<String>,
}

impl ExportPrompt {
    fn new(path: String) -> Self {
        ExportPrompt { path, error: None }
    }
}

/// Whether a [`Flash`] reports success or failure, which drives its color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashKind {
    Success,
    Error,
}

/// A transient footer message (e.g. "Exported to example.com.pem").
///
/// The kind is carried explicitly rather than inferred from the text, so
/// rewording a message cannot silently flip an error from red to green.
pub struct Flash {
    pub text: String,
    pub kind: FlashKind,
}

impl Flash {
    fn success(text: impl Into<String>) -> Self {
        Flash {
            text: text.into(),
            kind: FlashKind::Success,
        }
    }

    fn error(text: impl Into<String>) -> Self {
        Flash {
            text: text.into(),
            kind: FlashKind::Error,
        }
    }
}

/// Tally of hosts per state, shown under the host list.
#[derive(Default)]
pub struct Tally {
    pub healthy: usize,
    pub warning: usize,
    pub critical: usize,
    pub failed: usize,
    pub pending: usize,
    /// Checked hosts with at least one requested check left unverified
    /// (counted independently of their verdict).
    pub unverified: usize,
}

impl App {
    /// An app with the default policy.
    #[cfg(test)]
    pub fn new(labels: &[String]) -> Self {
        Self::with_policy(labels, VerdictPolicy::default())
    }

    /// An app whose verdicts are computed under `policy`.
    pub fn with_policy(labels: &[String], policy: VerdictPolicy) -> Self {
        App {
            labels: labels.to_vec(),
            slots: labels.iter().map(|_| None).collect(),
            selected: 0,
            sort: SortBy::Input,
            problems_only: false,
            query: String::new(),
            search_open: false,
            explore_order: Vec::new(),
            screen: Screen::Fleet,
            detail_scroll: 0,
            export_prompt: None,
            help_open: false,
            flash: None,
            running: HashSet::new(),
            policy,
        }
    }

    /// The verdict for a checked host under this run's policy. Recomputed on
    /// every call, so on-demand results are reflected immediately.
    pub fn verdict_of(&self, tls: &TLS) -> Verdict {
        self.assessment_of(tls).verdict
    }

    /// The verdict and every finding behind it for a checked host, under this
    /// run's policy: the same assessment the CLI formatters, JSON and the exit
    /// code use, so the dashboard lists exactly what they report.
    pub fn assessment_of(&self, tls: &TLS) -> Assessment {
        tls.assess(&self.policy)
    }

    /// Starts an on-demand check of the selected host, returning the job to
    /// run off the UI thread — or `None`, with a flash saying why, when there
    /// is nothing to check or the same check is already running.
    pub fn begin_check(&mut self, kind: OnDemand) -> Option<OnDemandJob> {
        if self.refuse_without_selection("check") {
            return None;
        }
        let index = self.selected;
        let tls = match self.slots.get(index) {
            Some(Some(HostOutcome::Checked(tls))) => tls,
            Some(Some(HostOutcome::Failed { .. })) => {
                self.flash = Some(Flash::error("Nothing to check: host check failed"));
                return None;
            }
            _ => {
                self.flash = Some(Flash::error("Nothing to check: check still running"));
                return None;
            }
        };
        if self.running.contains(&(index, kind)) {
            self.flash = Some(Flash::error(format!(
                "{} check already running",
                kind.name()
            )));
            return None;
        }
        let job = match kind {
            // Results loaded without a live connection have no chain to check.
            OnDemand::Revocation if tls.certificate.pem.is_empty() => {
                self.flash = Some(Flash::error(
                    "No certificate chain kept for this host: cannot check revocation",
                ));
                return None;
            }
            OnDemand::Revocation => OnDemandJob::Revocation {
                index,
                pem: tls.certificate.pem.clone(),
                reach: tls.revocation_reach,
            },
            OnDemand::Ct => OnDemandJob::Ct {
                index,
                sha256: tls.certificate.cert_sha256.clone(),
            },
        };
        self.running.insert((index, kind));
        Some(job)
    }

    /// Applies a finished on-demand check to its host.
    pub fn finish_check(&mut self, index: usize, result: OnDemandResult) {
        let kind = match result {
            OnDemandResult::Revocation(..) => OnDemand::Revocation,
            OnDemandResult::Ct(_) => OnDemand::Ct,
        };
        self.running.remove(&(index, kind));
        if let Some(Some(HostOutcome::Checked(tls))) = self.slots.get_mut(index) {
            match result {
                OnDemandResult::Revocation(results) => tls.apply_chain_revocation(results),
                OnDemandResult::Ct(lookup) => tls.apply_ct_lookup(lookup),
            }
            let label = self.labels.get(index).map(String::as_str).unwrap_or("");
            self.flash = Some(Flash::success(format!(
                "{} check finished for {}",
                kind.name(),
                label
            )));
        }
        // A new result can change the verdict, and with it what the filter
        // lists (a host revoked no longer, say).
        if self.problems_only {
            self.keep_selection_listed();
        }
    }

    /// Whether `kind` is running for host `index`.
    pub fn is_running(&self, index: usize, kind: OnDemand) -> bool {
        self.running.contains(&(index, kind))
    }

    /// The on-demand checks worth offering for the selected host: those it
    /// has no definitive answer for yet (never run, or `Unknown`) and that
    /// are not already running.
    pub fn check_hints(&self) -> Vec<OnDemand> {
        let Some(Some(HostOutcome::Checked(tls))) = self.slots.get(self.selected) else {
            return Vec::new();
        };
        let mut hints = Vec::new();
        if matches!(
            tls.certificate.revocation_status,
            RevocationStatus::NotChecked | RevocationStatus::Unknown
        ) && !tls.certificate.pem.is_empty()
            && !self.is_running(self.selected, OnDemand::Revocation)
        {
            hints.push(OnDemand::Revocation);
        }
        if matches!(tls.ct, None | Some(CtStatus::Unknown))
            && !self.is_running(self.selected, OnDemand::Ct)
        {
            hints.push(OnDemand::Ct);
        }
        hints
    }

    /// When no host is listed (a filter or search hides them all), says so in
    /// the flash line and returns `true`: there is nothing to `what`.
    fn refuse_without_selection(&mut self, what: &str) -> bool {
        // The explorer shows the selected host, listed or not.
        if self.screen == Screen::Detail || self.has_selection() {
            return false;
        }
        self.flash = Some(Flash::error(format!(
            "Nothing to {what}: no host matches (Esc clears)"
        )));
        true
    }

    /// Opens the full-screen certificate explorer for the selected host.
    pub fn open_detail(&mut self) {
        if self.refuse_without_selection("open") {
            return;
        }
        self.explore_order = self.visible_hosts();
        self.screen = Screen::Detail;
        self.detail_scroll = 0;
    }

    /// Returns from the explorer to the fleet view.
    pub fn close_detail(&mut self) {
        self.screen = Screen::Fleet;
        self.detail_scroll = 0;
        self.explore_order.clear();
        // A result that came in meanwhile may have filtered the host out.
        self.keep_selection_listed();
    }

    /// Opens the export prompt for the selected host, prefilled with a
    /// filename derived from its address.
    ///
    /// Only a completed check has a chain to write, so a pending or failed
    /// host reports why in the flash line rather than leaving `e` looking like
    /// a dead key.
    pub fn begin_export(&mut self) {
        if self.refuse_without_selection("export") {
            return;
        }
        match self.slots.get(self.selected) {
            Some(Some(HostOutcome::Checked(_))) => {
                let label = self.labels.get(self.selected).cloned().unwrap_or_default();
                self.export_prompt = Some(ExportPrompt::new(default_export_filename(&label)));
            }
            Some(Some(HostOutcome::Failed { .. })) => {
                self.flash = Some(Flash::error("Nothing to export: host check failed"));
            }
            _ => {
                self.flash = Some(Flash::error("Nothing to export: check still running"));
            }
        }
    }

    /// Appends a typed character to the export path.
    pub fn export_input_push(&mut self, c: char) {
        if let Some(prompt) = &mut self.export_prompt {
            prompt.path.push(c);
            // The error described the path as it was; editing invalidates it.
            prompt.error = None;
        }
    }

    /// Deletes the last character of the export path.
    pub fn export_input_pop(&mut self) {
        if let Some(prompt) = &mut self.export_prompt {
            prompt.path.pop();
            prompt.error = None;
        }
    }

    /// Clears the export path (readline `Ctrl+U`).
    pub fn export_input_clear(&mut self) {
        if let Some(prompt) = &mut self.export_prompt {
            prompt.path.clear();
            prompt.error = None;
        }
    }

    /// Deletes the trailing path segment (readline `Ctrl+W`).
    ///
    /// Breaks on `/` as well as whitespace, so it removes one directory
    /// component at a time rather than the whole path.
    pub fn export_input_delete_word(&mut self) {
        if let Some(prompt) = &mut self.export_prompt {
            let is_boundary = |c: char| c == '/' || c.is_whitespace();
            // Drop any trailing boundary first, so a path ending in `/` loses
            // the segment before it rather than just the separator.
            while prompt.path.ends_with(is_boundary) {
                prompt.path.pop();
            }
            while !prompt.path.is_empty() && !prompt.path.ends_with(is_boundary) {
                prompt.path.pop();
            }
            prompt.error = None;
        }
    }

    /// Closes the export prompt without writing anything.
    pub fn cancel_export(&mut self) {
        self.export_prompt = None;
        self.keep_selection_listed();
    }

    /// Writes the selected host's PEM chain to the typed path.
    ///
    /// The file is created with `create_new`, so an existing file is reported
    /// rather than overwritten: the prompt is prefilled, which makes `e`⏎ two
    /// keystrokes away from clobbering whatever is already there.
    ///
    /// A write failure is recoverable — most often the name is simply taken —
    /// so the prompt stays open with the reason attached and the typed path
    /// intact, and only a successful write closes it. `Esc` still cancels.
    pub fn commit_export(&mut self) {
        let Some(prompt) = &self.export_prompt else {
            return;
        };
        let path = prompt.path.clone();

        let Some(Some(HostOutcome::Checked(tls))) = self.slots.get(self.selected) else {
            // Unreachable while `begin_export` guards on `Checked`, but closing
            // the overlay with no explanation would repeat the silent no-op
            // this screen already had once.
            self.export_prompt = None;
            self.flash = Some(Flash::error("Nothing to export: no certificate"));
            return;
        };

        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut file| file.write_all(tls.certificate.pem.as_bytes()));

        match written {
            Ok(()) => {
                self.export_prompt = None;
                self.flash = Some(Flash::success(format!("Exported to {}", path)));
                self.keep_selection_listed();
            }
            Err(e) => {
                let reason = if e.kind() == ErrorKind::AlreadyExists {
                    "file already exists".to_string()
                } else {
                    e.to_string()
                };
                if let Some(prompt) = &mut self.export_prompt {
                    prompt.error = Some(reason);
                }
            }
        }
    }

    pub fn clear_flash(&mut self) {
        self.flash = None;
    }

    /// Scrolls the explorer down, clamped to `max` (the last valid offset).
    pub fn scroll_down(&mut self, lines: usize, max: usize) {
        self.detail_scroll = (self.detail_scroll + lines).min(max);
    }

    /// Brings the explorer's offset back to `max` when its content got
    /// shorter (a wider terminal, a new result) and left it past the end.
    pub fn clamp_scroll(&mut self, max: usize) {
        self.detail_scroll = self.detail_scroll.min(max);
    }

    /// Scrolls the explorer up.
    pub fn scroll_up(&mut self, lines: usize) {
        self.detail_scroll = self.detail_scroll.saturating_sub(lines);
    }

    /// Records a completed check for the host at `index`.
    pub fn record(&mut self, index: usize, outcome: HostOutcome) {
        if let Some(slot) = self.slots.get_mut(index) {
            *slot = Some(outcome);
        }
        // Under "problems only", a host turns up (or not) with its result; a
        // search does not depend on results.
        if self.problems_only {
            self.keep_selection_listed();
        }
    }

    /// Number of hosts that have finished (successfully or not).
    pub fn done(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    pub fn total(&self) -> usize {
        self.slots.len()
    }

    pub fn tally(&self) -> Tally {
        let mut tally = Tally::default();
        for slot in &self.slots {
            match slot {
                None => tally.pending += 1,
                Some(HostOutcome::Failed { .. }) => tally.failed += 1,
                Some(HostOutcome::Checked(tls)) => {
                    match self.verdict_of(tls) {
                        Verdict::Healthy => tally.healthy += 1,
                        Verdict::Warning => tally.warning += 1,
                        Verdict::Critical => tally.critical += 1,
                    }
                    if !unverified_checks(tls).is_empty() {
                        tally.unverified += 1;
                    }
                }
            }
        }
        tally
    }

    /// Whether the host at `index` is listed, for a search already in lower
    /// case (lowered once per list, not once per host).
    fn is_listed(&self, index: usize, query: &str) -> bool {
        if self.problems_only {
            let problem = match &self.slots[index] {
                None => false,
                Some(HostOutcome::Failed { .. }) => true,
                Some(HostOutcome::Checked(tls)) => self.verdict_of(tls) != Verdict::Healthy,
            };
            if !problem {
                return false;
            }
        }
        query.is_empty() || self.labels[index].to_lowercase().contains(query)
    }

    /// Sort key for the host at `index` under [`SortBy::Severity`]: lower
    /// first.
    fn severity_rank(&self, index: usize) -> u8 {
        match &self.slots[index] {
            Some(HostOutcome::Checked(tls)) => match self.verdict_of(tls) {
                Verdict::Critical => 0,
                Verdict::Warning => 1,
                Verdict::Healthy => 3,
            },
            Some(HostOutcome::Failed { .. }) => 2,
            None => 4,
        }
    }

    /// Sort key under [`SortBy::Expiry`]: the certificate's end, unknown and
    /// uncheckable hosts last.
    fn expiry_key(&self, index: usize) -> (bool, i64) {
        match &self.slots[index] {
            Some(HostOutcome::Checked(tls)) if tls.certificate.valid_to_unix != 0 => {
                (false, tls.certificate.valid_to_unix)
            }
            _ => (true, 0),
        }
    }

    /// The hosts the fleet list shows, as indices into `slots`, in display
    /// order. Sorts are stable, so ties keep input order.
    pub fn visible_hosts(&self) -> Vec<usize> {
        let query = self.query.to_lowercase();
        let mut hosts: Vec<usize> = (0..self.slots.len())
            .filter(|&i| self.is_listed(i, &query))
            .collect();
        // Cached: a severity is a whole assessment, too costly to redo for
        // every comparison of a large fleet.
        match self.sort {
            SortBy::Input => {}
            SortBy::Severity => hosts.sort_by_cached_key(|&i| self.severity_rank(i)),
            SortBy::Expiry => hosts.sort_by_cached_key(|&i| self.expiry_key(i)),
        }
        hosts
    }

    /// Whether the selected host is in the list. When a filter or search
    /// hides every host, nothing is: keys that act on the selection then
    /// say so instead of acting on a host that is not on screen.
    pub fn has_selection(&self) -> bool {
        self.visible_hosts().contains(&self.selected)
    }

    /// The selected host's row in the list, if it is listed.
    #[cfg(test)]
    pub fn selected_row(&self) -> Option<usize> {
        self.visible_hosts()
            .iter()
            .position(|&i| i == self.selected)
    }

    /// Selects the host `delta` rows from the selected one, stopping at
    /// either end. A selection no longer listed moves to the first row.
    fn move_selection(&mut self, delta: isize) {
        let hosts = self.visible_hosts();
        let Some(last) = hosts.len().checked_sub(1) else {
            return;
        };
        let row = match hosts.iter().position(|&i| i == self.selected) {
            Some(row) => row.saturating_add_signed(delta).min(last),
            None => 0,
        };
        self.selected = hosts[row];
    }

    /// `n`/`p` in the explorer: opens the host `delta` rows away in the list
    /// as it was shown (sorted, filtered, searched) when the explorer opened
    /// (`explore_order`), from the top of its report. Stops at either end.
    pub fn explore_neighbour(&mut self, delta: isize) {
        let Some(row) = self.explore_order.iter().position(|&i| i == self.selected) else {
            return;
        };
        let last = self.explore_order.len() - 1;
        let next = self.explore_order[row.saturating_add_signed(delta).min(last)];
        if next != self.selected {
            self.selected = next;
            self.detail_scroll = 0;
        }
    }

    /// Keeps the selection on a listed host after the list changed: the same
    /// host when it is still there, else the first row.
    ///
    /// Only on the fleet list with no export prompt open: in the explorer the
    /// selected host is the one on screen, and the prompt writes the selected
    /// host's chain, so moving it there would switch the host being read or
    /// exported. Leaving either reconciles it.
    fn keep_selection_listed(&mut self) {
        if self.screen != Screen::Fleet || self.export_prompt.is_some() {
            return;
        }
        let hosts = self.visible_hosts();
        if !hosts.contains(&self.selected) {
            if let Some(&first) = hosts.first() {
                self.selected = first;
            }
        }
    }

    pub fn select_next(&mut self) {
        self.move_selection(1);
    }

    pub fn select_prev(&mut self) {
        self.move_selection(-1);
    }

    /// Moves the selection `rows` down, stopping at the last host.
    pub fn select_down(&mut self, rows: usize) {
        self.move_selection(isize::try_from(rows).unwrap_or(isize::MAX));
    }

    /// Moves the selection `rows` up, stopping at the first host.
    pub fn select_up(&mut self, rows: usize) {
        self.move_selection(-isize::try_from(rows).unwrap_or(isize::MAX));
    }

    pub fn select_first(&mut self) {
        if let Some(&first) = self.visible_hosts().first() {
            self.selected = first;
        }
    }

    pub fn select_last(&mut self) {
        if let Some(&last) = self.visible_hosts().last() {
            self.selected = last;
        }
    }

    /// `s`: switches to the next order, keeping the same host selected.
    pub fn cycle_sort(&mut self) {
        self.sort = self.sort.next();
    }

    /// `f`: shows only hosts with a problem, or every host again.
    pub fn toggle_problems_only(&mut self) {
        self.problems_only = !self.problems_only;
        self.keep_selection_listed();
    }

    /// `/`: starts typing a search, refining the current one.
    pub fn open_search(&mut self) {
        self.search_open = true;
    }

    /// Adds a typed character to the search; the list follows at once.
    pub fn search_push(&mut self, c: char) {
        self.query.push(c);
        self.keep_selection_listed();
    }

    /// Removes the search's last character.
    pub fn search_pop(&mut self) {
        self.query.pop();
        self.keep_selection_listed();
    }

    /// `⏎` while searching: keeps the search and returns to the list.
    pub fn accept_search(&mut self) {
        self.search_open = false;
    }

    /// `Esc` while searching: drops the search.
    pub fn cancel_search(&mut self) {
        self.search_open = false;
        self.query.clear();
        self.keep_selection_listed();
    }

    /// `Esc` on the fleet list: clears a search or filter if there is one,
    /// returning whether it did (otherwise `Esc` quits).
    pub fn clear_view(&mut self) -> bool {
        if self.query.is_empty() && !self.problems_only {
            return false;
        }
        self.query.clear();
        self.problems_only = false;
        true
    }

    /// Consumes the app, returning the collected outcomes in input order.
    pub fn into_outcomes(self) -> Vec<Option<HostOutcome>> {
        self.slots
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::make_test_tls;

    #[test]
    fn test_default_export_filename_strips_scheme_and_port() {
        // All three address shapes `parse_host_port` accepts must collapse to
        // the same plain, writable filename.
        assert_eq!(default_export_filename("example.com"), "example.com.pem");
        assert_eq!(
            default_export_filename("example.com:443"),
            "example.com.pem"
        );
        assert_eq!(
            default_export_filename("https://example.com:8443"),
            "example.com.pem"
        );
    }

    #[test]
    fn test_default_export_filename_sanitizes_unsafe_chars() {
        // IPv6 colons and wildcards would be illegal or awkward in a filename.
        assert_eq!(default_export_filename("[::1]:443"), "__1.pem");
        assert_eq!(
            default_export_filename("*.example.com"),
            "_.example.com.pem"
        );
        assert_eq!(default_export_filename(""), "certificate.pem");
    }

    #[test]
    fn test_commit_export_writes_pem_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join("tlschecker_export_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.pem");

        let mut tls = make_test_tls();
        tls.certificate.pem = "-----BEGIN CERTIFICATE-----\n".to_string();
        let mut app = App::new(&["example.com".to_string()]);
        app.record(0, HostOutcome::Checked(Box::new(tls)));

        app.export_prompt = Some(ExportPrompt::new(path.to_string_lossy().into_owned()));
        app.commit_export();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "-----BEGIN CERTIFICATE-----\n"
        );
        // Success closes the overlay and reports in the footer.
        assert!(app.export_prompt.is_none());
        let flash = app.flash.as_ref().unwrap();
        assert_eq!(flash.kind, FlashKind::Success);
        assert!(flash.text.starts_with("Exported to"));

        // A second export to the same path must report, not clobber.
        app.export_prompt = Some(ExportPrompt::new(path.to_string_lossy().into_owned()));
        app.commit_export();
        let prompt = app.export_prompt.as_ref().expect("stays open to retry");
        assert_eq!(prompt.error.as_deref(), Some("file already exists"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_failed_export_keeps_prompt_open_for_retry() {
        let dir = std::env::temp_dir().join("tlschecker_export_retry_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let taken = dir.join("taken.pem");
        std::fs::write(&taken, "occupied").unwrap();

        let mut tls = make_test_tls();
        tls.certificate.pem = "PEM".to_string();
        let mut app = App::new(&["example.com".to_string()]);
        app.record(0, HostOutcome::Checked(Box::new(tls)));

        // Collide with the existing file.
        app.export_prompt = Some(ExportPrompt::new(taken.to_string_lossy().into_owned()));
        app.commit_export();
        let prompt = app.export_prompt.as_ref().expect("prompt survives failure");
        assert_eq!(prompt.error.as_deref(), Some("file already exists"));
        // The typed path is preserved, not discarded.
        assert_eq!(prompt.path, taken.to_string_lossy());
        assert!(
            app.flash.is_none(),
            "error belongs to the prompt, not the footer"
        );
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "occupied");

        // Editing the path clears the now-stale error.
        app.export_input_push('2');
        assert!(app.export_prompt.as_ref().unwrap().error.is_none());
        app.export_input_pop();
        assert!(app.export_prompt.as_ref().unwrap().error.is_none());

        // Retrying with a free name succeeds and closes the overlay.
        app.export_input_pop(); // "…taken.pe"
        app.export_input_push('x'); // "…taken.pex"
        app.commit_export();
        assert!(app.export_prompt.is_none());
        assert_eq!(app.flash.as_ref().unwrap().kind, FlashKind::Success);
        assert_eq!(
            std::fs::read_to_string(dir.join("taken.pex")).unwrap(),
            "PEM"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_export_input_line_editing() {
        let mut app = App::new(&["example.com".to_string()]);
        app.record(0, HostOutcome::Checked(Box::new(make_test_tls())));

        // Ctrl+W removes one path segment at a time, not the whole path.
        app.export_prompt = Some(ExportPrompt::new("out/certs/example.com.pem".to_string()));
        app.export_input_delete_word();
        assert_eq!(app.export_prompt.as_ref().unwrap().path, "out/certs/");
        app.export_input_delete_word();
        assert_eq!(app.export_prompt.as_ref().unwrap().path, "out/");
        app.export_input_delete_word();
        assert_eq!(app.export_prompt.as_ref().unwrap().path, "");
        // Emptied is a fixed point, not a panic.
        app.export_input_delete_word();
        assert_eq!(app.export_prompt.as_ref().unwrap().path, "");

        // Ctrl+U clears outright, and both clear a stale error.
        app.export_prompt = Some(ExportPrompt {
            path: "a/b.pem".to_string(),
            error: Some("file already exists".to_string()),
        });
        app.export_input_clear();
        let prompt = app.export_prompt.as_ref().unwrap();
        assert_eq!(prompt.path, "");
        assert!(prompt.error.is_none());
    }

    #[test]
    fn test_cancel_export_discards_the_prompt() {
        let mut app = App::new(&["example.com".to_string()]);
        app.record(0, HostOutcome::Checked(Box::new(make_test_tls())));
        app.begin_export();
        assert!(app.export_prompt.is_some());
        app.cancel_export();
        assert!(app.export_prompt.is_none());
        assert!(app.flash.is_none());
    }

    #[test]
    fn test_begin_export_reports_unexportable_hosts() {
        let labels = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let mut app = App::new(&labels);
        app.record(0, HostOutcome::Checked(Box::new(make_test_tls())));
        app.record(
            1,
            HostOutcome::Failed {
                kind: "DNS",
                detail: "no such host".to_string(),
            },
        );
        // Slot 2 is left pending.

        // A checked host opens the prompt and says nothing.
        app.selected = 0;
        app.begin_export();
        assert_eq!(
            app.export_prompt.as_ref().map(|p| p.path.as_str()),
            Some("a.pem")
        );
        assert!(app.flash.is_none());

        // A failed host explains itself instead of doing nothing.
        app.export_prompt = None;
        app.selected = 1;
        app.begin_export();
        assert!(app.export_prompt.is_none());
        let flash = app.flash.as_ref().unwrap();
        assert_eq!(flash.kind, FlashKind::Error);
        assert!(flash.text.contains("check failed"));

        // So does a host that has not finished yet.
        app.selected = 2;
        app.begin_export();
        assert!(app.export_prompt.is_none());
        assert!(app.flash.as_ref().unwrap().text.contains("still running"));
    }

    #[test]
    fn test_unverified_checks_do_not_change_verdict() {
        let mut tls = make_test_tls();
        tls.certificate.revocation_status = RevocationStatus::Unknown;
        tls.certificate.revocation_detail = Some("OCSP: timeout".to_string());
        tls.apply_ct(tlschecker::ct::CtStatus::Unknown);

        assert_eq!(
            unverified_checks(&tls),
            vec![
                Unverified {
                    check: "Revocation",
                    reason: Some("OCSP: timeout"),
                },
                Unverified {
                    check: "CT",
                    reason: None,
                },
            ]
        );
        let mut app = App::new(&["a".to_string(), "b".to_string()]);
        // An outage says nothing bad about the certificate itself.
        assert_eq!(app.verdict_of(&tls), Verdict::Healthy);

        app.record(0, HostOutcome::Checked(Box::new(tls)));
        app.record(1, HostOutcome::Checked(Box::new(make_test_tls())));
        let tally = app.tally();
        assert_eq!((tally.healthy, tally.unverified), (2, 1));
    }

    #[test]
    fn test_not_checked_is_not_unverified() {
        // Checks the user did not request are not "unverified".
        let tls = make_test_tls(); // revocation NotChecked, ct None
        assert!(unverified_checks(&tls).is_empty());
    }

    fn app_with_checked(tls: TLS) -> App {
        let mut app = App::new(&["host.example".to_string()]);
        app.record(0, HostOutcome::Checked(Box::new(tls)));
        app
    }

    #[test]
    fn test_begin_check_builds_jobs_and_refuses_duplicates() {
        let mut tls = make_test_tls();
        // What the check of the host found, or `--allow-internal-urls` set.
        let reach = Reach::Internal;
        tls.revocation_reach = reach;
        let (pem, sha256) = (
            tls.certificate.pem.clone(),
            tls.certificate.cert_sha256.clone(),
        );
        let mut app = app_with_checked(tls);

        assert_eq!(
            app.begin_check(OnDemand::Revocation),
            Some(OnDemandJob::Revocation {
                index: 0,
                pem,
                reach
            })
        );
        assert_eq!(
            app.begin_check(OnDemand::Ct),
            Some(OnDemandJob::Ct { index: 0, sha256 })
        );
        assert!(app.is_running(0, OnDemand::Revocation));

        // Pressing the key again while it runs must not start a second one.
        assert_eq!(app.begin_check(OnDemand::Revocation), None);
        assert!(app.flash.as_ref().unwrap().text.contains("already running"));
    }

    #[test]
    fn test_begin_check_needs_a_checked_host_with_a_chain() {
        let mut app = App::new(&["pending.example".to_string(), "failed.example".to_string()]);
        app.record(
            1,
            HostOutcome::Failed {
                kind: "DNS",
                detail: "no such host".to_string(),
            },
        );
        assert_eq!(app.begin_check(OnDemand::Ct), None); // index 0 still pending
        app.select_next();
        assert_eq!(app.begin_check(OnDemand::Ct), None);
        assert!(app
            .flash
            .as_ref()
            .unwrap()
            .text
            .contains("host check failed"));

        let mut no_chain = make_test_tls();
        no_chain.certificate.pem.clear();
        let mut app = app_with_checked(no_chain);
        assert_eq!(app.begin_check(OnDemand::Revocation), None);
        assert!(app
            .flash
            .as_ref()
            .unwrap()
            .text
            .contains("No certificate chain"));
        assert!(app.running.is_empty());
    }

    #[test]
    fn test_finish_check_updates_host_verdict_and_grade() {
        let mut tls = make_test_tls();
        tls.grade = Some(tlschecker::grading::calculate_grade(
            &tlschecker::grading::GradingInput {
                protocol_version: "TLSv1.3".into(),
                cipher_name: "TLS_AES_256_GCM_SHA384".into(),
                cipher_bits: 256,
                key_exchange: None,
                cert_key_bits: 2048,
                cert_key_algorithm: "RSA".into(),
                is_expired: false,
                is_self_signed: false,
                has_incomplete_chain: false,
                has_weak_signature: false,
                has_weak_key: false,
                has_hostname_mismatch: false,
                has_invalid_chain_signature: false,
                supports_obsolete_protocol: false,
                accepts_weak_cipher: false,
                accepts_weak_key_exchange: false,
                is_revoked: false,
                is_untrusted: false,
                trust_unknown: false,
            },
        ));
        let mut app = app_with_checked(tls);
        app.begin_check(OnDemand::Revocation).unwrap();

        app.finish_check(
            0,
            OnDemandResult::Revocation(vec![(
                RevocationStatus::Revoked("Revoked via CRL".into()),
                None,
            )]),
        );

        assert!(!app.is_running(0, OnDemand::Revocation));
        let Some(Some(HostOutcome::Checked(tls))) = app.slots.first() else {
            panic!("host should still be checked")
        };
        assert_eq!(app.verdict_of(tls), Verdict::Critical);
        assert_eq!(tls.grade.as_ref().unwrap().grade, "F");
        assert_eq!(
            app.flash.as_ref().unwrap().text,
            "Revocation check finished for host.example"
        );
    }

    #[test]
    fn test_finish_ct_check_keeps_the_failure_reason() {
        let mut app = app_with_checked(make_test_tls());
        app.begin_check(OnDemand::Ct).unwrap();
        app.finish_check(
            0,
            OnDemandResult::Ct(Err(TLSError::Unknown("CT lookup returned HTTP 502".into()))),
        );
        let Some(Some(HostOutcome::Checked(tls))) = app.slots.first() else {
            panic!("host should still be checked")
        };
        assert_eq!(tls.ct, Some(CtStatus::Unknown));
        assert_eq!(
            tls.ct_detail.as_deref(),
            Some("CT lookup returned HTTP 502")
        );
    }

    #[test]
    fn test_check_hints_offer_only_undecided_checks() {
        // Neither check requested on the command line: both offered.
        let mut app = app_with_checked(make_test_tls());
        assert_eq!(app.check_hints(), vec![OnDemand::Revocation, OnDemand::Ct]);

        // Running: not offered again.
        app.begin_check(OnDemand::Ct).unwrap();
        assert_eq!(app.check_hints(), vec![OnDemand::Revocation]);

        // Definitive answers: nothing left to offer...
        let mut done = make_test_tls();
        done.certificate.revocation_status = RevocationStatus::Good;
        done.apply_ct(CtStatus::NotLogged);
        assert!(app_with_checked(done).check_hints().is_empty());

        // ...but Unknown can be retried.
        let mut unknown = make_test_tls();
        unknown.certificate.revocation_status = RevocationStatus::Unknown;
        unknown.apply_ct(CtStatus::Unknown);
        assert_eq!(
            app_with_checked(unknown).check_hints(),
            vec![OnDemand::Revocation, OnDemand::Ct]
        );
    }

    #[test]
    fn test_failed_job_result_is_unknown_with_reason() {
        let (index, result) = OnDemandJob::failed(3, OnDemand::Revocation, "boom");
        assert_eq!(index, 3);
        let OnDemandResult::Revocation(results) = result else {
            panic!("a revocation result");
        };
        assert_eq!(
            results,
            vec![(
                RevocationStatus::Unknown,
                Some("internal error while checking: boom".to_string())
            )]
        );
    }

    fn mismatch_tls() -> TLS {
        let mut tls = make_test_tls();
        tls.certificate
            .security_warnings
            .push(tlschecker::SecurityWarning::HostnameMismatch(
                "not valid".to_string(),
            ));
        tls
    }

    #[test]
    fn test_tally_counts_hostname_mismatch_as_critical() {
        let app = app_with_checked(mismatch_tls());
        let tally = app.tally();
        assert_eq!((tally.critical, tally.healthy), (1, 0));
    }

    #[test]
    fn test_tally_respects_allowed_findings() {
        let mut app = App::with_policy(
            &["host.example".to_string()],
            VerdictPolicy {
                allow: vec![tlschecker::verdict::FindingCode::HostnameMismatch],
                ..VerdictPolicy::default()
            },
        );
        app.record(0, HostOutcome::Checked(Box::new(mismatch_tls())));
        let tally = app.tally();
        assert_eq!((tally.critical, tally.healthy), (0, 1));
    }

    #[test]
    fn test_verdict_follows_min_validity() {
        let mut tls = make_test_tls();
        tls.certificate.validity_days = 10;
        // Default window: fewer than 15 days left is Critical.
        assert_eq!(App::new(&[]).verdict_of(&tls), Verdict::Critical);
        // An explicit --min-validity 7 replaces it; 10 days is only Warning.
        let app = App::with_policy(
            &[],
            VerdictPolicy {
                min_validity_days: Some(7),
                ..VerdictPolicy::default()
            },
        );
        assert_eq!(app.verdict_of(&tls), Verdict::Warning);
    }

    #[test]
    fn test_tally_and_record() {
        let labels = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let mut app = App::new(&labels);
        assert_eq!(app.done(), 0);
        assert_eq!(app.tally().pending, 3);

        app.record(0, crate::HostOutcome::Checked(Box::new(make_test_tls())));
        app.record(
            2,
            crate::HostOutcome::Failed {
                kind: "DNS",
                detail: "no such host".to_string(),
            },
        );
        let tally = app.tally();
        assert_eq!(app.done(), 2);
        assert_eq!(tally.healthy, 1);
        assert_eq!(tally.failed, 1);
        assert_eq!(tally.pending, 1);
    }

    #[test]
    fn test_selection_bounds() {
        let labels = vec!["a".to_string(), "b".to_string()];
        let mut app = App::new(&labels);
        app.select_prev();
        assert_eq!(app.selected, 0);
        app.select_next();
        app.select_next(); // clamped at last row
        assert_eq!(app.selected, 1);
        app.select_first();
        assert_eq!(app.selected, 0);
        app.select_last();
        assert_eq!(app.selected, 1);
    }

    #[test]
    fn test_paging_moves_a_page_and_stops_at_the_ends() {
        // One row stays in sight; a view of one row still moves.
        assert_eq!(page_step(14), 13);
        assert_eq!(page_step(1), 1);
        assert_eq!(page_step(0), 1);

        let labels: Vec<String> = (0..30).map(|i| format!("h{i}")).collect();
        let mut app = App::new(&labels);
        app.select_down(13);
        assert_eq!(app.selected, 13);
        app.select_down(100); // clamped at the last host
        assert_eq!(app.selected, 29);
        app.select_up(13);
        assert_eq!(app.selected, 16);
        app.select_up(100);
        assert_eq!(app.selected, 0);

        let mut empty = App::new(&[]);
        empty.select_down(5);
        assert_eq!(empty.selected, 0);
    }

    /// A fleet of five: critical, healthy, pending, failed, warning (in that
    /// input order), with certificates ending on different days.
    fn mixed_fleet() -> App {
        let labels: Vec<String> = [
            "crit.example",
            "ok.example",
            "wait.example",
            "down.example",
            "warn.example",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut app = App::new(&labels);
        let cert = |valid_to: i64| {
            let mut tls = make_test_tls();
            tls.certificate.valid_to_unix = valid_to;
            tls
        };
        let mut crit = cert(3_000);
        crit.certificate.revocation_status = RevocationStatus::Revoked("keyCompromise".into());
        let mut warn = cert(1_000);
        warn.certificate.is_self_signed = true;
        app.record(0, HostOutcome::Checked(Box::new(crit)));
        app.record(1, HostOutcome::Checked(Box::new(cert(2_000))));
        app.record(
            3,
            HostOutcome::Failed {
                kind: "DNS",
                detail: "no such host".into(),
            },
        );
        app.record(4, HostOutcome::Checked(Box::new(warn)));
        app
    }

    #[test]
    fn test_sorting_orders_the_list_and_the_selection_follows_the_host() {
        let mut app = mixed_fleet();
        assert_eq!(
            app.visible_hosts(),
            vec![0, 1, 2, 3, 4],
            "input order by default"
        );
        app.select_next(); // ok.example
        assert_eq!(app.selected, 1);

        app.cycle_sort();
        assert_eq!(app.sort, SortBy::Severity);
        // Critical, warning, not checked, healthy, pending.
        assert_eq!(app.visible_hosts(), vec![0, 4, 3, 1, 2]);
        assert_eq!(app.selected, 1, "the same host stays selected");
        assert_eq!(app.selected_row(), Some(3));
        // Moving goes by what is on screen, not by input order.
        app.select_next();
        assert_eq!(app.selected, 2);
        app.select_first();
        assert_eq!(app.selected, 0);
        app.select_down(2);
        assert_eq!(app.selected, 3);

        app.cycle_sort();
        assert_eq!(app.sort, SortBy::Expiry);
        // Soonest first; without a certificate last, in input order.
        assert_eq!(app.visible_hosts(), vec![4, 1, 0, 2, 3]);
        app.cycle_sort();
        assert_eq!(app.sort, SortBy::Input);
    }

    #[test]
    fn test_problems_only_hides_healthy_and_pending_hosts() {
        let mut app = mixed_fleet();
        app.select_next(); // ok.example, which the filter hides
        app.toggle_problems_only();
        assert_eq!(app.visible_hosts(), vec![0, 3, 4]);
        assert_eq!(app.selected, 0, "a hidden selection moves to the first row");
        app.select_last();
        assert_eq!(app.selected, 4);

        // Combined with a search, and Esc clears both.
        app.search_push('D');
        assert_eq!(app.visible_hosts(), vec![3], "case is ignored");
        assert_eq!(app.selected, 3);
        assert!(app.clear_view());
        assert_eq!(app.visible_hosts().len(), 5);
        assert!(!app.clear_view(), "nothing left to clear: Esc quits");
    }

    #[test]
    fn test_search_narrows_the_list_as_it_is_typed() {
        let mut app = mixed_fleet();
        app.open_search();
        assert!(app.search_open);
        for c in "warn".chars() {
            app.search_push(c);
        }
        assert_eq!(app.visible_hosts(), vec![4]);
        assert_eq!(app.selected, 4);
        app.search_pop();
        app.search_pop();
        assert_eq!(app.query, "wa");
        app.accept_search();
        assert!(!app.search_open);
        assert_eq!(app.query, "wa", "Enter keeps the search");
        app.open_search();
        app.cancel_search();
        assert!(app.query.is_empty() && !app.search_open, "Esc drops it");
        assert_eq!(app.visible_hosts().len(), 5);
    }

    #[test]
    fn test_actions_refuse_when_no_host_matches() {
        let mut app = mixed_fleet();
        app.search_push('z');
        assert!(app.visible_hosts().is_empty());
        assert!(!app.has_selection());
        // Nothing moves, and nothing acts on a host that is not on screen.
        app.select_next();
        app.select_last();
        app.open_detail();
        assert_eq!(app.screen, Screen::Fleet);
        assert!(app.flash.take().unwrap().text.contains("no host matches"));
        app.begin_export();
        assert!(app.export_prompt.is_none());
        assert!(app.flash.take().unwrap().text.contains("Nothing to export"));
        assert!(app.begin_check(OnDemand::Revocation).is_none());
        assert!(app.flash.take().unwrap().text.contains("Nothing to check"));
    }

    #[test]
    fn test_a_result_can_bring_a_host_into_the_filter() {
        let mut app = mixed_fleet();
        app.toggle_problems_only();
        assert!(
            !app.visible_hosts().contains(&2),
            "pending is not a problem"
        );
        app.record(
            2,
            HostOutcome::Failed {
                kind: "timeout",
                detail: "timed out".into(),
            },
        );
        assert_eq!(app.visible_hosts(), vec![0, 2, 3, 4]);
    }

    /// A result that clears host 0 (crit.example, revoked): Good now.
    fn not_revoked() -> OnDemandResult {
        OnDemandResult::Revocation(vec![(RevocationStatus::Good, None)])
    }

    #[test]
    fn test_a_result_never_switches_the_host_being_read_or_exported() {
        // In the explorer: the host stays, and stays actionable.
        let mut app = mixed_fleet();
        app.toggle_problems_only();
        assert_eq!(app.selected, 0);
        app.open_detail();
        app.finish_check(0, not_revoked());
        assert!(
            !app.visible_hosts().contains(&0),
            "now healthy: filtered out"
        );
        assert_eq!(app.selected, 0, "the explorer keeps its host");
        assert!(
            app.begin_check(OnDemand::Revocation).is_some(),
            "r still works"
        );
        // Other results arriving do not move it either.
        app.record(
            2,
            HostOutcome::Failed {
                kind: "DNS",
                detail: "x".into(),
            },
        );
        assert_eq!(app.selected, 0);
        // Back on the list, the selection goes to a listed host.
        app.close_detail();
        assert_eq!(app.selected, 2);

        // With the export prompt open: the host to write stays selected.
        let mut app = mixed_fleet();
        app.toggle_problems_only();
        app.begin_export();
        assert!(app.export_prompt.is_some());
        app.finish_check(0, not_revoked());
        assert_eq!(app.selected, 0, "the prompt still exports crit.example");
        app.cancel_export();
        assert_eq!(app.selected, 3, "reconciled once the prompt closes");
    }

    #[test]
    fn test_an_on_demand_result_keeps_the_fleet_selection_listed() {
        let mut app = mixed_fleet();
        app.toggle_problems_only();
        assert_eq!(app.selected, 0);
        app.finish_check(0, not_revoked());
        assert!(
            app.has_selection(),
            "the selection must not stay on a hidden host"
        );
        assert_eq!(app.selected, 3);
    }

    #[test]
    fn test_next_and_previous_host_walk_the_list_as_shown() {
        let mut app = mixed_fleet();
        app.cycle_sort(); // by severity: 0, 4, 3, 1, 2
        app.open_detail();
        app.detail_scroll = 7;
        app.explore_neighbour(1);
        assert_eq!(app.selected, 4, "the next row, not the next input");
        assert_eq!(app.detail_scroll, 0, "a new host starts at the top");
        assert_eq!(app.screen, Screen::Detail);
        app.explore_neighbour(1);
        app.explore_neighbour(1);
        app.explore_neighbour(1);
        assert_eq!(app.selected, 2, "the last row");
        // At the end nothing moves, and the place in the report is kept.
        app.detail_scroll = 5;
        app.explore_neighbour(1);
        assert_eq!((app.selected, app.detail_scroll), (2, 5));
        app.explore_neighbour(-1);
        assert_eq!(app.selected, 1);

        // Under a filter, only what is listed.
        app.close_detail();
        app.toggle_problems_only(); // 0, 4, 3
        app.select_first();
        app.open_detail();
        app.explore_neighbour(1);
        assert_eq!(app.selected, 4);
        app.explore_neighbour(1);
        assert_eq!(app.selected, 3);
    }

    #[test]
    fn test_results_arriving_do_not_change_the_walk() {
        // By severity, with ok.example open: 0, 4, 3, [1], 2.
        let mut app = mixed_fleet();
        app.cycle_sort();
        app.selected = 1;
        app.open_detail();
        // wait.example comes back critical: the live list is now 0, 2, 4, 3, 1,
        // and stepping through it would skip it and show warn.example twice.
        let mut revoked = make_test_tls();
        revoked.certificate.revocation_status = RevocationStatus::Revoked("x".into());
        app.record(2, HostOutcome::Checked(Box::new(revoked)));
        assert_eq!(app.visible_hosts(), vec![0, 2, 4, 3, 1]);
        app.explore_neighbour(-1);
        assert_eq!(
            app.selected, 3,
            "the row before it when the explorer opened"
        );
        app.explore_neighbour(1);
        app.explore_neighbour(1);
        assert_eq!(app.selected, 2, "then on to the end, each host once");
        // Back on the list, the next walk starts from the list as it is now.
        app.close_detail();
        assert!(app.explore_order.is_empty());
        app.open_detail();
        assert_eq!(app.explore_order, vec![0, 2, 4, 3, 1]);
    }
}
