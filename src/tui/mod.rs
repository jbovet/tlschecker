//! Interactive terminal dashboard — the default output on a TTY.
//!
//! Hosts stream in live from the worker pool: the left pane lists every host
//! with a verdict symbol and grade, the right pane shows the selected host's
//! detail (expiry lifetime gauge, grade breakdown, findings). Piped stdout or
//! an explicit `-o`/config `output` bypasses this entirely (see
//! `use_dashboard` in `main.rs`), so scripts keep the classic formatters.
//!
//! Every verdict on screen comes from `tlschecker::verdict::assess` under the
//! run's [`VerdictPolicy`] (see `App::verdict_of`) — the same status the CLI
//! formatters, Prometheus and the exit code read.
//!
//! While the dashboard owns the terminal, tracing output is discarded via the
//! `TUI_ACTIVE` flag so log lines cannot corrupt the alternate screen.
//! `ratatui::init` installs a panic hook that restores the terminal, so even a
//! crash leaves the shell usable.

mod state;
mod view;

use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::time::Duration;

use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use tlschecker::verdict::VerdictPolicy;

use crate::HostOutcome;
use state::{page_step, App, OnDemand, OnDemandJob, OnDemandResult, Screen};

/// How long to wait for input before checking the result channel again.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Whether a keypress handled by an overlay (export, help) should end the
/// session.
#[derive(Debug, PartialEq, Eq)]
enum PromptKey {
    Handled,
    Quit,
}

/// Applies one keypress to the open help overlay: any key closes it and does
/// nothing else (`q` included, so closing it cannot quit by mistake), except
/// `Ctrl+C`, which quits from anywhere.
fn handle_help_key(app: &mut App, key: event::KeyEvent) -> PromptKey {
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return PromptKey::Quit;
    }
    app.help_open = false;
    PromptKey::Handled
}

/// Applies one keypress to the `/` search line: characters refine the list
/// at once, `⏎` keeps the search, `Esc` drops it, the arrows still move the
/// selection, and `Ctrl+C` quits. Chords other than `Ctrl+C` are ignored, as
/// in the export prompt, so they do not type their letter.
fn handle_search_key(app: &mut App, key: event::KeyEvent) -> PromptKey {
    let chord = key
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
    match key.code {
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            return PromptKey::Quit
        }
        KeyCode::Enter => app.accept_search(),
        KeyCode::Esc => app.cancel_search(),
        KeyCode::Backspace => app.search_pop(),
        KeyCode::Down => app.select_next(),
        KeyCode::Up => app.select_prev(),
        KeyCode::Char(c) if !chord => app.search_push(c),
        _ => {}
    }
    PromptKey::Handled
}

/// Applies one keypress to the open export overlay.
///
/// Split out of the event loop so it is testable without a terminal: the
/// modifier handling here is easy to get wrong and impossible to exercise
/// through `run`.
fn handle_export_key(app: &mut App, key: event::KeyEvent) -> PromptKey {
    // Chords are matched before the catch-all `Char(c)` arm, which would
    // otherwise insert their letter into the filename — `Ctrl+D` appending a
    // literal `d`. SHIFT is deliberately not a chord modifier: it is how
    // capitals arrive.
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let chord = key
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);

    match key.code {
        KeyCode::Char('c') if ctrl => return PromptKey::Quit,
        KeyCode::Char('u') if ctrl => app.export_input_clear(),
        KeyCode::Char('w') if ctrl => app.export_input_delete_word(),
        KeyCode::Esc => app.cancel_export(),
        // Only a successful write closes the overlay; a failure leaves the
        // typed path in place to edit.
        KeyCode::Enter => app.commit_export(),
        KeyCode::Backspace => app.export_input_pop(),
        KeyCode::Char(c) if !chord => app.export_input_push(c),
        _ => {}
    }
    PromptKey::Handled
}

/// Runs an on-demand check on its own thread and sends back the result.
///
/// The thread is named like the check workers, so a panic in it is handled
/// the same way: the dashboard's hook leaves the terminal alone, and the
/// panic becomes an `Unknown` result instead of a host stuck "checking…".
fn spawn_on_demand(job: OnDemandJob, tx: Sender<(usize, OnDemandResult)>) {
    let (index, kind) = (job.index(), job.kind());
    let fail_tx = tx.clone();
    let spawned = std::thread::Builder::new()
        .name(crate::WORKER_THREAD_NAME.to_string())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job.run()))
                .unwrap_or_else(|payload| {
                    OnDemandJob::failed(index, kind, crate::panic_message(payload.as_ref()))
                });
            // A closed receiver means the dashboard is gone; nothing to do.
            let _ = tx.send(result);
        });
    if let Err(err) = spawned {
        let _ = fail_tx.send(OnDemandJob::failed(index, kind, &err.to_string()));
    }
}

/// Runs the dashboard until the user quits, collecting outcomes as they
/// stream in over `rx`.
///
/// Returns the outcomes in input order; hosts still pending when the user
/// quits remain `None` (the caller counts those as "not finished", not as
/// failures). Verdicts are computed under `policy` on every frame, so a
/// revocation or CT result fetched on demand (`r` / `c`) is reflected at once
/// and, being kept in the returned outcomes, counts toward the exit status.
pub fn run(
    labels: &[String],
    rx: Receiver<(usize, HostOutcome)>,
    policy: VerdictPolicy,
) -> std::io::Result<Vec<Option<HostOutcome>>> {
    let mut terminal = ratatui::init();
    // Worker panics are caught and rendered as failed rows (`spawn_checks`),
    // but the hook runs before unwinding: ratatui's would tear the terminal
    // down while the dashboard keeps drawing. Only a panic elsewhere is fatal.
    let ratatui_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !crate::is_worker_thread() {
            ratatui_hook(info);
        }
    }));
    let mut app = App::with_policy(labels, policy);
    let mut channel_open = true;
    // Results of checks started from the dashboard (`r` / `c`).
    let (check_tx, check_rx) = std::sync::mpsc::channel::<(usize, OnDemandResult)>();
    let mut dirty = true;

    // Run the loop inside a closure so that an I/O error propagated by `?`
    // still falls through to `ratatui::restore()` below — otherwise an early
    // return would leave the terminal in raw mode / the alternate screen.
    let result = (|| {
        loop {
            // Drain any results that arrived since the last frame.
            while channel_open {
                match rx.try_recv() {
                    Ok((index, outcome)) => {
                        app.record(index, outcome);
                        dirty = true;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => channel_open = false,
                }
            }

            while let Ok((index, result)) = check_rx.try_recv() {
                app.finish_check(index, result);
                dirty = true;
            }

            if dirty {
                // The explorer's row count follows the terminal's width and
                // the host's results, so a resize or an on-demand result can
                // leave the offset past the new end: keep it on the last page.
                app.clamp_scroll(view::scroll_max(&app, terminal.size()?));
                terminal.draw(|frame| view::draw(frame, &app))?;
                dirty = false;
            }

            if !event::poll(POLL_INTERVAL)? {
                continue;
            }
            match event::read()? {
                // Accept `Repeat` as well as `Press` so held keys scroll smoothly.
                Event::Key(key)
                    if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat =>
                {
                    // The last scroll offset that still shows a full page.
                    let size = terminal.size()?;
                    let scroll_max = view::scroll_max(&app, size);
                    // What PgUp/PgDn move by on each screen, from what it shows.
                    let fleet_page = page_step(view::fleet_list_rows(&app, size.height));
                    let explorer_page = page_step(view::explorer_visible_rows(size.height));
                    dirty = true;
                    // While the overlay is open it captures all input, so this
                    // runs before the per-`Screen` dispatch below.
                    if app.export_prompt.is_some() {
                        if handle_export_key(&mut app, key) == PromptKey::Quit {
                            break;
                        }
                        dirty = true;
                        continue;
                    }

                    // Clear any flash message on keypress. Remember that we did:
                    // the fallthrough arm below cancels the redraw for unhandled
                    // keys, which would otherwise leave the cleared message on
                    // screen until the next key that does redraw.
                    let had_flash = app.flash.is_some();
                    if had_flash {
                        app.clear_flash();
                    }

                    if app.help_open {
                        if handle_help_key(&mut app, key) == PromptKey::Quit {
                            break;
                        }
                        continue;
                    }
                    if app.search_open {
                        if handle_search_key(&mut app, key) == PromptKey::Quit {
                            break;
                        }
                        continue;
                    }

                    match (app.screen, key.code) {
                        // Quit from anywhere; Esc only quits from the fleet view.
                        (_, KeyCode::Char('c'))
                            if key.modifiers.contains(KeyModifiers::CONTROL) =>
                        {
                            break
                        }
                        (_, KeyCode::Char('q')) => break,
                        // Esc first clears a search or filter, then quits.
                        (Screen::Fleet, KeyCode::Esc) => {
                            if !app.clear_view() {
                                break;
                            }
                        }

                        (_, KeyCode::Char('?')) => app.help_open = true,

                        // Start export prompt from anywhere
                        (_, KeyCode::Char('e')) => {
                            app.begin_export();
                            dirty = true;
                        }

                        // Run a check the command line did not ask for (or
                        // retry an Unknown one) for the selected host.
                        (_, KeyCode::Char('r')) => {
                            if let Some(job) = app.begin_check(OnDemand::Revocation) {
                                spawn_on_demand(job, check_tx.clone());
                            }
                        }
                        (_, KeyCode::Char('c')) => {
                            if let Some(job) = app.begin_check(OnDemand::Ct) {
                                spawn_on_demand(job, check_tx.clone());
                            }
                        }

                        // Fleet: move selection, open the explorer.
                        (Screen::Fleet, KeyCode::Char('j') | KeyCode::Down) => app.select_next(),
                        (Screen::Fleet, KeyCode::Char('k') | KeyCode::Up) => app.select_prev(),
                        (Screen::Fleet, KeyCode::Char('g') | KeyCode::Home) => app.select_first(),
                        (Screen::Fleet, KeyCode::Char('G') | KeyCode::End) => app.select_last(),
                        (Screen::Fleet, KeyCode::PageDown) => app.select_down(fleet_page),
                        (Screen::Fleet, KeyCode::PageUp) => app.select_up(fleet_page),
                        (Screen::Fleet, KeyCode::Enter) => app.open_detail(),
                        (Screen::Fleet, KeyCode::Char('s')) => app.cycle_sort(),
                        (Screen::Fleet, KeyCode::Char('f')) => app.toggle_problems_only(),
                        (Screen::Fleet, KeyCode::Char('/')) => app.open_search(),

                        // Explorer: scroll, page, and go back.
                        (Screen::Detail, KeyCode::Char('j') | KeyCode::Down) => {
                            app.scroll_down(1, scroll_max)
                        }
                        (Screen::Detail, KeyCode::Char('k') | KeyCode::Up) => app.scroll_up(1),
                        (Screen::Detail, KeyCode::Char('n')) => app.explore_neighbour(1),
                        (Screen::Detail, KeyCode::Char('p')) => app.explore_neighbour(-1),
                        (Screen::Detail, KeyCode::PageDown | KeyCode::Char(' ')) => {
                            app.scroll_down(explorer_page, scroll_max)
                        }
                        (Screen::Detail, KeyCode::PageUp) => app.scroll_up(explorer_page),
                        (Screen::Detail, KeyCode::Char('g') | KeyCode::Home) => {
                            app.detail_scroll = 0
                        }
                        (Screen::Detail, KeyCode::Char('G') | KeyCode::End) => {
                            app.detail_scroll = scroll_max
                        }
                        (Screen::Detail, KeyCode::Esc | KeyCode::Enter | KeyCode::Backspace) => {
                            app.close_detail()
                        }
                        _ => dirty = had_flash,
                    }
                }
                Event::Resize(_, _) => dirty = true,
                _ => {}
            }
        }
        Ok(app.into_outcomes())
    })();

    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::make_test_tls;
    use ratatui::crossterm::event::KeyEvent;

    fn app_with_prompt() -> App {
        let mut app = App::new(&["example.com".to_string()]);
        app.record(0, HostOutcome::Checked(Box::new(make_test_tls())));
        app.begin_export();
        app
    }

    fn press(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> PromptKey {
        handle_export_key(app, KeyEvent::new(code, modifiers))
    }

    fn path(app: &App) -> String {
        app.export_prompt.as_ref().unwrap().path.clone()
    }

    #[test]
    fn test_search_line_takes_typed_keys() {
        let labels: Vec<String> = ["alpha.test", "beta.test", "alphabet.test"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let mut app = App::new(&labels);
        app.open_search();
        let key =
            |app: &mut App, code, modifiers| handle_search_key(app, KeyEvent::new(code, modifiers));
        // Letters a key would otherwise act on (q quits, s sorts, ? helps)
        // are typed, and chords type nothing.
        for c in ['q', 's', '?'] {
            key(&mut app, KeyCode::Char(c), KeyModifiers::NONE);
        }
        assert_eq!(app.query, "qs?");
        key(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        key(&mut app, KeyCode::Char('x'), KeyModifiers::ALT);
        assert_eq!(app.query, "qs?");
        for _ in 0..3 {
            key(&mut app, KeyCode::Backspace, KeyModifiers::NONE);
        }
        key(&mut app, KeyCode::Char('A'), KeyModifiers::SHIFT);
        key(&mut app, KeyCode::Char('L'), KeyModifiers::SHIFT);
        assert_eq!(app.query, "AL");
        assert_eq!(app.visible_hosts(), vec![0, 2]);
        // The arrows still move through what is listed.
        key(&mut app, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(app.selected, 2);
        assert_eq!(
            key(&mut app, KeyCode::Enter, KeyModifiers::NONE),
            PromptKey::Handled
        );
        assert!(!app.search_open);
        assert_eq!(app.query, "AL");

        app.open_search();
        key(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.query.is_empty());
        app.open_search();
        assert_eq!(
            key(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL),
            PromptKey::Quit
        );
    }

    #[test]
    fn test_help_closes_on_any_key_without_acting_on_it() {
        let mut app = App::new(&["a.example".to_string(), "b.example".to_string()]);
        for code in [
            KeyCode::Char('q'),
            KeyCode::Char('j'),
            KeyCode::Esc,
            KeyCode::Enter,
        ] {
            app.help_open = true;
            let outcome = handle_help_key(&mut app, KeyEvent::new(code, KeyModifiers::NONE));
            assert_eq!(outcome, PromptKey::Handled, "{code:?} must not quit");
            assert!(!app.help_open, "{code:?} must close the help");
            assert_eq!(app.selected, 0, "{code:?} must not move the selection");
            assert_eq!(app.screen, state::Screen::Fleet);
        }
        app.help_open = true;
        let quit = handle_help_key(
            &mut app,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        );
        assert_eq!(quit, PromptKey::Quit);
    }

    #[test]
    fn test_prompt_ignores_modifier_chords() {
        let mut app = app_with_prompt();
        let before = path(&app);

        // Ctrl/Alt chords must not fall through to the text-insert arm.
        for code in ['d', 'a', 'e', 'k', 'n'] {
            press(&mut app, KeyCode::Char(code), KeyModifiers::CONTROL);
            press(&mut app, KeyCode::Char(code), KeyModifiers::ALT);
        }
        assert_eq!(path(&app), before, "chords must not type into the path");
        assert!(
            app.export_prompt.is_some(),
            "and must not close the overlay"
        );
    }

    #[test]
    fn test_prompt_accepts_plain_and_shifted_characters() {
        let mut app = app_with_prompt();
        app.export_input_clear();

        press(&mut app, KeyCode::Char('a'), KeyModifiers::NONE);
        // Capitals arrive with SHIFT set, which must still be typed.
        press(&mut app, KeyCode::Char('B'), KeyModifiers::SHIFT);
        press(&mut app, KeyCode::Char('.'), KeyModifiers::NONE);
        assert_eq!(path(&app), "aB.");

        press(&mut app, KeyCode::Backspace, KeyModifiers::NONE);
        assert_eq!(path(&app), "aB");
    }

    #[test]
    fn test_on_demand_revocation_runs_off_thread_and_reports_back() {
        use openssl::x509::{X509Builder, X509NameBuilder};
        use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa};

        // A self-signed cert without OCSP/CRL endpoints: the check completes
        // offline, with the reason it could not reach a verdict.
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "offline.example").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        let pem = String::from_utf8(b.build().to_pem().unwrap()).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        spawn_on_demand(
            OnDemandJob::Revocation {
                index: 7,
                pem,
                reach: Default::default(),
            },
            tx,
        );
        let (index, result) = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the worker reports back");

        assert_eq!(index, 7);
        let OnDemandResult::Revocation(results) = result else {
            panic!("a revocation result");
        };
        assert_eq!(
            results,
            vec![(
                tlschecker::RevocationStatus::Unknown,
                Some(
                    "OCSP: certificate lists no OCSP responder; \
                     CRL: certificate lists no CRL distribution point"
                        .to_string()
                )
            )]
        );
    }

    #[test]
    fn test_prompt_control_keys() {
        let mut app = app_with_prompt();

        // Ctrl+C quits from inside the overlay.
        assert_eq!(
            press(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL),
            PromptKey::Quit
        );

        // Ctrl+U clears, Ctrl+W drops a segment.
        let mut app = app_with_prompt();
        app.export_input_clear();
        for c in "out/a.pem".chars() {
            press(&mut app, KeyCode::Char(c), KeyModifiers::NONE);
        }
        press(&mut app, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(path(&app), "out/");
        press(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
        assert_eq!(path(&app), "");

        // Esc cancels without writing.
        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert!(app.export_prompt.is_none());
    }
}
