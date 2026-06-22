use crate::ecdc::encrypt_vault;
use crate::{Key, Vault, VaultEntry};
use arboard::Clipboard;
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use rand::RngExt;
use rand::distr::Uniform;
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
};
use std::{
    fs,
    io::{self, Stdout},
    path::PathBuf,
    thread,
    time::Duration,
};

// ── Types ─────────────────────────────────────────────────────────────────────

pub struct BrowserState {
    pub vault: Vault,
    pub key: Key,
    pub path: PathBuf,
}

#[derive(PartialEq)]
enum Screen {
    Browse,
    Details,
    Edit,
}

#[derive(PartialEq)]
enum Modal {
    None,
    DeleteConfirm,
    DiscardConfirm,
}

/// Which field is focused in the edit screen.
#[derive(PartialEq, Clone, Copy)]
enum EditField {
    Username,
    Password,
    Notes,
    Urls,
}

impl EditField {
    fn next(self) -> Self {
        match self {
            Self::Username => Self::Password,
            Self::Password => Self::Notes,
            Self::Notes => Self::Urls,
            Self::Urls => Self::Username,
        }
    }
    fn prev(self) -> Self {
        match self {
            Self::Username => Self::Urls,
            Self::Password => Self::Username,
            Self::Notes => Self::Password,
            Self::Urls => Self::Notes,
        }
    }
}

struct App {
    state: BrowserState,

    // Browse
    list_state: ListState,
    search: String,
    search_active: bool,
    /// Indices into vault.entries that match the current search.
    filtered: Vec<usize>,

    // Screen / modal
    screen: Screen,
    modal: Modal,

    // Details
    password_visible: bool,

    // Edit — working copies, committed on Ctrl+S
    edit_username: String,
    edit_password: String,
    edit_notes: String, // raw string, 200 char cap enforced on input
    edit_urls: Vec<String>,
    edit_url_cursor: usize, // selected URL in the url sub-list
    edit_url_editing: bool, // true = typing into selected URL; false = navigating
    edit_notes_scroll: u16, // scroll offset for the notes textarea
    edit_field: EditField,

    /// Index into vault.entries being viewed/edited (into the *unfiltered* list).
    selected_entry: Option<usize>,
}

// ── Entry point ───────────────────────────────────────────────────────────────

pub fn vault_browser(state: BrowserState) -> Result<(), io::Error> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(state);
    let result = run_loop(&mut terminal, &mut app);

    // Always restore terminal even on error.
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    result
}

// ── Main loop ─────────────────────────────────────────────────────────────────

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
) -> Result<(), io::Error> {
    loop {
        terminal.draw(|f| ui(f, app))?;

        if event::poll(Duration::from_millis(200))?
            && let Event::Key(key) = event::read()?
            && handle_key(app, key.code, key.modifiers)?
        {
            return Ok(());
        }
    }
}

// ── Key handling ──────────────────────────────────────────────────────────────

/// Returns `true` if the app should quit.
fn handle_key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> Result<bool, io::Error> {
    // ── Modals take priority ──────────────────────────────────────────────────
    match &app.modal {
        Modal::DeleteConfirm => {
            match code {
                KeyCode::Char('y') | KeyCode::Enter => {
                    if let Some(idx) = app.selected_entry {
                        app.state.vault.entries.remove(idx);
                        app.selected_entry = None;
                        app.screen = Screen::Browse;
                        app.rebuild_filter();
                        save(&app.state)?;
                    }
                }
                KeyCode::Char('n') | KeyCode::Esc => {}
                _ => return Ok(false),
            }
            app.modal = Modal::None;
            return Ok(false);
        }
        Modal::DiscardConfirm => {
            match code {
                KeyCode::Char('y') | KeyCode::Enter => {
                    app.screen = Screen::Details;
                }
                KeyCode::Char('n') | KeyCode::Esc => {}
                _ => return Ok(false),
            }
            app.modal = Modal::None;
            return Ok(false);
        }
        Modal::None => {}
    }

    // ── Screen-specific ───────────────────────────────────────────────────────
    match app.screen {
        Screen::Browse => Ok(handle_browse(app, code, modifiers)),
        Screen::Details => Ok(handle_details(app, code)),
        Screen::Edit => handle_edit(app, code, modifiers),
    }
}

fn handle_browse(app: &mut App, code: KeyCode, _modifiers: KeyModifiers) -> bool {
    if app.search_active {
        match code {
            KeyCode::Esc | KeyCode::Enter => {
                app.search_active = false;
            }
            KeyCode::Backspace => {
                app.search.pop();
                app.rebuild_filter();
            }
            KeyCode::Char(c) => {
                app.search.push(c);
                app.rebuild_filter();
            }
            _ => {}
        }
        return false;
    }

    match code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('/') => {
            app.search_active = true;
        }
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
        KeyCode::Enter => {
            if app.current_entry_idx().is_some() {
                app.screen = Screen::Details;
                app.password_visible = false;
            }
        }
        KeyCode::Char('e') => {
            if app.current_entry_idx().is_some() {
                app.begin_edit();
                app.screen = Screen::Edit;
            }
        }
        KeyCode::Char('n') => {
            app.new_entry();
        }
        KeyCode::Char('d') => {
            if app.current_entry_idx().is_some() {
                app.modal = Modal::DeleteConfirm;
            }
        }
        KeyCode::Char('c') => {
            if let Some(entry) = app.current_entry() {
                copy_to_clipboard_timed(entry.password.clone());
            }
        }
        KeyCode::Char('u') => {
            if let Some(entry) = app.current_entry() {
                copy_to_clipboard_timed(entry.username.clone());
            }
        }
        _ => {}
    }
    false
}

fn handle_details(app: &mut App, code: KeyCode) -> bool {
    match code {
        KeyCode::Esc => {
            app.screen = Screen::Browse;
            app.password_visible = false;
        }
        KeyCode::Char('v') => {
            app.password_visible = !app.password_visible;
        }
        KeyCode::Char('e') => {
            app.begin_edit();
            app.screen = Screen::Edit;
        }
        _ => {}
    }
    false
}

fn handle_edit(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> Result<bool, io::Error> {
    // Ctrl+S — save
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('s') {
        app.commit_edit();
        save(&app.state)?;
        app.screen = Screen::Details;
        return Ok(false);
    }
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('g') {
        app.edit_password = rand::rng()
            .sample_iter(Uniform::new(char::from(33), char::from(127)).unwrap())
            .take(32)
            .collect();
        return Ok(false);
    }

    match code {
        KeyCode::Esc => {
            app.modal = Modal::DiscardConfirm;
            return Ok(false);
        }
        KeyCode::Tab => {
            app.edit_field = app.edit_field.next();
        }
        KeyCode::BackTab => {
            app.edit_field = app.edit_field.prev();
        }
        _ => {}
    }

    match app.edit_field {
        EditField::Username => edit_text_field(&mut app.edit_username, code, usize::MAX),
        EditField::Password => edit_text_field(&mut app.edit_password, code, usize::MAX),
        EditField::Notes => {
            edit_text_field(&mut app.edit_notes, code, 200);
        }
        EditField::Urls => handle_edit_urls(app, code),
    }

    Ok(false)
}

/// Generic single-line text field editor (used for username, password, notes line input).
fn edit_text_field(field: &mut String, code: KeyCode, max_len: usize) {
    match code {
        KeyCode::Backspace => {
            field.pop();
        }
        KeyCode::Char(c) if field.len() < max_len => {
            field.push(c);
        }
        _ => {}
    }
}

fn handle_edit_urls(app: &mut App, code: KeyCode) {
    if app.edit_url_editing {
        // ── Editing mode: all chars go into the URL text ──────────────────────
        match code {
            KeyCode::Esc | KeyCode::Enter => {
                app.edit_url_editing = false;
            }
            KeyCode::Backspace => {
                if let Some(url) = app.edit_urls.get_mut(app.edit_url_cursor) {
                    url.pop();
                }
            }
            KeyCode::Char(c) => {
                if let Some(url) = app.edit_urls.get_mut(app.edit_url_cursor) {
                    url.push(c);
                }
            }
            _ => {}
        }
    } else {
        // ── Navigation mode: a/d add/delete, Enter to edit selected ──────────
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                if app.edit_url_cursor > 0 {
                    app.edit_url_cursor -= 1;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !app.edit_urls.is_empty() && app.edit_url_cursor < app.edit_urls.len() - 1 {
                    app.edit_url_cursor += 1;
                }
            }
            KeyCode::Enter => {
                if !app.edit_urls.is_empty() {
                    app.edit_url_editing = true;
                }
            }
            KeyCode::Char('a') => {
                app.edit_urls.push(String::new());
                app.edit_url_cursor = app.edit_urls.len() - 1;
                app.edit_url_editing = true; // drop straight into editing the new URL
            }
            KeyCode::Char('d') if !app.edit_urls.is_empty() => {
                app.edit_urls.remove(app.edit_url_cursor);
                if app.edit_url_cursor > 0 && app.edit_url_cursor >= app.edit_urls.len() {
                    app.edit_url_cursor -= 1;
                }
            }
            _ => {}
        }
    }
}

// ── App logic ─────────────────────────────────────────────────────────────────

impl App {
    fn new(state: BrowserState) -> Self {
        let len = state.vault.entries.len();
        let filtered = (0..len).collect();
        let mut list_state = ListState::default();
        if len > 0 {
            list_state.select(Some(0));
        }
        Self {
            state,
            list_state,
            search: String::new(),
            search_active: false,
            filtered,
            screen: Screen::Browse,
            modal: Modal::None,
            password_visible: false,
            edit_username: String::new(),
            edit_password: String::new(),
            edit_notes: String::new(),
            edit_urls: Vec::new(),
            edit_url_cursor: 0,
            edit_url_editing: false,
            edit_notes_scroll: 0,
            edit_field: EditField::Username,
            selected_entry: None,
        }
    }

    /// Rebuild the filtered index list from the current search string.
    fn rebuild_filter(&mut self) {
        let q = self.search.to_ascii_lowercase();
        self.filtered = (0..self.state.vault.entries.len())
            .filter(|&i| {
                let e = &self.state.vault.entries[i];
                if q.is_empty() {
                    return true;
                }
                e.username.to_ascii_lowercase().contains(&q)
                    || e.url.iter().any(|u| u.to_ascii_lowercase().contains(&q))
            })
            .collect();

        // Clamp selection.
        match self.list_state.selected() {
            Some(sel) if sel >= self.filtered.len() => {
                let new = self.filtered.len().saturating_sub(1);
                self.list_state.select(if self.filtered.is_empty() {
                    None
                } else {
                    Some(new)
                });
            }
            _ => {}
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    fn move_selection(&mut self, delta: i32) {
        if self.filtered.is_empty() {
            return;
        }
        let len = self.filtered.len() as i32;
        let cur = self.list_state.selected().unwrap_or(0) as i32;
        let next = (cur + delta).rem_euclid(len) as usize;
        self.list_state.select(Some(next));
    }

    /// Vault index of the currently highlighted entry (if any).
    fn current_entry_idx(&mut self) -> Option<usize> {
        let sel = self.list_state.selected()?;
        let idx = *self.filtered.get(sel)?;
        self.selected_entry = Some(idx);
        Some(idx)
    }

    fn current_entry(&mut self) -> Option<&VaultEntry> {
        let idx = self.current_entry_idx()?;
        self.state.vault.entries.get(idx)
    }

    /// Load current entry fields into edit buffers.
    fn begin_edit(&mut self) {
        if let Some(idx) = self.current_entry_idx() {
            let e = &self.state.vault.entries[idx];
            self.edit_username = e.username.clone();
            self.edit_password = e.password.clone();
            self.edit_notes = e.notes.clone().unwrap_or_default();
            self.edit_urls = e.url.clone();
        } else {
            // New entry — buffers already cleared by new_entry().
        }
        self.edit_url_cursor = 0;
        self.edit_notes_scroll = 0;
        self.edit_field = EditField::Username;
    }

    /// Write edit buffers back into the vault entry.
    fn commit_edit(&mut self) {
        let notes = if self.edit_notes.is_empty() {
            None
        } else {
            Some(self.edit_notes.clone())
        };
        let entry = VaultEntry {
            username: self.edit_username.clone(),
            password: self.edit_password.clone(),
            notes,
            url: self.edit_urls.clone(),
        };
        if let Some(idx) = self.selected_entry {
            self.state.vault.entries[idx] = entry;
        }
        self.rebuild_filter();
    }

    /// Create a new blank entry, select it, and prepare edit buffers.
    fn new_entry(&mut self) {
        self.state.vault.entries.push(VaultEntry {
            username: String::new(),
            password: String::new(),
            notes: None,
            url: Vec::new(),
        });
        let idx = self.state.vault.entries.len() - 1;
        self.selected_entry = Some(idx);
        self.rebuild_filter();

        // Select the new entry in the filtered list.
        if let Some(pos) = self.filtered.iter().position(|&i| i == idx) {
            self.list_state.select(Some(pos));
        }

        self.edit_username = String::new();
        self.edit_password = String::new();
        self.edit_notes = String::new();
        self.edit_urls = Vec::new();
        self.edit_url_cursor = 0;
        self.edit_notes_scroll = 0;
        self.edit_field = EditField::Username;
        self.screen = Screen::Edit;
    }
}

// ── Save ──────────────────────────────────────────────────────────────────────

/// Encrypt and atomically write back the vault.
/// Writes to `<path>.tmp` then renames over the original.
fn save(state: &BrowserState) -> Result<(), io::Error> {
    let ciphertext = encrypt_vault(&state.key, &state.vault)
        .map_err(|_| io::Error::other("encryption failed"))?;

    // Read the existing header (first 34 bytes) to preserve magic/spec/mode/salt.
    let header: Vec<u8> = {
        let existing = fs::read(&state.path)?;
        existing[..34].to_vec()
    };

    let tmp_path = state.path.with_extension("tmp");
    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    fs::write(&tmp_path, &out)?;
    fs::rename(&tmp_path, &state.path)?;

    Ok(())
}

// ── Clipboard ─────────────────────────────────────────────────────────────────

/// Copy `text` to clipboard, then spawn a thread to clear it after 10 seconds.
fn copy_to_clipboard_timed(text: String) {
    // Set clipboard on the calling thread first — arboard requires the clipboard
    // to be set and cleared from the same thread on some platforms.
    thread::spawn(move || {
        if let Ok(mut cb) = Clipboard::new() {
            let _ = cb.set_text(text);
            thread::sleep(Duration::from_secs(10));
            let _ = cb.set_text(String::new());
        }
    });
}

// ── UI rendering ──────────────────────────────────────────────────────────────

fn ui(f: &mut Frame, app: &mut App) {
    match app.screen {
        Screen::Browse => draw_browse(f, app),
        Screen::Details => draw_details(f, app),
        Screen::Edit => draw_edit(f, app),
    }

    // Modals are drawn on top regardless of screen.
    match app.modal {
        Modal::DeleteConfirm => draw_modal(
            f,
            "Delete Entry",
            "Delete this entry? This cannot be undone.  [y] confirm  [n/Esc] cancel",
        ),
        Modal::DiscardConfirm => draw_modal(
            f,
            "Discard Changes",
            "Discard unsaved changes?  [y] confirm  [n/Esc] cancel",
        ),
        Modal::None => {}
    }
}

// ── Browse screen ─────────────────────────────────────────────────────────────

fn draw_browse(f: &mut Frame, app: &mut App) {
    let area = f.area();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // search bar
            Constraint::Min(0),    // entry list
            Constraint::Length(1), // status bar
        ])
        .split(area);

    // Search bar
    let search_text = if app.search_active {
        format!("/{}_", app.search)
    } else if app.search.is_empty() {
        String::from("/ to search")
    } else {
        format!("/{}", app.search)
    };
    let search_style = if app.search_active {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::DIM)
    };
    let search_bar = Paragraph::new(search_text)
        .style(search_style)
        .block(Block::default().borders(Borders::ALL).title("Search"));
    f.render_widget(search_bar, chunks[0]);

    // Entry list
    let items: Vec<ListItem> = app
        .filtered
        .iter()
        .map(|&idx| {
            let e = &app.state.vault.entries[idx];
            let first_url = e.url.first().map_or("", String::as_str);
            let label = if first_url.is_empty() {
                e.username.clone()
            } else {
                format!("{}  {}", e.username, first_url)
            };
            ListItem::new(label)
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!("Entries ({})", app.filtered.len())),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    f.render_stateful_widget(list, chunks[1], &mut app.list_state);

    // Status bar
    let status = Paragraph::new(
        "↑↓ navigate  Enter details  e edit  n new  d delete  c copy pw  u copy user  / search  q quit",
    )
    .style(Style::default().add_modifier(Modifier::DIM));
    f.render_widget(status, chunks[2]);
}

// ── Details screen ────────────────────────────────────────────────────────────

fn draw_details(f: &mut Frame, app: &App) {
    let Some(idx) = app.selected_entry else {
        return;
    };
    let entry = &app.state.vault.entries[idx];
    let area = f.area();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // username
            Constraint::Length(3), // password
            Constraint::Length(6), // notes (4 lines + borders)
            Constraint::Min(0),    // URLs
            Constraint::Length(1), // status
        ])
        .split(area);

    // Username
    let username = Paragraph::new(entry.username.as_str())
        .block(Block::default().borders(Borders::ALL).title("Username"));
    f.render_widget(username, chunks[0]);

    // Password
    let pw_text = if app.password_visible {
        entry.password.clone()
    } else {
        "•".repeat(entry.password.len())
    };
    let pw = Paragraph::new(pw_text).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Password  [v] toggle"),
    );
    f.render_widget(pw, chunks[1]);

    // Notes
    let notes_text = entry.notes.as_deref().unwrap_or("(none)");
    let notes = Paragraph::new(notes_text)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title("Notes"));
    f.render_widget(notes, chunks[2]);

    // URLs
    let url_items: Vec<ListItem> = if entry.url.is_empty() {
        vec![ListItem::new("(none)").style(Style::default().add_modifier(Modifier::DIM))]
    } else {
        entry
            .url
            .iter()
            .map(|u| ListItem::new(u.as_str()))
            .collect()
    };
    let url_list = List::new(url_items).block(Block::default().borders(Borders::ALL).title("URLs"));
    f.render_widget(url_list, chunks[3]);

    // Status
    let status = Paragraph::new("e edit  v toggle password  Esc back")
        .style(Style::default().add_modifier(Modifier::DIM));
    f.render_widget(status, chunks[4]);
}

// ── Edit screen ───────────────────────────────────────────────────────────────

fn draw_edit(f: &mut Frame, app: &App) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // username
            Constraint::Length(3), // password
            Constraint::Length(6), // notes (4 lines + borders)
            Constraint::Min(0),    // URLs
            Constraint::Length(1), // status
        ])
        .split(area);
    let focused = |field: EditField| {
        if app.edit_field == field {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        }
    };

    let focused_block = |field: EditField, title: &'static str| {
        let border_style = if app.edit_field == field {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(border_style)
    };

    // Username
    let username = Paragraph::new(app.edit_username.as_str())
        .style(focused(EditField::Username))
        .block(focused_block(EditField::Username, "Username"));
    f.render_widget(username, chunks[0]);

    // Password (always visible in edit mode — you're editing it)
    let password = Paragraph::new(app.edit_password.as_str())
        .style(focused(EditField::Password))
        .block(focused_block(EditField::Password, "Password"));
    f.render_widget(password, chunks[1]);

    // Notes with character counter
    let notes_title = format!("Notes  ({}/200)", app.edit_notes.len());
    let notes = Paragraph::new(app.edit_notes.as_str())
        .wrap(Wrap { trim: false })
        .scroll((app.edit_notes_scroll, 0))
        .style(focused(EditField::Notes))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(notes_title)
                .border_style(if app.edit_field == EditField::Notes {
                    Style::default().add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                }),
        );
    f.render_widget(notes, chunks[2]);

    // URL sub-list
    let url_items: Vec<ListItem> = if app.edit_urls.is_empty() {
        vec![
            ListItem::new("(none — press 'a' to add)")
                .style(Style::default().add_modifier(Modifier::DIM)),
        ]
    } else {
        app.edit_urls
            .iter()
            .enumerate()
            .map(|(i, u)| {
                let style = if app.edit_field == EditField::Urls && i == app.edit_url_cursor {
                    Style::default().add_modifier(Modifier::REVERSED)
                } else {
                    Style::default()
                };
                // Show a trailing cursor only when actively editing the URL.
                let text = if app.edit_field == EditField::Urls
                    && i == app.edit_url_cursor
                    && app.edit_url_editing
                {
                    format!("{u}_")
                } else {
                    u.clone()
                };
                ListItem::new(text).style(style)
            })
            .collect()
    };

    let url_border_style = if app.edit_field == EditField::Urls {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    };
    let url_list = List::new(url_items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(if app.edit_url_editing {
                "URLs  [Enter/Esc] done editing"
            } else {
                "URLs  [Enter] edit  [a] add  [d] delete"
            })
            .border_style(url_border_style),
    );
    f.render_widget(url_list, chunks[3]);

    // Status
    let status = Paragraph::new(
        "Tab/Shift+Tab switch field  Ctrl+S save  Ctrl+G generate password  Esc discard",
    )
    .style(Style::default().add_modifier(Modifier::DIM));
    f.render_widget(status, chunks[4]);
}

// ── Inline modal ──────────────────────────────────────────────────────────────

/// Draw a centred confirmation modal over whatever is currently on screen.
fn draw_modal(f: &mut Frame, title: &str, body: &str) {
    let area = centered_rect(60, 5, f.area());
    f.render_widget(Clear, area);
    let popup = Paragraph::new(body).wrap(Wrap { trim: true }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(title)
            .border_style(Style::default().add_modifier(Modifier::BOLD)),
    );
    f.render_widget(popup, area);
}

/// Return a centred rect of `percent_x` width and `height` rows within `r`.
fn centered_rect(percent_x: u16, height: u16, r: Rect) -> Rect {
    let w = r.width * percent_x / 100;
    let x = r.x + (r.width.saturating_sub(w)) / 2;
    let y = r.y + (r.height.saturating_sub(height)) / 2;
    Rect::new(x, y, w, height.min(r.height))
}
