//! The part of a terminal that needs no window: alacritty_terminal does the VT
//! emulation, this module feeds it bytes from a PTY, serial port, Telnet or
//! built-in SSH connection, answers what programs ask of a terminal, fills in
//! logins and writes the session log. What it shows is drawn elsewhere.

use std::io::{ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use web_time::{Duration, Instant};

use alacritty_terminal::event::{Event as TermEvent, EventListener, WindowSize};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::term::{Config as TermConfig, Term, TermMode};
use alacritty_terminal::vte::ansi::{ClearMode, Handler, NamedColor, Processor, Rgb};
use anyhow::{Context as _, Result};
#[cfg(not(lite))]
use portable_pty::{CommandBuilder, PtySize, native_pty_system};

use crate::config::{FlowControl, Parity, SerialSettings};
use crate::launch::{self, Autofill};
use crate::{sessionlog, telnet};

#[derive(Clone, Copy)]
pub struct TermSize {
    pub cols: usize,
    pub lines: usize,
}

/// A new session's size, until whoever shows it says otherwise.
const START_SIZE: TermSize = TermSize {
    cols: 80,
    lines: 24,
};

impl Dimensions for TermSize {
    fn total_lines(&self) -> usize {
        self.lines
    }
    fn screen_lines(&self) -> usize {
        self.lines
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

type Writer = Arc<Mutex<Box<dyn Write + Send>>>;

fn write_all(writer: &Writer, bytes: &[u8]) {
    if let Ok(mut w) = writer.lock() {
        let _ = w.write_all(bytes);
        let _ = w.flush();
    }
}

/// Whoever shows a terminal: the app's window, or the hub for the devices
/// attached to a session. Called from the thread or task that reads the
/// connection, while the terminal is in use, so it must not call back into it.
pub trait Screen: Send + Sync {
    /// There is something new to draw, or the session has ended.
    fn changed(&self);
    /// A program in the terminal put this text on the clipboard.
    fn copy(&self, text: String);
}

/// State shared with the reader thread and the terminal's event listener.
#[derive(Default)]
struct Shared {
    title: Mutex<Option<String>>,
    exited: AtomicBool,
    dark: AtomicBool,
    window_size: Mutex<Option<WindowSize>>,
    /// Cleared on the first keystroke: after that a "Password:" prompt is
    /// the user's business, not something to answer with the saved password.
    autofill_armed: AtomicBool,
    /// Per-session text and background colours overriding the theme.
    colors: Mutex<(Option<Rgb>, Option<Rgb>)>,
    /// Output is copied here while the session is being logged.
    log: Mutex<Option<sessionlog::Logger>>,
}

impl Shared {
    /// The session's colour for the foreground, background or cursor slot.
    fn color_override(&self, index: usize) -> Option<Rgb> {
        let (fg, bg) = *self.colors.lock().unwrap();
        match index {
            i if i == NamedColor::Foreground as usize || i == NamedColor::Cursor as usize => fg,
            i if i == NamedColor::Background as usize => bg,
            _ => None,
        }
    }
}

/// Answers what programs ask of the terminal, such as its size or colours.
#[derive(Clone)]
pub struct Listener {
    writer: Writer,
    shared: Arc<Shared>,
    screen: Arc<dyn Screen>,
}

impl EventListener for Listener {
    fn send_event(&self, event: TermEvent) {
        match event {
            TermEvent::PtyWrite(text) => write_all(&self.writer, text.as_bytes()),
            TermEvent::Title(t) => *self.shared.title.lock().unwrap() = Some(t),
            TermEvent::ResetTitle => *self.shared.title.lock().unwrap() = None,
            TermEvent::ClipboardStore(_, text) => self.screen.copy(text),
            TermEvent::ColorRequest(index, reply) => {
                let rgb = self.shared.color_override(index).unwrap_or_else(|| {
                    palette_rgb(index, self.shared.dark.load(Ordering::Relaxed))
                });
                write_all(&self.writer, reply(rgb).as_bytes());
            }
            TermEvent::TextAreaSizeRequest(reply) => {
                if let Some(ws) = *self.shared.window_size.lock().unwrap() {
                    write_all(&self.writer, reply(ws).as_bytes());
                }
            }
            _ => {}
        }
    }
}

/// The process or device behind a terminal.
trait Backend: Send {
    fn resize(&mut self, cols: u16, rows: u16);
    /// True once the child has exited. Needed on Windows, where the ConPTY
    /// reader does not always see EOF when the child goes away.
    fn exited(&mut self) -> bool;
    fn kill(&mut self);
}

#[cfg(not(lite))]
struct PtyBackend {
    master: Box<dyn portable_pty::MasterPty + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
}

#[cfg(not(lite))]
impl Backend for PtyBackend {
    fn resize(&mut self, cols: u16, rows: u16) {
        let _ = self.master.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        });
    }
    fn exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }
    fn kill(&mut self) {
        let _ = self.child.kill();
    }
}

struct SerialBackend {
    stop: Arc<AtomicBool>,
}

impl Backend for SerialBackend {
    fn resize(&mut self, _cols: u16, _rows: u16) {}
    fn exited(&mut self) -> bool {
        false
    }
    fn kill(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The built-in Telnet connection as seen from the terminal: filled in by
/// the reader thread once connected. Input typed before that is queued.
struct TelnetLink {
    writer: Option<telnet::Writer>,
    control: Option<telnet::Control>,
    queued: Vec<u8>,
    size: (u16, u16),
    closed: bool,
}

enum TelnetPhase {
    /// Next read prints "Connecting…".
    Announce,
    /// Next read connects.
    Connect,
    Connected(telnet::Reader),
    /// The error to show, then end of stream.
    Failed(Option<Vec<u8>>),
}

/// Connects on the reader thread, then reads from the connection.
struct TelnetConnect {
    host: String,
    port: u16,
    gateway: Option<launch::Gateway>,
    link: Arc<Mutex<TelnetLink>>,
    phase: TelnetPhase,
}

impl TelnetConnect {
    fn emit(out: &mut [u8], msg: &[u8]) -> usize {
        let n = out.len().min(msg.len());
        out[..n].copy_from_slice(&msg[..n]);
        n
    }
}

impl Read for TelnetConnect {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match &mut self.phase {
                TelnetPhase::Connected(r) => return r.read(out),
                TelnetPhase::Failed(msg) => {
                    return Ok(msg.take().map(|m| Self::emit(out, &m)).unwrap_or(0));
                }
                TelnetPhase::Announce => {
                    self.phase = TelnetPhase::Connect;
                    let through = match &self.gateway {
                        Some(g) => format!(" through {}", g.name),
                        None => String::new(),
                    };
                    let msg = format!("Connecting to {}:{}{through}…\r\n", self.host, self.port);
                    return Ok(Self::emit(out, msg.as_bytes()));
                }
                TelnetPhase::Connect => {
                    let (cols, rows) = self.link.lock().unwrap().size;
                    let connected = match &self.gateway {
                        Some(g) => telnet::connect_program(g.command(), cols, rows),
                        None => telnet::connect(&self.host, self.port, cols, rows),
                    };
                    self.phase = match connected {
                        Ok((reader, mut writer, control)) => {
                            let mut link = self.link.lock().unwrap();
                            if link.closed {
                                // The tab was closed while connecting.
                                control.close();
                                TelnetPhase::Failed(None)
                            } else {
                                let _ = writer.write_all(&std::mem::take(&mut link.queued));
                                link.writer = Some(writer);
                                link.control = Some(control);
                                TelnetPhase::Connected(reader)
                            }
                        }
                        Err(e) => {
                            let msg = format!(
                                "\x1b[31mCannot connect to {}:{}: {e}\x1b[0m\r\n",
                                self.host, self.port
                            );
                            TelnetPhase::Failed(Some(msg.into_bytes()))
                        }
                    };
                }
            }
        }
    }
}

struct TelnetWrite {
    link: Arc<Mutex<TelnetLink>>,
}

impl Write for TelnetWrite {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut link = self.link.lock().unwrap();
        match link.writer.as_mut() {
            Some(w) => w.write(buf),
            None => {
                link.queued.extend_from_slice(buf);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.link.lock().unwrap().writer.as_mut() {
            Some(w) => w.flush(),
            None => Ok(()),
        }
    }
}

struct TelnetBackend {
    link: Arc<Mutex<TelnetLink>>,
}

impl Backend for TelnetBackend {
    fn resize(&mut self, cols: u16, rows: u16) {
        let mut link = self.link.lock().unwrap();
        link.size = (cols, rows);
        if let Some(c) = link.control.as_ref() {
            c.resize(cols, rows);
        }
    }
    fn exited(&mut self) -> bool {
        false
    }
    fn kill(&mut self) {
        let mut link = self.link.lock().unwrap();
        link.closed = true;
        if let Some(c) = link.control.as_ref() {
            c.close();
        }
    }
}

/// Serial reads time out so the thread can notice it was asked to stop.
#[cfg(not(lite))]
struct SerialReader {
    port: Box<dyn serialport::SerialPort>,
    stop: Arc<AtomicBool>,
}

#[cfg(not(lite))]
impl Read for SerialReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(0);
            }
            match self.port.read(buf) {
                Err(e) if e.kind() == ErrorKind::TimedOut => continue,
                r => return r,
            }
        }
    }
}

/// Takes a session's output and puts it on the screen (and in the log, and
/// past the autofill), from whichever thread or task reads the connection.
pub struct Feeder {
    parser: Processor,
    term: Arc<Mutex<Term<Listener>>>,
    writer: Writer,
    shared: Arc<Shared>,
    screen: Arc<dyn Screen>,
    autofill: AutofillState,
}

impl Feeder {
    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut *self.term.lock().unwrap(), bytes);
        if let Some(log) = self.shared.log.lock().unwrap().as_mut() {
            log.write(bytes);
        }
        self.autofill
            .feed(bytes, &self.writer, &self.shared.autofill_armed);
        self.screen.changed();
    }

    /// Show a line of status text (connecting, errors) in the terminal.
    pub fn message(&mut self, text: &str) {
        self.feed(format!("{}\r\n", text.replace('\n', "\r\n")).as_bytes());
    }

    /// The connection has ended: the tab shows it as stopped.
    pub fn finish(&self) {
        self.shared.exited.store(true, Ordering::Relaxed);
        self.screen.changed();
    }
}

/// What the terminal asks of a connection driven from outside.
pub enum Remote {
    Data(Vec<u8>),
    Resize(u16, u16),
    Close,
}

struct RemoteWriter(futures::channel::mpsc::UnboundedSender<Remote>);

impl Write for RemoteWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .unbounded_send(Remote::Data(buf.to_vec()))
            .map_err(|_| std::io::Error::from(ErrorKind::BrokenPipe))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct RemoteBackend(futures::channel::mpsc::UnboundedSender<Remote>);

impl Backend for RemoteBackend {
    fn resize(&mut self, cols: u16, rows: u16) {
        let _ = self.0.unbounded_send(Remote::Resize(cols, rows));
    }
    fn exited(&mut self) -> bool {
        false
    }
    fn kill(&mut self) {
        let _ = self.0.unbounded_send(Remote::Close);
    }
}

/// Watches output for login and password prompts and answers each once.
struct AutofillState {
    user: Option<String>,
    password: Option<String>,
    host: Option<String>,
    tail: String,
}

impl AutofillState {
    fn feed(&mut self, bytes: &[u8], writer: &Writer, armed: &AtomicBool) {
        if !armed.load(Ordering::Relaxed) {
            self.user = None;
            self.password = None;
        }
        if self.user.is_none() && self.password.is_none() {
            return;
        }
        self.tail.push_str(&String::from_utf8_lossy(bytes));
        if self.tail.len() > 512 {
            let cut = self.tail.len() - 256;
            let cut = (cut..self.tail.len())
                .find(|&i| self.tail.is_char_boundary(i))
                .unwrap_or(0);
            self.tail.drain(..cut);
        }
        let prompt = self.tail.trim_end().to_ascii_lowercase();
        if prompt.ends_with("login:") || prompt.ends_with("username:") {
            if let Some(user) = self.user.take() {
                write_all(writer, format!("{user}\r").as_bytes());
                self.tail.clear();
            }
        } else if prompt.ends_with("assword:")
            && self
                .host
                .as_deref()
                .is_none_or(|h| launch::prompt_is_for(&prompt, h))
            && let Some(pw) = self.password.take()
        {
            write_all(writer, format!("{pw}\r").as_bytes());
            self.tail.clear();
        }
    }
}

/// A session's connection and the terminal it fills. Ends the connection when
/// dropped.
pub struct Engine {
    pub term: Arc<Mutex<Term<Listener>>>,
    writer: Writer,
    shared: Arc<Shared>,
    backend: Box<dyn Backend>,
    size: TermSize,
    /// Text queued to be typed after a delay (startup commands).
    scheduled: Vec<(Instant, String)>,
}

impl Engine {
    #[cfg(not(lite))]
    pub fn spawn_pty(
        screen: Arc<dyn Screen>,
        program: &str,
        args: &[String],
        env: &[(String, String)],
        autofill: Autofill,
        scrollback: usize,
    ) -> Result<Self> {
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: START_SIZE.lines as u16,
                cols: START_SIZE.cols as u16,
                pixel_width: 0,
                pixel_height: 0,
            })
            .context("opening a pseudo-terminal")?;
        let mut cmd = CommandBuilder::new(program);
        cmd.args(args);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        for (k, v) in env {
            cmd.env(k, v);
        }
        if let Some(home) = dirs::home_dir() {
            cmd.cwd(home);
        }
        let child = pair.slave.spawn_command(cmd).map_err(|e| {
            // portable-pty lists the whole PATH when the program is missing.
            if e.to_string().contains("No viable candidates") {
                anyhow::anyhow!("{program} was not found (not installed, or not on PATH)")
            } else {
                e.context(format!("starting {program}"))
            }
        })?;
        drop(pair.slave);
        let reader = pair.master.try_clone_reader()?;
        let writer = pair.master.take_writer()?;
        let backend = PtyBackend {
            master: pair.master,
            child,
        };
        Ok(Self::start(
            screen,
            reader,
            writer,
            Box::new(backend),
            autofill,
            scrollback,
        ))
    }

    #[cfg(not(lite))]
    pub fn open_serial(
        screen: Arc<dyn Screen>,
        device: &str,
        s: &SerialSettings,
        scrollback: usize,
    ) -> Result<Self> {
        use serialport::{DataBits, FlowControl as F, Parity as P, StopBits};
        let port = serialport::new(device, s.baud)
            .data_bits(match s.data_bits {
                5 => DataBits::Five,
                6 => DataBits::Six,
                7 => DataBits::Seven,
                _ => DataBits::Eight,
            })
            .parity(match s.parity {
                Parity::None => P::None,
                Parity::Odd => P::Odd,
                Parity::Even => P::Even,
            })
            .stop_bits(if s.stop_bits == 2 {
                StopBits::Two
            } else {
                StopBits::One
            })
            .flow_control(match s.flow_control {
                FlowControl::None => F::None,
                FlowControl::Software => F::Software,
                FlowControl::Hardware => F::Hardware,
            })
            .timeout(Duration::from_millis(200))
            .open()
            .with_context(|| format!("opening {device}"))?;
        let writer = port.try_clone().context("cloning serial port handle")?;
        let stop = Arc::new(AtomicBool::new(false));
        let reader = SerialReader {
            port,
            stop: stop.clone(),
        };
        let backend = SerialBackend { stop };
        Ok(Self::start(
            screen,
            Box::new(reader),
            writer,
            Box::new(backend),
            Autofill::default(),
            scrollback,
        ))
    }

    /// A Telnet session using the built-in client. Connecting happens on the
    /// reader thread, so the window stays responsive and a failure shows in
    /// the tab.
    pub fn open_telnet(
        screen: Arc<dyn Screen>,
        host: &str,
        port: u16,
        gateway: Option<launch::Gateway>,
        autofill: Autofill,
        scrollback: usize,
    ) -> Self {
        let link = Arc::new(Mutex::new(TelnetLink {
            writer: None,
            control: None,
            queued: Vec::new(),
            size: (80, 24),
            closed: false,
        }));
        let reader = TelnetConnect {
            host: host.to_string(),
            port,
            gateway,
            link: link.clone(),
            phase: TelnetPhase::Announce,
        };
        let writer = TelnetWrite { link: link.clone() };
        Self::start(
            screen,
            Box::new(reader),
            Box::new(writer),
            Box::new(TelnetBackend { link }),
            autofill,
            scrollback,
        )
    }

    fn start(
        screen: Arc<dyn Screen>,
        mut reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        backend: Box<dyn Backend>,
        autofill: Autofill,
        scrollback: usize,
    ) -> Self {
        let (engine, mut feeder) = Self::new(screen, writer, backend, autofill, scrollback);
        thread::spawn(move || {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => feeder.feed(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            feeder.finish();
        });
        engine
    }

    /// A terminal whose connection is driven from outside, by the built-in SSH
    /// and Telnet tasks: they get typed input and size changes from the
    /// receiver, and give output to the [`Feeder`].
    pub fn remote(
        screen: Arc<dyn Screen>,
        autofill: Autofill,
        scrollback: usize,
    ) -> (
        Self,
        Feeder,
        futures::channel::mpsc::UnboundedReceiver<Remote>,
    ) {
        let (tx, rx) = futures::channel::mpsc::unbounded();
        let (engine, feeder) = Self::new(
            screen,
            Box::new(RemoteWriter(tx.clone())),
            Box::new(RemoteBackend(tx)),
            autofill,
            scrollback,
        );
        (engine, feeder, rx)
    }

    fn new(
        screen: Arc<dyn Screen>,
        writer: Box<dyn Write + Send>,
        backend: Box<dyn Backend>,
        autofill: Autofill,
        scrollback: usize,
    ) -> (Self, Feeder) {
        let writer: Writer = Arc::new(Mutex::new(writer));
        let shared = Arc::new(Shared::default());
        shared.autofill_armed.store(true, Ordering::Relaxed);
        let listener = Listener {
            writer: writer.clone(),
            shared: shared.clone(),
            screen: screen.clone(),
        };
        let config = TermConfig {
            scrolling_history: scrollback,
            ..Default::default()
        };
        let term = Arc::new(Mutex::new(Term::new(config, &START_SIZE, listener)));
        let feeder = Feeder {
            parser: Processor::new(),
            term: term.clone(),
            writer: writer.clone(),
            shared: shared.clone(),
            screen,
            autofill: AutofillState {
                user: autofill.user,
                password: autofill.password,
                host: autofill.host,
                tail: String::new(),
            },
        };
        let engine = Self {
            term,
            writer,
            shared,
            backend,
            size: START_SIZE,
            scheduled: Vec::new(),
        };
        (engine, feeder)
    }

    pub fn title(&self) -> Option<String> {
        self.shared.title.lock().unwrap().clone()
    }

    /// Exit as last observed, without polling the process.
    pub fn has_exited(&self) -> bool {
        self.shared.exited.load(Ordering::Relaxed)
    }

    /// Whether `text` is on the screen, also across a line break.
    pub fn shows(&self, text: &str) -> bool {
        use alacritty_terminal::index::{Column, Line, Point};
        let term = self.term.lock().unwrap();
        let start = Point::new(Line(0), Column(0));
        let end = Point::new(term.bottommost_line(), term.last_column());
        term.bounds_to_string(start, end).contains(text)
    }

    pub fn is_exited(&mut self) -> bool {
        if !self.shared.exited.load(Ordering::Relaxed) && self.backend.exited() {
            self.shared.exited.store(true, Ordering::Relaxed);
        }
        self.shared.exited.load(Ordering::Relaxed)
    }

    pub fn write(&self, bytes: &[u8]) {
        write_all(&self.writer, bytes);
    }

    pub fn schedule(&mut self, delay_ms: u64, text: String) {
        self.scheduled
            .push((Instant::now() + Duration::from_millis(delay_ms), text));
    }

    /// Type the scheduled text that is due. Returns how long until the next.
    pub fn send_due(&mut self) -> Option<Duration> {
        let now = Instant::now();
        let (due, later): (Vec<_>, Vec<_>) =
            self.scheduled.drain(..).partition(|(at, _)| *at <= now);
        self.scheduled = later;
        for (_, text) in due {
            self.write(text.as_bytes());
        }
        self.scheduled
            .iter()
            .map(|(at, _)| *at)
            .min()
            .map(|next| next - now)
    }

    /// The user has typed: login prompts are theirs to answer from now on.
    pub fn stop_autofill(&self) {
        self.shared.autofill_armed.store(false, Ordering::Relaxed);
    }

    pub fn size(&self) -> TermSize {
        self.size
    }

    /// Set the size in characters, and that of one character in pixels.
    pub fn resize(&mut self, cols: usize, lines: usize, cell_width: u16, cell_height: u16) {
        if cols != self.size.cols || lines != self.size.lines {
            self.size = TermSize { cols, lines };
            self.term.lock().unwrap().resize(self.size);
            self.backend.resize(cols as u16, lines as u16);
        }
        *self.shared.window_size.lock().unwrap() = Some(WindowSize {
            num_lines: lines as u16,
            num_cols: cols as u16,
            cell_width,
            cell_height,
        });
    }

    /// Whether the theme is dark, for programs that ask for its colours.
    pub fn set_dark(&self, dark: bool) {
        self.shared.dark.store(dark, Ordering::Relaxed);
    }

    /// The session's own colour for the foreground, background or cursor.
    pub fn color_override(&self, index: usize) -> Option<Rgb> {
        self.shared.color_override(index)
    }

    /// Paste text the way the program in the terminal wants it.
    pub fn paste(&self, text: &str) {
        let bracketed = self
            .term
            .lock()
            .unwrap()
            .mode()
            .contains(TermMode::BRACKETED_PASTE);
        let text = text.replace("\r\n", "\r").replace('\n', "\r");
        if bracketed {
            // Like xterm, drop ESC so the text cannot end paste mode early
            // (`ESC[201~`) and run the rest as typed commands.
            let text = text.replace('\x1b', "");
            self.write(format!("\x1b[200~{text}\x1b[201~").as_bytes());
        } else {
            self.write(text.as_bytes());
        }
    }

    /// Use these colours instead of the theme's foreground and background.
    pub fn set_colors(&mut self, fg: Option<[u8; 3]>, bg: Option<[u8; 3]>) {
        let rgb = |c: [u8; 3]| Rgb {
            r: c[0],
            g: c[1],
            b: c[2],
        };
        *self.shared.colors.lock().unwrap() = (fg.map(rgb), bg.map(rgb));
    }

    /// Start writing output to a new log file in `dir`; returns its path.
    pub fn start_log(&mut self, dir: &std::path::Path, name: &str) -> Result<std::path::PathBuf> {
        let logger = sessionlog::Logger::create(dir, name)?;
        let path = logger.path().to_path_buf();
        *self.shared.log.lock().unwrap() = Some(logger);
        Ok(path)
    }

    pub fn stop_log(&mut self) {
        self.shared.log.lock().unwrap().take();
    }

    /// The file being written, if logging.
    pub fn log_path(&self) -> Option<std::path::PathBuf> {
        self.shared
            .log
            .lock()
            .unwrap()
            .as_ref()
            .map(|l| l.path().to_path_buf())
    }

    pub fn selection_text(&self) -> Option<String> {
        self.term
            .lock()
            .unwrap()
            .selection_to_string()
            .filter(|s| !s.is_empty())
    }

    pub fn clear_scrollback(&self) {
        self.term.lock().unwrap().clear_screen(ClearMode::Saved);
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.backend.kill();
    }
}

/// Default palette (xterm-like), foreground/background follow the UI theme.
pub fn palette_rgb(index: usize, dark: bool) -> Rgb {
    const BASE: [(u8, u8, u8); 16] = [
        (0x1e, 0x1e, 0x1e),
        (0xcd, 0x31, 0x31),
        (0x0d, 0xbc, 0x79),
        (0xe5, 0xe5, 0x10),
        (0x24, 0x72, 0xc8),
        (0xbc, 0x3f, 0xbc),
        (0x11, 0xa8, 0xcd),
        (0xe5, 0xe5, 0xe5),
        (0x66, 0x66, 0x66),
        (0xf1, 0x4c, 0x4c),
        (0x23, 0xd1, 0x8b),
        (0xf5, 0xf5, 0x43),
        (0x3b, 0x8e, 0xea),
        (0xd6, 0x70, 0xd6),
        (0x29, 0xb8, 0xdb),
        (0xff, 0xff, 0xff),
    ];
    let rgb = |(r, g, b): (u8, u8, u8)| Rgb { r, g, b };
    let (fg, bg) = if dark {
        ((0xd4, 0xd4, 0xd4), (0x1e, 0x1e, 0x1e))
    } else {
        ((0x1e, 0x1e, 0x1e), (0xff, 0xff, 0xff))
    };
    match index {
        0..=15 => rgb(BASE[index]),
        16..=231 => {
            let i = index - 16;
            let level = |v: usize| if v == 0 { 0 } else { (55 + v * 40) as u8 };
            rgb((level(i / 36), level((i / 6) % 6), level(i % 6)))
        }
        232..=255 => {
            let v = (8 + (index - 232) * 10) as u8;
            rgb((v, v, v))
        }
        i if i == NamedColor::Foreground as usize || i == NamedColor::BrightForeground as usize => {
            rgb(fg)
        }
        i if i == NamedColor::Background as usize => rgb(bg),
        i if i == NamedColor::Cursor as usize => rgb(fg),
        i if i == NamedColor::DimForeground as usize => {
            let f = rgb(fg);
            Rgb {
                r: f.r / 3 * 2,
                g: f.g / 3 * 2,
                b: f.b / 3 * 2,
            }
        }
        // DimBlack..DimWhite
        i if (NamedColor::DimBlack as usize..=NamedColor::DimWhite as usize).contains(&i) => {
            let b = rgb(BASE[i - NamedColor::DimBlack as usize]);
            Rgb {
                r: b.r / 3 * 2,
                g: b.g / 3 * 2,
                b: b.b / 3 * 2,
            }
        }
        _ => rgb(fg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As on a hub: nothing draws the terminal, but it keeps its state and
    /// answers programs.
    #[test]
    fn works_without_a_window() {
        #[derive(Default)]
        struct Seen(Mutex<Vec<String>>, AtomicBool);
        impl Screen for Seen {
            fn changed(&self) {
                self.1.store(true, Ordering::Relaxed);
            }
            fn copy(&self, text: String) {
                self.0.lock().unwrap().push(text);
            }
        }
        let seen = Arc::new(Seen::default());
        let (mut engine, mut feeder, input) =
            Engine::remote(seen.clone(), Autofill::default(), 100);
        engine.resize(40, 10, 8, 16);
        feeder.feed(b"\x1b]0;router\x07ab\x1b[6n\x1b]52;c;aGk=\x07");
        assert_eq!(engine.title().as_deref(), Some("router"));
        assert!(engine.shows("ab") && !engine.shows("router"));
        assert_eq!(engine.term.lock().unwrap().grid().columns(), 40);
        assert_eq!(*seen.0.lock().unwrap(), ["hi"]);
        assert!(seen.1.load(Ordering::Relaxed));

        engine.schedule(0, "uptime\r".into());
        assert!(engine.send_due().is_none());
        assert!(!engine.is_exited());
        feeder.finish();
        assert!(engine.is_exited());

        // Dropping it closes the connection. Everything it was told, in order:
        drop((engine, feeder));
        let told: Vec<String> = futures::executor::block_on_stream(input)
            .map(|r| match r {
                Remote::Data(b) => String::from_utf8(b).unwrap(),
                Remote::Resize(c, l) => format!("{c}x{l}"),
                Remote::Close => "close".into(),
            })
            .collect();
        assert_eq!(told, ["40x10", "\x1b[1;3R", "uptime\r", "close"]);
    }

    #[test]
    fn autofill_answers_once() {
        let buf: Arc<Mutex<Vec<u8>>> = Arc::default();
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let writer: Writer = Arc::new(Mutex::new(Box::new(Sink(buf.clone()))));
        let mut a = AutofillState {
            user: Some("bob".into()),
            password: Some("pw".into()),
            host: None,
            tail: String::new(),
        };
        let armed = AtomicBool::new(true);
        a.feed(b"Welcome\r\nrouter login: ", &writer, &armed);
        a.feed(b"Pass", &writer, &armed);
        a.feed(b"word: ", &writer, &armed);
        a.feed(b"\r\nLogin incorrect\r\nlogin: ", &writer, &armed);
        a.feed(b"Password: ", &writer, &armed);
        assert_eq!(&*buf.lock().unwrap(), b"bob\rpw\r");

        // Once the user has typed, prompts are left alone.
        let mut a = AutofillState {
            user: None,
            password: Some("pw".into()),
            host: None,
            tail: String::new(),
        };
        armed.store(false, Ordering::Relaxed);
        a.feed(b"Password: ", &writer, &armed);
        assert_eq!(&*buf.lock().unwrap(), b"bob\rpw\r");
    }

    #[test]
    fn palette_cube() {
        assert_eq!(palette_rgb(16, true), Rgb { r: 0, g: 0, b: 0 });
        assert_eq!(
            palette_rgb(231, true),
            Rgb {
                r: 255,
                g: 255,
                b: 255
            }
        );
        assert_eq!(palette_rgb(232, true), Rgb { r: 8, g: 8, b: 8 });
    }
}
