//! The terminals: each one a task with the emulator in it, between its channel and the window
//! (docs/SSH.md sections 7.1, 7.3, 7.4 and 8.1).
//!
//! A terminal outlives its connection. What is on it can be read, searched, copied and saved after the
//! connection was lost, and the next connection gives it a new shell.
//!
//! The server's output is fed in short steps, and between two of them the commands of the user come
//! first: that is what keeps Ctrl+C quick under `yes`.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Seek, Write};
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, Instant as Clock};

use asya_connect_ssh_wire::{
    ChannelRefused, Exit, FileFailure, MAX_TERMINALS, NoteCode, SshEvent, TerminalId,
    TerminalOptions,
};
use asya_connect_terminal::limits::MAX_SCROLLBACK_CELLS;
use asya_connect_terminal::wire::{GridSize, TerminalCommand, TerminalSize};
use asya_connect_terminal::{
    DEFAULT_SEARCH_BUDGET, Outbox, Terminal, TerminalConfig, TextChanged, TextPosition,
};
use russh::Pty;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, spawn_blocking, yield_now};
use tokio::time::{Instant, sleep_until, timeout};
use zeroize::Zeroizing;

use crate::Out;
use crate::channels::{CHANNEL_TIME, Line, Opener, Pumped, Shell, ShellEnd};
use crate::counted::Meter;
use crate::now::poll_once;

/// Commands that wait for one terminal.
const COMMANDS: usize = 256;

/// How long one step of feeding may take.
const STEP: Duration = Duration::from_millis(5);

/// Between two frames.
const FRAME: Duration = Duration::from_millis(8);

/// Between two changes of the window's size that the server is told (RFC 4254 section 6.7).
const WINDOW_CHANGE: Duration = Duration::from_millis(50);

/// What is taken from the channel at once.
const INPUT: usize = 64 * 1024;

/// What the user typed and pasted may wait for the server. A program that reads nothing while this much
/// is pasted into it is given up: dropping a part of a paste could make another command of it.
const MAX_OUTGOING: usize = 32 * 1024 * 1024;

/// Above this much, answers to the server's own questions are dropped. A server that asks and does not
/// read gets none.
const MAX_REPLIES: usize = 1024 * 1024;

/// How long the end of a connection waits for its terminals.
const SETTLE: Duration = Duration::from_millis(500);

/// A piece of a text that is saved.
const SAVED_PIECE: usize = 256 * 1024;

/// How often saving begins anew when the text changed under it.
const SAVE_TRIES: u8 = 3;

/// What a terminal is told.
enum Do {
    Command(TerminalCommand),
    Save(File),
    Close,
}

/// All terminals of a session.
pub(crate) struct Terminals {
    open: HashMap<TerminalId, mpsc::Sender<Do>>,
    common: Common,
}

/// What all terminals share.
#[derive(Clone)]
struct Common {
    out: Out,
    opener: Opener,
    /// How many there are: they share [`MAX_SCROLLBACK_CELLS`].
    count: Arc<watch::Sender<usize>>,
    /// How many of them have a shell.
    shells: Arc<watch::Sender<usize>>,
    /// Changing the width takes three times the memory, so one at a time does it.
    widths: Arc<Semaphore>,
}

impl Terminals {
    pub(crate) fn new(out: Out, opener: Opener) -> Self {
        Self {
            open: HashMap::new(),
            common: Common {
                out,
                opener,
                count: Arc::new(watch::Sender::new(0)),
                shells: Arc::new(watch::Sender::new(0)),
                widths: Arc::new(Semaphore::new(1)),
            },
        }
    }

    async fn say(&self, event: SshEvent) {
        // If nobody listens, the session is at its end.
        let _ = self.common.out.send(event).await;
    }

    pub(crate) async fn open(&mut self, id: TerminalId, options: TerminalOptions) {
        self.open.retain(|_, terminal| !terminal.is_closed());
        let line = self.common.opener.line();
        let why = if self.open.contains_key(&id) {
            Some(ChannelRefused::Other)
        } else if self.open.len() >= usize::from(MAX_TERMINALS) {
            Some(ChannelRefused::Shortage)
        } else if line.is_none() {
            Some(ChannelRefused::NoConnection)
        } else {
            None
        };
        if let Some(why) = why {
            self.say(SshEvent::TerminalFailed { terminal: id, why })
                .await;
            return;
        }
        let (commands, orders) = mpsc::channel(COMMANDS);
        self.open.insert(id, commands);
        let seat = Seat::take(&self.common.count);
        tokio::spawn(Screen::new(id, options, self.common.clone(), seat).run(orders));
    }

    /// A command for a terminal. For one that is not there any more it is dropped: the main process can
    /// send it before it heard of the end.
    pub(crate) async fn command(&self, id: TerminalId, command: TerminalCommand) {
        if let Some(terminal) = self.open.get(&id) {
            let _ = terminal.send(Do::Command(command)).await;
        }
    }

    pub(crate) async fn save(&self, id: TerminalId, file: File) {
        let taken = match self.open.get(&id) {
            Some(terminal) => terminal.send(Do::Save(file)).await.is_ok(),
            None => false,
        };
        if !taken {
            self.say(SshEvent::OutputSaved {
                terminal: id,
                result: Err(FileFailure::Lost),
            })
            .await;
        }
    }

    /// After a connection ended: waits until the terminals have taken what it left, so that a program that
    /// ended just before is told of before the connection is.
    pub(crate) async fn settle(&self) {
        let mut shells = self.common.shells.subscribe();
        let _ = timeout(SETTLE, shells.wait_for(|shells| *shells == 0)).await;
    }

    pub(crate) async fn close(&mut self, id: TerminalId) {
        if let Some(terminal) = self.open.remove(&id) {
            let _ = terminal.send(Do::Close).await;
        }
    }
}

/// One of a number, as long as it is there: of the terminals that share the scrollback, or of the
/// shells.
struct Seat {
    count: Arc<watch::Sender<usize>>,
    seen: watch::Receiver<usize>,
}

impl Seat {
    fn take(count: &Arc<watch::Sender<usize>>) -> Self {
        count.send_modify(|count| *count += 1);
        Self {
            count: Arc::clone(count),
            seen: count.subscribe(),
        }
    }

    /// How many cells this one may have now.
    fn cells(&mut self) -> usize {
        share(*self.seen.borrow_and_update())
    }

    async fn changed(&mut self) {
        if self.seen.changed().await.is_err() {
            // Cannot be while this one holds the sender.
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.count
            .send_modify(|count| *count = count.saturating_sub(1));
    }
}

/// The cells of each of `count` terminals. Together they stay under the limit.
fn share(count: usize) -> usize {
    MAX_SCROLLBACK_CELLS / count.max(1)
}

/// A shell that runs.
struct Live {
    output: ReadHalf<Pumped>,
    input: WriteHalf<Pumped>,
    requests: Arc<russh::ChannelWriteHalf<russh::client::Msg>>,
    end: ShellEnd,
    meter: Meter,
    _counted: Seat,
}

/// What is waiting for the server.
#[derive(Default)]
struct Outgoing {
    pieces: VecDeque<Zeroizing<Vec<u8>>>,
    /// Of the first piece.
    sent: usize,
    bytes: usize,
}

impl Outgoing {
    fn push(&mut self, piece: Vec<u8>) {
        if !piece.is_empty() {
            self.bytes += piece.len();
            self.pieces.push_back(Zeroizing::new(piece));
        }
    }

    fn next(&self) -> Option<&[u8]> {
        self.pieces.front()?.get(self.sent..)
    }

    fn went(&mut self, bytes: usize) {
        self.sent += bytes;
        self.bytes = self.bytes.saturating_sub(bytes);
        if self
            .pieces
            .front()
            .is_some_and(|piece| self.sent >= piece.len())
        {
            self.pieces.pop_front();
            self.sent = 0;
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// The server's bytes that are not fed yet.
struct Input {
    bytes: Vec<u8>,
    start: usize,
    end: usize,
}

impl Input {
    fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    fn rest(&self) -> &[u8] {
        self.bytes.get(self.start..self.end).unwrap_or_default()
    }
}

/// A text on its way into a file.
struct Saving {
    position: TextPosition,
    written: u64,
    tries: u8,
    /// A piece is being written; then the file is there.
    writing: JoinHandle<(File, Vec<u8>, io::Result<()>)>,
}

/// What woke a terminal.
enum Woke {
    Order(Option<Do>),
    Line(Option<Option<Line>>),
    Opened(Result<Shell, ChannelRefused>),
    Width(OwnedSemaphorePermit),
    Count,
    Output(io::Result<usize>),
    Sent(io::Result<usize>),
    Written(File, Vec<u8>, io::Result<()>),
    Time,
}

/// One terminal.
struct Screen {
    id: TerminalId,
    options: TerminalOptions,
    common: Common,
    seat: Seat,
    terminal: Terminal,
    live: Option<Live>,
    opening: Option<(oneshot::Receiver<Result<Shell, ChannelRefused>>, Meter)>,
    /// The first shell is not there yet.
    is_new: bool,
    /// Its end was said and no new shell came since.
    said_closed: bool,
    lost_at: Option<Instant>,
    input: Input,
    outgoing: Outgoing,
    /// The size of now, and when the server was last told one.
    size: TerminalSize,
    told: TerminalSize,
    told_at: Option<Instant>,
    /// Changes of the size that wait until another terminal has changed its own.
    held: VecDeque<TerminalCommand>,
    width: Option<OwnedSemaphorePermit>,
    saving: Option<Saving>,
    dirty: bool,
    next_frame: Instant,
}

/// Whether the terminal goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    On,
    Over,
}

impl Screen {
    fn new(id: TerminalId, options: TerminalOptions, common: Common, mut seat: Seat) -> Self {
        let mut terminal = Terminal::new(TerminalConfig {
            size: options.size,
            scrollback_lines: options.scrollback_lines,
            palette: options.palette,
            search_budget: DEFAULT_SEARCH_BUDGET,
        });
        terminal.set_cell_limit(seat.cells());
        Self {
            id,
            size: options.size,
            told: options.size,
            options,
            common,
            seat,
            terminal,
            live: None,
            opening: None,
            is_new: true,
            said_closed: false,
            lost_at: None,
            input: Input {
                bytes: vec![0; INPUT],
                start: 0,
                end: 0,
            },
            outgoing: Outgoing::default(),
            told_at: None,
            held: VecDeque::new(),
            width: None,
            saving: None,
            dirty: true,
            next_frame: Instant::now(),
        }
    }

    /// [`Next::Over`] if nobody listens any more. The future does not hold the screen, which is not to
    /// be shared between threads.
    fn say(&self, event: SshEvent) -> impl Future<Output = Next> + Send + use<> {
        let out = self.common.out.clone();
        async move {
            match out.send(event).await {
                Ok(()) => Next::On,
                Err(_) => Next::Over,
            }
        }
    }

    async fn run(mut self, mut orders: mpsc::Receiver<Do>) {
        let Some(line) = self.common.opener.seen() else {
            // It went between the command and this task.
            self.say(SshEvent::TerminalFailed {
                terminal: self.id,
                why: ChannelRefused::NoConnection,
            })
            .await;
            return;
        };
        self.start(line);
        loop {
            if self.work().await == Next::Over {
                break;
            }
            let woke = self.wait(&mut orders).await;
            if self.take(woke).await == Next::Over {
                break;
            }
        }
        if self.saving.is_some() {
            self.say(SshEvent::OutputSaved {
                terminal: self.id,
                result: Err(FileFailure::Lost),
            })
            .await;
        }
    }

    /// Opens a shell on `line`, in a task of its own, as the terminal goes on meanwhile.
    fn start(&mut self, line: Line) {
        let (done, opened) = oneshot::channel();
        let meter = line.meter.clone();
        self.told = self.size;
        self.told_at = None;
        tokio::spawn(shell(
            line,
            self.options.clone(),
            self.size,
            self.common.out.clone(),
            done,
        ));
        self.opening = Some((opened, meter));
    }

    /// Whether there is something to do without waiting for anybody.
    fn is_busy(&self) -> bool {
        if self.saving.is_some() {
            return self.terminal.is_resizing();
        }
        !self.input.is_empty() || self.terminal.output_pending()
    }

    /// What can be done now: one step of feeding, answers, a frame, the window's size.
    async fn work(&mut self) -> Next {
        if self.is_busy() {
            // While the text is saved nothing may move in it but the lines of a new width, which end
            // that try anyway.
            let bytes: &[u8] = if self.saving.is_some() {
                &[]
            } else {
                self.input.rest()
            };
            let taken = self.terminal.feed(bytes, Clock::now() + STEP);
            self.input.start += taken;
            self.dirty = true;
            let replies = self.terminal.take_replies();
            if self.live.is_some() && self.outgoing.bytes < MAX_REPLIES {
                self.outgoing.push(replies);
            }
        }
        if !self.terminal.is_resizing() {
            // The next terminal may.
            self.width = None;
        }
        if self
            .terminal
            .sync_deadline()
            .is_some_and(|until| Clock::now() >= until)
        {
            self.terminal.expire_sync(Clock::now());
            self.dirty = true;
        }
        if self.dirty && Instant::now() >= self.next_frame && self.frame().await == Next::Over {
            return Next::Over;
        }
        self.tell_size();
        Next::On
    }

    /// Sends a frame, if the terminal has one.
    async fn frame(&mut self) -> Next {
        self.dirty = false;
        self.next_frame = Instant::now() + FRAME;
        let mut outputs = Vec::new();
        self.terminal.take_frame(&mut outputs);
        for output in outputs {
            let said = SshEvent::Terminal {
                terminal: self.id,
                output,
            };
            if self.say(said).await == Next::Over {
                return Next::Over;
            }
        }
        Next::On
    }

    /// Tells the server the newest size, if it is time to.
    fn tell_size(&mut self) {
        if self.told == self.size
            || self
                .told_at
                .is_some_and(|at| Instant::now() < at + WINDOW_CHANGE)
        {
            return;
        }
        let Some(live) = &self.live else {
            return;
        };
        self.told_at = Some(Instant::now());
        let (columns, rows, width, height) = measures(self.size);
        let telling = live.requests.window_change(columns, rows, width, height);
        // Not waited for: if russh takes nothing now, the next try is after the pause.
        if poll_once(pin!(telling)).is_some() {
            self.told = self.size;
        }
    }

    /// When something is due though nobody says so.
    fn due(&self) -> Option<Instant> {
        let frame = self.dirty.then_some(self.next_frame);
        let size = (self.told != self.size && self.live.is_some())
            .then(|| self.told_at.map(|at| at + WINDOW_CHANGE))
            .flatten();
        let sync = self.terminal.sync_deadline().map(|until| {
            // Two clocks that go alike; the terminal has the system's own.
            Instant::now() + until.saturating_duration_since(Clock::now())
        });
        [frame, size, sync].into_iter().flatten().min()
    }

    async fn wait(&mut self, orders: &mut mpsc::Receiver<Do>) -> Woke {
        let busy = self.is_busy();
        let due = self.due();
        let wants_width = !self.held.is_empty() && self.width.is_none();
        let (output, input) = match &mut self.live {
            Some(live) => (Some(&mut live.output), Some(&mut live.input)),
            None => (None, None),
        };
        // The end of the stream is taken only after all that came before it.
        let reads = self.input.is_empty() && self.saving.is_none();
        let buffer = self.input.bytes.as_mut_slice();
        tokio::select! {
            // The user first.
            biased;
            order = orders.recv() => Woke::Order(order),
            line = self.common.opener.changed() => Woke::Line(line),
            opened = opened(&mut self.opening) => Woke::Opened(opened),
            Ok(permit) = Arc::clone(&self.common.widths).acquire_owned(), if wants_width => {
                Woke::Width(permit)
            }
            () = self.seat.changed() => Woke::Count,
            (file, piece, result) = written(&mut self.saving) => {
                Woke::Written(file, piece, result)
            }
            sent = write(input, self.outgoing.next()) => Woke::Sent(sent),
            () = at(due) => Woke::Time,
            read = read(output, buffer), if reads => Woke::Output(read),
            () = yield_now(), if busy => Woke::Time,
        }
    }

    async fn take(&mut self, woke: Woke) -> Next {
        match woke {
            Woke::Order(Some(Do::Command(command))) => self.command(command).await,
            Woke::Order(Some(Do::Save(file))) => self.save(file).await,
            Woke::Order(Some(Do::Close)) => {
                if !self.said_closed {
                    self.say(SshEvent::TerminalClosed {
                        terminal: self.id,
                        exit: Exit::Unknown,
                    })
                    .await;
                }
                Next::Over
            }
            Woke::Order(None) | Woke::Line(None) => Next::Over,
            Woke::Line(Some(line)) => {
                // A shell of the connection before: its last output was for a screen that is going.
                if line.is_some() && self.live.take().is_some() {
                    self.input.start = self.input.end;
                }
                match line {
                    Some(line) => {
                        self.outgoing.clear();
                        self.start(line);
                    }
                    None => {
                        self.lost_at.get_or_insert_with(Instant::now);
                    }
                }
                Next::On
            }
            Woke::Opened(Ok(shell)) => self.opened(shell).await,
            Woke::Opened(Err(why)) => {
                self.opening = None;
                let said = self
                    .say(SshEvent::TerminalFailed {
                        terminal: self.id,
                        why,
                    })
                    .await;
                // One that never was is gone. One that was keeps what is on it.
                if self.is_new { Next::Over } else { said }
            }
            Woke::Width(permit) => {
                self.width = Some(permit);
                while let Some(resize) = self.held.pop_front() {
                    self.handle(resize).await;
                }
                Next::On
            }
            Woke::Count => {
                let cells = self.seat.cells();
                self.terminal.set_cell_limit(cells);
                self.dirty = true;
                Next::On
            }
            Woke::Output(Ok(read)) if read > 0 => {
                self.input.start = 0;
                self.input.end = read;
                Next::On
            }
            Woke::Output(_) => self.ended().await,
            Woke::Sent(Ok(bytes)) => {
                self.outgoing.went(bytes);
                Next::On
            }
            // The channel is over, which its output says too, after what is still to be read.
            Woke::Sent(Err(_)) => {
                self.outgoing.clear();
                Next::On
            }
            Woke::Written(file, piece, result) => self.saved(file, piece, result).await,
            Woke::Time => Next::On,
        }
    }

    async fn opened(&mut self, shell: Shell) -> Next {
        let Some((_, meter)) = self.opening.take() else {
            return Next::On;
        };
        if !self.is_new {
            self.terminal
                .restart(&line_between(self.lost_at.map(|at| at.elapsed())));
            self.dirty = true;
        }
        let (output, input) = split(shell.bytes);
        self.live = Some(Live {
            output,
            input,
            requests: shell.requests,
            end: shell.end,
            meter,
            _counted: Seat::take(&self.common.shells),
        });
        self.is_new = false;
        self.said_closed = false;
        self.lost_at = None;
        self.say(SshEvent::TerminalOpened { terminal: self.id })
            .await
    }

    /// The channel gave its last byte, and it is fed.
    async fn ended(&mut self) -> Next {
        let Some(live) = self.live.take() else {
            return Next::On;
        };
        self.outgoing.clear();
        let Some(exit) = live.end.exit() else {
            // Only the connection is gone.
            self.lost_at.get_or_insert_with(Instant::now);
            return Next::On;
        };
        // What it wrote last is shown before its end is said, as far as the window takes frames.
        if self.frame().await == Next::Over {
            return Next::Over;
        }
        self.said_closed = true;
        self.say(SshEvent::TerminalClosed {
            terminal: self.id,
            exit,
        })
        .await
    }

    async fn command(&mut self, command: TerminalCommand) -> Next {
        if let TerminalCommand::Resize(size) = &command {
            self.size = *size;
            let columns = GridSize::clamped(size.columns, size.rows).columns;
            let changes = columns != self.terminal.size().columns && !self.terminal.is_resizing();
            if self.width.is_none() && (changes || !self.held.is_empty()) {
                match Arc::clone(&self.common.widths).try_acquire_owned() {
                    Ok(permit) if self.held.is_empty() => self.width = Some(permit),
                    // Each is counted in the frames, so none is left out, and they stay in order.
                    _ => {
                        self.held.push_back(command);
                        return Next::On;
                    }
                }
            }
        }
        self.handle(command).await
    }

    async fn handle(&mut self, command: TerminalCommand) -> Next {
        let mut outbox = Outbox::default();
        // Input during a paste, or a paste out of its order: nothing of it is sent, and there is no
        // word for it to the window, which keeps the order itself.
        let _ = self.terminal.handle(command, &mut outbox);
        self.dirty = true;
        let Outbox {
            to_remote,
            messages,
        } = outbox;
        let mut to_remote = Zeroizing::new(to_remote);
        if let Some(live) = &self.live
            && !to_remote.is_empty()
        {
            live.meter.typed();
            self.outgoing.push(std::mem::take(&mut *to_remote));
            if self.outgoing.bytes > MAX_OUTGOING {
                return self.give_up().await;
            }
        }
        for output in messages {
            let said = SshEvent::Terminal {
                terminal: self.id,
                output,
            };
            if self.say(said).await == Next::Over {
                return Next::Over;
            }
        }
        Next::On
    }

    /// Ends a shell that reads nothing of what is sent.
    async fn give_up(&mut self) -> Next {
        self.live = None;
        self.outgoing.clear();
        self.said_closed = true;
        self.say(SshEvent::TerminalClosed {
            terminal: self.id,
            exit: Exit::Unknown,
        })
        .await
    }

    async fn save(&mut self, file: File) -> Next {
        if self.saving.is_some() {
            return self.tell_saved(Err(FileFailure::Busy)).await;
        }
        let mut position = TextPosition::default();
        let mut piece = Vec::new();
        // The first piece fits itself.
        let _ = self.terminal.text(&mut position, &mut piece, SAVED_PIECE);
        self.saving = Some(Saving {
            position,
            written: 0,
            tries: 1,
            writing: spawn_blocking(move || put(file, piece, false)),
        });
        Next::On
    }

    /// A piece was written: the next one, or the end.
    async fn saved(&mut self, file: File, mut piece: Vec<u8>, result: io::Result<()>) -> Next {
        let Some(mut saving) = self.saving.take() else {
            return Next::On;
        };
        if let Err(error) = result {
            drop(file);
            return self.tell_saved(Err(disk(&error))).await;
        }
        if piece.is_empty() {
            drop(file);
            return self.tell_saved(Ok(saving.written)).await;
        }
        saving.written += piece.len() as u64;
        piece.clear();
        let mut anew = false;
        if let Err(TextChanged) = self
            .terminal
            .text(&mut saving.position, &mut piece, SAVED_PIECE)
        {
            if saving.tries >= SAVE_TRIES {
                drop(file);
                return self.tell_saved(Err(FileFailure::Changed)).await;
            }
            saving.tries += 1;
            saving.written = 0;
            saving.position = TextPosition::default();
            anew = true;
            piece.clear();
            let _ = self
                .terminal
                .text(&mut saving.position, &mut piece, SAVED_PIECE);
        }
        saving.writing = spawn_blocking(move || put(file, piece, anew));
        self.saving = Some(saving);
        Next::On
    }

    async fn tell_saved(&mut self, result: Result<u64, FileFailure>) -> Next {
        self.say(SshEvent::OutputSaved {
            terminal: self.id,
            result,
        })
        .await
    }
}

/// Writes one piece. It is not flushed to the disk: the worker's lock has no call for that in a session
/// without a folder, and the main process, which made the file, can.
fn put(mut file: File, piece: Vec<u8>, anew: bool) -> (File, Vec<u8>, io::Result<()>) {
    let result = (|| {
        if anew {
            file.set_len(0)?;
            file.rewind()?;
        }
        file.write_all(&piece)
    })();
    (file, piece, result)
}

fn disk(error: &io::Error) -> FileFailure {
    FileFailure::LocalDisk(error.raw_os_error().unwrap_or(0))
}

async fn written(saving: &mut Option<Saving>) -> (File, Vec<u8>, io::Result<()>) {
    if let Some(saving) = saving
        && let Ok(written) = (&mut saving.writing).await
    {
        return written;
    }
    // Nothing is saved; or the runtime is ending, and the thread was never begun.
    std::future::pending().await
}

async fn opened(
    opening: &mut Option<(oneshot::Receiver<Result<Shell, ChannelRefused>>, Meter)>,
) -> Result<Shell, ChannelRefused> {
    match opening {
        Some((opened, _)) => opened.await.unwrap_or(Err(ChannelRefused::NoConnection)),
        None => std::future::pending().await,
    }
}

async fn read(from: Option<&mut ReadHalf<Pumped>>, into: &mut [u8]) -> io::Result<usize> {
    match from {
        Some(from) => from.read(into).await,
        None => std::future::pending().await,
    }
}

async fn write(into: Option<&mut WriteHalf<Pumped>>, bytes: Option<&[u8]>) -> io::Result<usize> {
    match (into, bytes) {
        (Some(into), Some(bytes)) => into.write(bytes).await,
        _ => std::future::pending().await,
    }
}

async fn at(due: Option<Instant>) {
    match due {
        Some(due) => sleep_until(due).await,
        None => std::future::pending().await,
    }
}

/// Columns, rows, and both in pixels (RFC 4254 section 6.2), as the terminal itself has them.
fn measures(size: TerminalSize) -> (u32, u32, u32, u32) {
    let grid = GridSize::clamped(size.columns, size.rows);
    let (columns, rows) = (u32::from(grid.columns), u32::from(grid.rows));
    (
        columns,
        rows,
        columns * u32::from(size.cell_width),
        rows * u32::from(size.cell_height),
    )
}

/// The line between what a terminal showed before the connection was lost and after. The worker knows no
/// time of day, so it says how long it was.
fn line_between(gone: Option<Duration>) -> String {
    let Some(seconds) = gone.map(|gone| gone.as_secs()) else {
        return "── Connected again ──".to_owned();
    };
    let (minutes, hours) = (seconds / 60, seconds / 3600);
    let after = match seconds {
        0..60 => format!("{seconds} s"),
        60..3600 => format!("{minutes} min"),
        _ => format!("{hours} h {} min", minutes % 60),
    };
    format!("── Connection lost · connected again after {after} ──")
}

/// Opens a shell, and gives it to `done`.
async fn shell(
    line: Line,
    options: TerminalOptions,
    size: TerminalSize,
    out: Out,
    done: oneshot::Sender<Result<Shell, ChannelRefused>>,
) {
    let opened = match Opener::shell(&line).await {
        Ok(mut shell) => tokio::select! {
            asked = timeout(CHANNEL_TIME, ask(&mut shell, &options, size, &out)) => {
                asked.unwrap_or(Err(ChannelRefused::TooSlow)).map(|()| shell)
            }
            () = line.over.wait() => Err(ChannelRefused::NoConnection),
        },
        Err(why) => Err(why),
    };
    let _ = done.send(opened);
}

async fn note(out: &Out, code: NoteCode) {
    let _ = out.send(SshEvent::Note { code }).await;
}

/// The requests of a terminal (RFC 4254 sections 6.2 to 6.5), in OpenSSH's order. The server's word on the
/// terminal is waited for before anything is started: a command that runs without one would run though
/// this failed.
async fn ask(
    shell: &mut Shell,
    options: &TerminalOptions,
    size: TerminalSize,
    out: &Out,
) -> Result<(), ChannelRefused> {
    let gone = |_| ChannelRefused::NoConnection;
    let (columns, rows, width, height) = measures(size);
    shell
        .requests
        .request_pty(
            true,
            options.terminal_type.as_str(),
            columns,
            rows,
            width,
            height,
            // Backspace sends DEL, and the line editor of the system knows UTF-8 (RFC 8160).
            &[(Pty::VERASE, 127), (Pty::IUTF8, 1)],
        )
        .await
        .map_err(gone)?;
    if !shell.replies.recv().await.ok_or(ChannelRefused::Other)? {
        note(out, NoteCode::PtyRefused).await;
        return Err(ChannelRefused::Prohibited);
    }
    // Most servers take no variables and nobody misses them, so no answer is wanted.
    shell
        .requests
        .set_env(false, "COLORTERM", "truecolor")
        .await
        .map_err(gone)?;
    for variable in options.environment.iter() {
        shell
            .requests
            .set_env(false, variable.name.as_str(), variable.value.as_str())
            .await
            .map_err(gone)?;
    }
    // The agent and X11 are not in this crate yet. They are not asked for, so the server has no way to
    // either, and the log says so.
    if options.forward_agent {
        note(out, NoteCode::AgentRefused).await;
    }
    if options.forward_x11.is_some() {
        note(out, NoteCode::X11Refused).await;
    }
    let asked = match &options.command {
        Some(command) => shell.requests.exec(true, command.as_str()).await,
        None => shell.requests.request_shell(true).await,
    };
    asked.map_err(gone)?;
    if !shell.replies.recv().await.ok_or(ChannelRefused::Other)? {
        note(out, NoteCode::ShellRefused).await;
        return Err(ChannelRefused::Prohibited);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn the_line_says_how_long_it_was() {
        let after = |seconds| line_between(Some(Duration::from_secs(seconds)));
        assert_eq!(
            after(45),
            "── Connection lost · connected again after 45 s ──"
        );
        assert!(after(60).contains("after 1 min ─"));
        assert!(after(3 * 3600 + 125).contains("after 3 h 2 min ─"));
        assert_eq!(line_between(None), "── Connected again ──");
    }

    #[test]
    fn sizes_are_those_the_terminal_has() {
        let size = TerminalSize {
            columns: 0,
            rows: 24,
            cell_width: 9,
            cell_height: 18,
        };
        assert_eq!(measures(size), (2, 24, 18, 432));
    }

    #[test]
    fn a_text_written_anew_leaves_nothing_of_the_first() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("output.txt");
        let file = File::create(&path).unwrap();
        let (file, _, result) = put(file, b"a longer first text".to_vec(), false);
        result.unwrap();
        let (file, _, result) = put(file, b"second".to_vec(), true);
        result.unwrap();
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
    }

    #[tokio::test]
    async fn seats_are_given_back() {
        let count = Arc::new(watch::Sender::new(0));
        let mut first = Seat::take(&count);
        assert_eq!(first.cells(), MAX_SCROLLBACK_CELLS);
        let second = Seat::take(&count);
        first.changed().await;
        assert_eq!(first.cells(), MAX_SCROLLBACK_CELLS / 2);
        drop(second);
        first.changed().await;
        assert_eq!(first.cells(), MAX_SCROLLBACK_CELLS);
    }

    proptest! {
        #[test]
        fn all_terminals_together_stay_under_the_limit(count in 1_usize..=usize::from(MAX_TERMINALS)) {
            prop_assert!(share(count) * count <= MAX_SCROLLBACK_CELLS);
        }

        /// Whatever pieces the channel takes, everything goes out once and in order.
        #[test]
        fn what_was_typed_goes_out_in_order(
            pieces in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 0..20),
            steps in prop::collection::vec(1_usize..30, 1..10),
        ) {
            let mut outgoing = Outgoing::default();
            for piece in &pieces {
                outgoing.push(piece.clone());
            }
            let mut sent = Vec::new();
            for step in steps.iter().cycle() {
                let Some(next) = outgoing.next() else { break };
                let took = next.len().min(*step);
                sent.extend_from_slice(&next[..took]);
                outgoing.went(took);
            }
            prop_assert_eq!(sent, pieces.concat());
            prop_assert_eq!(outgoing.bytes, 0);
        }
    }
}
