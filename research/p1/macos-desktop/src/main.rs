//! M6 of docs/PORT.md: what macOS's desktop gives a bundle with an ad-hoc signature.
//!
//!   run <folder> quiet|panel|notify|lock|switch     what is said goes to <folder>/said.txt
//!   (nothing)                                       started from the Finder: says what it finds in its
//!                                                   environment, into said.txt beside the bundle
//!
//! Started by run.sh, which says beforehand what will appear on the screen.

mod system;

use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use block2::RcBlock;
use dispatch2::{DispatchQueue, MainThreadBound};
use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2::runtime::Bool;
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSModalResponse, NSOpenPanel, NSSavePanel,
    NSWorkspace,
};
use objc2_foundation::{NSArray, NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNMutableNotificationContent, UNNotification, UNNotificationRequest,
    UNNotificationSettings, UNUserNotificationCenter,
};

use system::{Event, on_main};

/// How long a person may take for one thing.
const PERSON: Duration = Duration::from_secs(180);
/// How long the system may take.
const SYSTEM: Duration = Duration::from_secs(10);

type Answer = Result<(), String>;

#[derive(Default)]
struct Tally {
    answered: u32,
    different: u32,
    unanswered: u32,
}

impl Tally {
    /// A question whose answer the design foresees.
    fn judge(&mut self, what: &str, as_designed: bool, answer: &str) {
        self.answered += 1;
        self.different += u32::from(!as_designed);
        let verdict = if as_designed {
            "as designed"
        } else {
            "DIFFERENT"
        };
        println!("  {what}: {answer} | {verdict}");
    }

    /// A question whose answer is only written down.
    fn note(&mut self, what: &str, answer: &str) {
        self.answered += 1;
        println!("  {what}: {answer} | written down");
    }

    fn open(&mut self, what: &str, why: &str) {
        self.unanswered += 1;
        println!("  {what}: {why} | NOT ANSWERED");
    }
}

fn milliseconds(took: Duration) -> String {
    format!("{:.0} ms", took.as_secs_f64() * 1000.0)
}

// ---- Without a window ------------------------------------------------------------------------------------

fn agent(tally: &mut Tally) {
    let Some(path) = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from) else {
        tally.judge("SSH_AUTH_SOCK", false, "it is not set");
        return;
    };
    let socket = std::fs::metadata(&path).is_ok_and(|file| file.file_type().is_socket());
    // The name has a random part, and none of it matters.
    let whose = if path.to_string_lossy().contains("com.apple.launchd") {
        "macOS's own"
    } else {
        "another program's"
    };
    let text = format!("set, {whose}, a socket: {socket}");
    tally.judge("SSH_AUTH_SOCK", socket, &text);
}

fn status(center: &UNUserNotificationCenter) -> Result<isize, String> {
    let (sender, answer) = mpsc::channel();
    let done = RcBlock::new(move |settings: std::ptr::NonNull<UNNotificationSettings>| {
        // SAFETY: the settings live while the block runs.
        let status = unsafe { settings.as_ref() }.authorizationStatus();
        let _ = sender.send(status.0);
    });
    center.getNotificationSettingsWithCompletionHandler(&done);
    answer
        .recv_timeout(SYSTEM)
        .map_err(|_| "no answer within 10 s".to_owned())
}

fn status_text(status: isize) -> String {
    let word = match status {
        0 => "not asked yet",
        1 => "denied",
        2 => "allowed",
        3 => "allowed, quietly",
        _ => "unknown",
    };
    format!("{status}, {word}")
}

fn center() -> Result<Retained<UNUserNotificationCenter>, String> {
    if NSBundle::mainBundle().bundleIdentifier().is_none() {
        return Err("this program is in no bundle".to_owned());
    }
    Ok(UNUserNotificationCenter::currentNotificationCenter())
}

fn quiet(tally: &mut Tally) -> Answer {
    println!("== Without a window");
    agent(tally);
    match center().and_then(|center| status(&center)) {
        Ok(status) => tally.judge("Notification Center answers us", true, &status_text(status)),
        Err(error) => tally.judge("Notification Center answers us", false, &error),
    }
    match system::session() {
        Some((locked, shown)) => {
            let text = format!("locked: {locked}, shown: {shown}");
            tally.note("the window server on this session", &text);
        }
        None => tally.open("the window server on this session", "it knows none"),
    }
    let begun = Instant::now();
    on_main(|_| ())?;
    tally.note("the main queue", &milliseconds(begun.elapsed()));
    Ok(())
}

// ---- Panels ----------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    Open,
    Save,
    Sheet,
}

const SERVICE: &str = "com.apple.appkit.xpc.openAndSavePanelService";

/// Shows one as `m6_show_panel` does; the answer comes through the channel. Says whether it has a window to
/// belong to.
fn show(
    shown: Shown,
    ended: Sender<NSModalResponse>,
    main: MainThreadMarker,
) -> (Arc<MainThreadBound<Retained<NSSavePanel>>>, bool) {
    let panel: Retained<NSSavePanel> = if shown == Shown::Save {
        NSSavePanel::savePanel(main)
    } else {
        let panel = NSOpenPanel::openPanel(main);
        panel.setCanChooseFiles(true);
        Retained::into_super(panel)
    };
    panel.setMessage(Some(&NSString::from_str(
        "A measurement of Asya Connect. It closes by itself.",
    )));
    let done = RcBlock::new(move |response: NSModalResponse| {
        let _ = ended.send(response);
    });
    let window = (shown == Shown::Sheet)
        .then(|| NSApplication::sharedApplication(main).mainWindow())
        .flatten();
    match &window {
        Some(window) => panel.beginSheetModalForWindow_completionHandler(window, &done),
        None => panel.beginWithCompletionHandler(&done),
    }
    (
        Arc::new(MainThreadBound::new(panel, main)),
        window.is_some(),
    )
}

fn one_panel(tally: &mut Tally, shown: Shown, name: &str) -> Answer {
    println!("== {name}");
    let (before, libraries) = (system::processes(SERVICE), system::libraries());
    let (sender, ended) = mpsc::channel();
    let (panel, has_window) = on_main(move |main| show(shown, sender, main))?;
    if shown == Shown::Sheet {
        let text = if has_window { "yes" } else { "NO, it is free" };
        tally.judge("it belongs to our main window", has_window, text);
    }

    // The main queue, asked over and over while the panel is open.
    let begun = Instant::now();
    let (mut longest, mut times) = (Duration::ZERO, 0);
    while begun.elapsed() < Duration::from_secs(5) {
        let asked = Instant::now();
        on_main(|_| ())?;
        longest = longest.max(asked.elapsed());
        times += 1;
        std::thread::sleep(Duration::from_millis(50));
    }
    let text = format!("asked {times} times, {} at most", milliseconds(longest));
    tally.judge(
        "the main queue runs meanwhile",
        longest < Duration::from_secs(1),
        &text,
    );

    let looked = Arc::clone(&panel);
    let (class, views, visible) = on_main(move |main| {
        let panel = looked.get(main);
        let mut views = Vec::new();
        if let Some(view) = panel.contentView() {
            system::classes(&view, 8, &mut views);
        }
        (system::class_name(panel), views, panel.isVisible())
    })?;
    let now = system::processes(SERVICE);
    let new = now.iter().filter(|pid| !before.contains(pid)).count();
    let remote = views.iter().any(|view| view.contains("Remote"));
    let text = format!(
        "{} of the system's processes for panels, {new} of them new; the panel is a {class}, visible: {visible}, made of {views:?}",
        now.len()
    );
    if visible {
        let apart = !now.is_empty() && remote;
        tally.judge("another process draws it", apart, &text);
    } else {
        tally.open(
            "another process draws it",
            &format!("it cannot be seen; {text}"),
        );
    }
    // macOS's own libraries lie in these two places. Anything else would be another maker's code in our process.
    let foreign: Vec<String> = system::libraries()
        .into_iter()
        .filter(|library| {
            !libraries.contains(library)
                && !library.starts_with("/System/")
                && !library.starts_with("/usr/lib/")
        })
        .collect();
    let text = format!("{foreign:?}");
    tally.judge(
        "libraries of others that came with it",
        foreign.is_empty(),
        &text,
    );

    let begun = Instant::now();
    on_main(move |main| system::cancel_panel(panel.get(main), main))?;
    let answer = ended.recv_timeout(SYSTEM);
    let text = match answer {
        Ok(response) => format!("{response} after {}", milliseconds(begun.elapsed())),
        Err(_) => "no answer within 10 s".to_owned(),
    };
    tally.judge(
        "closed by us, it answers Cancel (0)",
        answer == Ok(0),
        &text,
    );
    std::thread::sleep(Duration::from_secs(1));
    Ok(())
}

fn panels(tally: &mut Tally) -> Answer {
    on_main(|main| {
        let app = NSApplication::sharedApplication(main);
        // It stays until the program ends.
        std::mem::forget(system::window("A measurement of Asya Connect", main));
        // The newer call waits for the program in front to give way, which nobody asked it to do.
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
    })?;
    std::thread::sleep(Duration::from_secs(1));
    one_panel(tally, Shown::Open, "A panel of its own for opening, 5 s")?;
    one_panel(tally, Shown::Save, "A panel of its own for saving, 5 s")?;
    one_panel(tally, Shown::Sheet, "A sheet of our window, 5 s")
}

// ---- Notifications ---------------------------------------------------------------------------------------

/// Asks as `m6_ask_permission` does.
fn permission(
    center: &UNUserNotificationCenter,
    limit: Duration,
) -> Result<(bool, Option<String>, Duration), String> {
    let (sender, answer) = mpsc::channel();
    let begun = Instant::now();
    let done = RcBlock::new(move |allowed: Bool, error: *mut NSError| {
        let _ = sender.send((allowed.as_bool(), system::error_text(error)));
    });
    center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &done);
    let (allowed, error) = answer
        .recv_timeout(limit)
        .map_err(|_| format!("no answer within {} s", limit.as_secs()))?;
    Ok((allowed, error, begun.elapsed()))
}

/// Adds one as `m6_add_notification` does.
fn notify(center: &UNUserNotificationCenter, name: &str, body: &str) -> Result<(), String> {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str("A measurement of Asya Connect"));
    content.setBody(&NSString::from_str(body));
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(name),
        &content,
        None,
    );
    let (sender, answer) = mpsc::channel();
    let done = RcBlock::new(move |error: *mut NSError| {
        let _ = sender.send(system::error_text(error));
    });
    center.addNotificationRequest_withCompletionHandler(&request, Some(&done));
    match answer.recv_timeout(SYSTEM) {
        Ok(None) => Ok(()),
        Ok(Some(error)) => Err(error),
        Err(_) => Err("no answer within 10 s".to_owned()),
    }
}

/// The names of our notifications that are still there.
fn delivered(center: &UNUserNotificationCenter) -> Result<Vec<String>, String> {
    let (sender, answer) = mpsc::channel();
    let done = RcBlock::new(move |list: std::ptr::NonNull<NSArray<UNNotification>>| {
        // SAFETY: the list lives while the block runs.
        let list = unsafe { list.as_ref() }.to_vec();
        let names: Vec<String> = list
            .iter()
            .map(|one| one.request().identifier().to_string())
            .collect();
        let _ = sender.send(names);
    });
    center.getDeliveredNotificationsWithCompletionHandler(&done);
    answer
        .recv_timeout(SYSTEM)
        .map_err(|_| "no answer within 10 s".to_owned())
}

fn notifications(tally: &mut Tally, clicks: &Receiver<Event>) -> Answer {
    println!("== Notifications of a bundle with an ad-hoc signature");
    let center = center()?;
    tally.note("before we ask", &status_text(status(&center)?));
    println!("  NOW: press Allow, if macOS asks");
    let (allowed, error, took) = permission(&center, PERSON)?;
    let error = error.unwrap_or_else(|| "no error".to_owned());
    let text = format!("{allowed}, {error}, after {}", milliseconds(took));
    tally.judge("may we notify", allowed, &text);
    if !allowed {
        let why =
            "not allowed: by the system, by the person now, or by the person at an earlier run";
        tally.open("the rest", why);
        return Ok(());
    }
    let (allowed, _, took) = permission(&center, SYSTEM)?;
    let silent = allowed && took < Duration::from_secs(1);
    tally.judge(
        "asked again, macOS answers by itself",
        silent,
        &milliseconds(took),
    );

    let (kept, clicked) = ("measurement-kept", "measurement-clicked");
    notify(
        &center,
        kept,
        "This one goes away by itself. Do not click it.",
    )?;
    notify(
        &center,
        kept,
        "Second text. This one goes away by itself. Do not click it.",
    )?;
    std::thread::sleep(Duration::from_secs(3));
    let there = delivered(&center)?;
    let count = there.iter().filter(|name| *name == kept).count();
    let text = format!("{count} there");
    tally.judge(
        "a second one with its name takes its place",
        count == 1,
        &text,
    );
    let names = NSArray::from_retained_slice(&[NSString::from_str(kept)]);
    center.removePendingNotificationRequestsWithIdentifiers(&names);
    center.removeDeliveredNotificationsWithIdentifiers(&names);
    std::thread::sleep(Duration::from_secs(1));
    let gone = !delivered(&center)?.iter().any(|name| name == kept);
    tally.judge(
        "taken back",
        gone,
        if gone { "yes" } else { "NO, it is still there" },
    );

    notify(&center, clicked, "Click this one.")?;
    println!("  NOW: click the notification that says: Click this one");
    match clicks.recv_timeout(PERSON) {
        Ok(click) => {
            let text = format!("for {}", click.what);
            tally.judge("the click comes to us", click.what == clicked, &text);
        }
        Err(_) => tally.open("the click comes to us", "none came; was it clicked?"),
    }
    center.removeAllDeliveredNotifications();
    Ok(())
}

// ---- The lock of the screen ------------------------------------------------------------------------------

/// Waits until the window server says so, asked five times a second.
fn until(what: &str, is_so: impl Fn(bool, bool) -> bool) -> Result<Instant, String> {
    let begun = Instant::now();
    while begun.elapsed() < PERSON {
        // No session at all counts as one that is not shown.
        let (locked, shown) = system::session().unwrap_or((false, false));
        if is_so(locked, shown) {
            return Ok(Instant::now());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("{what}: not within {} s", PERSON.as_secs()))
}

/// How long after `seen` something was told, in milliseconds. Less than nothing: before the window server was asked.
fn after(events: &[Event], what: &str, seen: Instant) -> Option<i128> {
    let event = events.iter().find(|event| event.what == what)?;
    Some(
        event.at.saturating_duration_since(seen).as_millis() as i128
            - seen.saturating_duration_since(event.at).as_millis() as i128,
    )
}

fn told(tally: &mut Tally, events: &[Event], what: &str, seen: Instant, rests_on_it: bool) {
    let after = after(events, what, seen);
    let text = after.map_or_else(
        || "it never came".to_owned(),
        |after| format!("{after} ms after the window server said so"),
    );
    if rests_on_it {
        tally.judge(what, after.is_some_and(|after| after < 2000), &text);
    } else {
        tally.note(what, &text);
    }
}

fn front() -> Result<String, String> {
    on_main(|_| {
        let front = NSWorkspace::sharedWorkspace().frontmostApplication();
        match front.and_then(|front| front.bundleIdentifier()) {
            Some(name) => name.to_string(),
            None => "nobody that has a name".to_owned(),
        }
    })
}

fn locking(tally: &mut Tally, switching: bool) -> Answer {
    let (sender, heard) = mpsc::channel();
    on_main(move |main| system::hear(&sender, main))?;
    tally.note("in front before it", &front()?);
    let (gone, back) = if switching {
        println!("== Another user's turn at the screen");
        println!(
            "  NOW: choose Login Window in the menu for switching users, wait 10 s, sign in again"
        );
        let gone = until("the session is left", |_, shown| !shown)?;
        (gone, until("the session is back", |_, shown| shown)?)
    } else {
        println!("== The lock of the screen, while another program is in front");
        println!("  NOW: press Control-Command-Q, wait 10 s, unlock the screen");
        let gone = until("the screen is locked", |locked, _| locked)?;
        (gone, until("the screen is unlocked", |locked, _| !locked)?)
    };
    let away = back.duration_since(gone);
    tally.note("how long it was", &format!("{} s", away.as_secs()));
    // What is told only to the program in front may still come.
    std::thread::sleep(Duration::from_secs(5));
    let events: Vec<Event> = heard.try_iter().collect();
    use system::{AT_ONCE, BECAME, LOCKED, RESIGNED, UNLOCKED, WHEN_IN_FRONT};
    for (how, rests_on_it) in [(AT_ONCE, !switching), (WHEN_IN_FRONT, false)] {
        told(
            tally,
            &events,
            &format!("{LOCKED} {how}"),
            gone,
            rests_on_it,
        );
        told(
            tally,
            &events,
            &format!("{UNLOCKED} {how}"),
            back,
            rests_on_it,
        );
    }
    told(tally, &events, RESIGNED, gone, switching);
    told(tally, &events, BECAME, back, switching);
    Ok(())
}

// ---- All of it -------------------------------------------------------------------------------------------

fn part(name: &str, clicks: &Receiver<Event>) -> i32 {
    let mut tally = Tally::default();
    let result = match name {
        "quiet" => quiet(&mut tally),
        "panel" => panels(&mut tally),
        "notify" => notifications(&mut tally, clicks),
        "lock" => locking(&mut tally, false),
        "switch" => locking(&mut tally, true),
        "finder" => {
            println!("== Started from the Finder");
            agent(&mut tally);
            Ok(())
        }
        _ => Err("quiet, panel, notify, lock or switch".to_owned()),
    };
    if let Err(error) = result {
        tally.open(name, &format!("stopped: {error}"));
    }
    println!(
        "== SUMMARY: {} answered, {} of them different from the design, {} not answered",
        tally.answered, tally.different, tally.unanswered
    );
    i32::from(tally.unanswered > 0)
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (folder, name) = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["run", folder, name] => (PathBuf::from(folder), name.to_owned()),
        // <folder>/probe.app/Contents/MacOS/probe
        _ => {
            let program = std::env::current_exe().unwrap_or_default();
            let folder = program.ancestors().nth(4).unwrap_or(Path::new("/nowhere"));
            (folder.to_owned(), "finder".to_owned())
        }
    };
    match File::create(folder.join("said.txt")) {
        // SAFETY: 1 and 2 are this program's own, and the file is open.
        Ok(file) => unsafe {
            libc::dup2(file.as_raw_fd(), 1);
            libc::dup2(file.as_raw_fd(), 2);
        },
        Err(_) => std::process::exit(2),
    }
    let Some(main) = MainThreadMarker::new() else {
        std::process::exit(2);
    };
    let app = NSApplication::sharedApplication(main);
    app.setActivationPolicy(if name == "panel" {
        NSApplicationActivationPolicy::Regular
    } else {
        NSApplicationActivationPolicy::Accessory
    });
    let (sender, clicks) = mpsc::channel();
    // Apple wants it there before the program has finished starting.
    if name == "notify"
        && let Ok(center) = center()
    {
        system::send_clicks(&center, sender);
    }
    std::thread::spawn(|| {
        // Two things a person does, and what the system takes.
        std::thread::sleep(PERSON * 2 + Duration::from_secs(60));
        println!("== SUMMARY: stopped after 7 minutes, as something did not end | NOT ANSWERED");
        // SAFETY: ends the process.
        unsafe { libc::_exit(3) };
    });
    // Begins when the main loop runs.
    DispatchQueue::main().exec_async(move || {
        std::thread::spawn(move || {
            let code = part(&name, &clicks);
            std::process::exit(code);
        });
    });
    app.run();
}
