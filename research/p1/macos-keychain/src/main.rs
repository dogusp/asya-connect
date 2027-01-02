//! M5 of docs/PORT.md: entries of an ad-hoc signed program in a file-based keychain.
//!
//!   run <folder> <the other version's program> quiet|ask|login|clean
//!       <folder>: a temporary one that run.sh made and removes. What is said goes to <folder>/said.txt
//!   read|row|add|list|remove ...      one thing, done by the other version
//!
//! Started by run.sh as a bundle, in the session of whoever is signed in at the screen: a program in an ssh session
//! could not be asked anything, and would be refused for that reason alone.
//!
//! `quiet` works in a keychain file of its own, and `ask` too. `login` adds one made-up entry to the user's default
//! keychain and removes it. With `quiet` and `login` every call is made with questions switched off.

mod entries;

use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use security_framework::os::macos::keychain::{CreateOptions, SecKeychain};

use entries::{DUPLICATE_ITEM, Outcome, SECRET, SERVICE, account, quiet, sorted};

/// The password of the keychain file. Somebody has to type it with `ask`, so it is short.
const PASSWORD: &str = "asya";
/// A call that asks nobody and takes longer than this was waiting for somebody.
const AT_ONCE: Duration = Duration::from_secs(5);
/// A limit for what runs silently, and for a question that somebody answers.
const SILENT: Duration = Duration::from_secs(30);
const ANSWERED: Duration = Duration::from_secs(120);

type Answer = Result<(), Box<dyn Error>>;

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

    /// The product expects this of a call.
    fn expect(&mut self, what: &str, outcome: &Outcome, product: &str) {
        let right = sorted(outcome.code) == product && outcome.took < AT_ONCE;
        self.judge(
            what,
            right,
            &format!("{} (expected: {product})", outcome.show()),
        );
    }
}

/// Runs a program and gives what it printed; kills it when the time is over.
fn run(command: &mut Command, limit: Duration) -> Result<String, Box<dyn Error>> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (mut out, mut error) = (child.stdout.take(), child.stderr.take());
    // Read on threads, so that a full pipe stops nobody.
    let reading = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(out) = &mut out {
            let _ = out.read_to_string(&mut text);
        }
        text
    });
    let complaining = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(error) = &mut error {
            let _ = error.read_to_string(&mut text);
        }
        text
    });
    let begun = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if begun.elapsed() > limit {
            child.kill()?;
            child.wait()?;
            return Err(format!("no end within {} s", limit.as_secs()).into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let text = reading.join().map_err(|_| "a thread failed")?;
    let complaint = complaining.join().map_err(|_| "a thread failed")?;
    if status.success() {
        Ok(text)
    } else {
        Err(format!("{status}: {}", complaint.trim()).into())
    }
}

/// Apple's own `security`, which here is any other program of the user.
fn security(arguments: &[&str]) -> Result<String, Box<dyn Error>> {
    run(Command::new("/usr/bin/security").args(arguments), SILENT)
}

struct Probe {
    /// The keychain file.
    file: String,
    keychain: SecKeychain,
    /// This program after an update: the same identifier and another signature.
    other: PathBuf,
}

impl Probe {
    fn new(folder: &Path, other: &Path) -> Result<Self, Box<dyn Error>> {
        let file = folder.join("made-up.keychain");
        let keychain = CreateOptions::new().password(PASSWORD).create(&file)?;
        Ok(Self {
            file: file.to_str().ok_or("the folder's name")?.to_owned(),
            keychain,
            other: other.to_owned(),
        })
    }

    /// Each part has a service of its own, so that none sees another's entries.
    fn service(part: &str) -> String {
        format!("{SERVICE}.{part}")
    }

    fn add(&self, service: &str, number: u64) -> Answer {
        let added = entries::add(&self.keychain, service, &account(number), SECRET);
        if added.code == 0 {
            Ok(())
        } else {
            Err(format!("an entry could not be added: {}", added.show()).into())
        }
    }

    /// An entry that every program may read, made by another one.
    fn bait(&self, service: &str, account: &str) -> Answer {
        let add = [
            "add-generic-password",
            "-A",
            "-s",
            service,
            "-a",
            account,
            "-w",
            "bait",
        ];
        security(&[&add[..], &[self.file.as_str()]].concat()).map(|_| ())
    }

    fn list(&self, service: &str) -> Result<Vec<String>, Box<dyn Error>> {
        Ok(entries::list(&self.keychain, service)?)
    }

    /// Lets the other version do something; one outcome for each thing it did.
    fn by_other(&self, what: &[&str], limit: Duration) -> Result<Vec<Outcome>, Box<dyn Error>> {
        other_does(&self.other, &self.file, what, limit)
    }

    fn lock(&self) -> Answer {
        security(&["lock-keychain", &self.file]).map(|_| ())
    }
}

fn other_does(
    other: &Path,
    file: &str,
    what: &[&str],
    limit: Duration,
) -> Result<Vec<Outcome>, Box<dyn Error>> {
    let (role, rest) = what.split_first().ok_or("nothing to do")?;
    let mut command = Command::new(other);
    command.arg(role).arg(file).args(rest);
    let text = run(&mut command, limit)?;
    let outcomes: Vec<Outcome> = text.lines().filter_map(Outcome::from_line).collect();
    if outcomes.is_empty() {
        return Err("the other version said nothing".into());
    }
    Ok(outcomes)
}

/// How many questions there would have been since `before`.
fn asked_since(before: Option<u32>) -> String {
    match (before, entries::attempts()) {
        (Some(before), Some(now)) => format!("{}", now.wrapping_sub(before)),
        _ => "this macOS does not say".to_owned(),
    }
}

/// The accounts as `security dump-keychain` prints them, read as the product's test does.
fn printed_accounts(text: &str) -> Vec<String> {
    let mut accounts: Vec<String> = text
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix(r#""acct"<blob>="#))
        .map(|account| account.trim_matches('"').to_owned())
        .collect();
    accounts.sort();
    accounts
}

/// For each entry, whether every program may read it, read as the product's test does.
fn open_to_all(text: &str) -> Vec<bool> {
    let mut decrypting = false;
    text.lines()
        .filter_map(|line| {
            let line = line.trim_start();
            if line.starts_with("authorizations") {
                decrypting = line.contains("decrypt");
            }
            (decrypting && line.starts_with("applications")).then(|| line.contains("<null>"))
        })
        .collect()
}

/// The names in a partition list, which is printed as a property list in hexadecimal.
fn partitions(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines().map(str::trim_start) {
        let Some(description) = line.strip_prefix("description:") else {
            continue;
        };
        let digits: Vec<u8> = description
            .trim()
            .trim_start_matches("0x")
            .bytes()
            .take_while(u8::is_ascii_hexdigit)
            .collect();
        let bytes: Vec<u8> = digits
            .chunks_exact(2)
            .filter_map(|two| u8::from_str_radix(std::str::from_utf8(two).ok()?, 16).ok())
            .collect();
        let list = String::from_utf8_lossy(&bytes);
        for name in list.split("<string>").skip(1) {
            if let Some((name, _)) = name.split_once("</string>") {
                found.push(name.to_owned());
            }
        }
    }
    found
}

// ---- Silent, in a keychain file of its own ---------------------------------------------------------------

fn own_entry(probe: &Probe, tally: &mut Tally) -> Answer {
    println!("== 1. An entry of our own");
    let service = Probe::service("own");
    let added = entries::add(&probe.keychain, &service, &account(1), SECRET);
    tally.expect("adding it", &added, "done");
    let read = entries::read(&probe.keychain, &service, &account(1));
    tally.expect("reading it", &read, "done");
    let text = security(&["dump-keychain", "-a", &probe.file])?;
    let open = open_to_all(&text);
    // Exactly what the product's test reads out of this.
    let right = open == [false];
    tally.judge("open to every program", right, &format!("{open:?}"));
    for line in text.lines().map(str::trim) {
        let shown = ["entry ", "authorizations", "applications", "requirement"];
        if shown.iter().any(|start| line.starts_with(start)) {
            println!("      {line}");
        }
    }
    tally.note("its partition list", &format!("{:?}", partitions(&text)));
    Ok(())
}

fn four_questions(probe: &Probe, tally: &mut Tally) -> Answer {
    println!(
        "== 2. An account without a name, an account that is there, questions switched off midway"
    );
    let keychain = &probe.keychain;

    // Does an empty account mean any?
    let service = Probe::service("empty");
    probe.add(&service, 1)?;
    probe.add(&service, 2)?;
    let found = entries::read(keychain, &service, "");
    tally.note(
        "SecKeychainFindGenericPassword, empty account, two others there",
        &found.show(),
    );
    let removed = entries::remove(keychain, &service, Some(""));
    let left = probe.list(&service)?.len();
    let text = format!("{}; {left} of 2 left", removed.show());
    tally.note("SecItemDelete, empty account, two others there", &text);

    // An entry that has one, made by another program.
    let service = Probe::service("nameless");
    probe.add(&service, 1)?;
    probe.add(&service, 2)?;
    match probe.bait(&service, "") {
        Err(error) => tally.judge(
            "security add-generic-password -a \"\"",
            false,
            &error.to_string(),
        ),
        Ok(()) => {
            let text = security(&["dump-keychain", &probe.file])?;
            // The whole keychain is printed; only this part's service has one without a number.
            let odd: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("\"acct\"") && !line.contains("=\"0"))
                .collect();
            let read = printed_accounts(&text);
            let right = odd.len() == 1 && read.first().is_some_and(String::is_empty);
            tally.judge(
                "how security prints such an entry",
                right,
                &format!("{odd:?}"),
            );
            let listed = probe.list(&service)?;
            tally.note("how our own list shows it", &format!("{listed:?}"));
            // The product's step beside such an entry.
            let removed = entries::remove(keychain, &service, Some(&account(1)));
            let left = probe.list(&service)?;
            let right = removed.code == 0 && left.len() == 2 && left.contains(&account(2));
            let text = format!("{}; left: {left:?}", removed.show());
            tally.judge("removing number 1 beside it", right, &text);
            let removed = entries::remove(keychain, &service, Some(""));
            let left = probe.list(&service)?;
            let text = format!("{}; left: {left:?}", removed.show());
            tally.note("SecItemDelete, empty account, such an entry there", &text);
        }
    }

    // An account that is there.
    let service = Probe::service("twice");
    probe.add(&service, 1)?;
    let again = entries::add(keychain, &service, &account(1), "another secret");
    let text = format!("{} (expected: {DUPLICATE_ITEM})", again.show());
    tally.judge(
        "adding a number that is there",
        again.code == DUPLICATE_ITEM,
        &text,
    );
    let read = entries::read(keychain, &service, &account(1));
    let count = probe.list(&service)?.len();
    let right = read.what == "our secret" && count == 1;
    let text = format!("{}; {count} entry", read.show());
    tally.judge("  what it holds then", right, &text);
    let service = Probe::service("taken");
    probe.bait(&service, &account(1))?;
    let before = open_to_all(&security(&["dump-keychain", "-a", &probe.file])?);
    let again = entries::add(keychain, &service, &account(1), SECRET);
    let after = open_to_all(&security(&["dump-keychain", "-a", &probe.file])?);
    let right = again.code == DUPLICATE_ITEM && before == after;
    let text = format!(
        "{}; access lists unchanged: {}",
        again.show(),
        before == after
    );
    tally.judge("adding a number that another program took", right, &text);

    // Questions may be asked at first. Our own entry needs none.
    let service = Probe::service("row");
    probe.add(&service, 1)?;
    probe.add(&service, 3)?;
    let made = probe.by_other(&["add", &service, &account(2)], SILENT)?;
    if made[0].code != 0 {
        return Err(format!("the other version could not add: {}", made[0].show()).into());
    }
    Ok(())
}

/// The fourth question: this one is called with questions allowed.
fn midway(probe: &Probe, tally: &mut Tally) -> Answer {
    let service = Probe::service("row");
    {
        // With questions allowed, so first it is made sure that there will be none.
        let _quiet = quiet()?;
        let own = entries::read(&probe.keychain, &service, &account(1));
        if own.code != 0 {
            return Err(format!("our own entry cannot be read silently: {}", own.show()).into());
        }
    }
    let allowed = SecKeychain::user_interaction_allowed()?;
    let first = entries::read(&probe.keychain, &service, &account(1));
    let off = quiet()?;
    let before = entries::attempts();
    let foreign = entries::read(&probe.keychain, &service, &account(2));
    let asked = asked_since(before);
    let last = entries::read(&probe.keychain, &service, &account(3));
    let during = SecKeychain::user_interaction_allowed()?;
    drop(off);
    let after = SecKeychain::user_interaction_allowed()?;
    let text = format!("{allowed}, then {during}, then {after}");
    tally.judge(
        "questions allowed at first, switched off, and back",
        allowed && !during && after,
        &text,
    );
    tally.expect(
        "  first, one of ours with questions allowed",
        &first,
        "done",
    );
    tally.expect("  then another version's, switched off", &foreign, "Locked");
    tally.expect("  then one of ours again", &last, "done");
    tally.note("  questions that were wanted meanwhile", &asked);
    Ok(())
}

fn after_an_update(probe: &Probe, tally: &mut Tally) -> Answer {
    println!("== 3. The next version of this program (another signature), questions switched off");
    let service = Probe::service("update");
    probe.add(&service, 1)?;
    let before = entries::attempts();
    let read = probe.by_other(&["read", &service, &account(1), "quiet"], SILENT)?;
    tally.expect("it reads our entry", &read[0], "Locked");
    tally.note(
        "  questions that were wanted meanwhile",
        &asked_since(before),
    );
    let list = probe.by_other(&["list", &service], SILENT)?;
    let right = list[0].code == 0 && list[0].what == "1";
    tally.judge("it lists our entry", right, &list[0].show());
    let add = probe.by_other(&["add", &service, &account(2)], SILENT)?;
    tally.expect("it adds one above ours", &add[0], "done");
    let remove = probe.by_other(&["remove", &service, &account(1)], SILENT)?;
    tally.expect("it removes ours", &remove[0], "done");
    let read = entries::read(&probe.keychain, &service, &account(2));
    tally.expect("we read its entry", &read, "Locked");
    Ok(())
}

fn baits(probe: &Probe, tally: &mut Tally) -> Answer {
    println!("== 4. Another program was there first, with an entry that every program may read");
    let service = Probe::service("bait");
    probe.bait(&service, &account(7))?;
    let read = entries::read(&probe.keychain, &service, &account(7));
    tally.note("we read it", &read.show());
    probe.add(&service, 8)?;
    let removed = entries::remove(&probe.keychain, &service, Some(&account(7)));
    tally.expect("we remove it", &removed, "done");
    let left = probe.list(&service)?;
    let text = format!("{left:?}");
    tally.judge("what is there then", left == [account(8)], &text);
    Ok(())
}

fn one_or_all(probe: &Probe, tally: &mut Tally) -> Answer {
    println!("== 5. Removing without naming an account");
    let service = Probe::service("all");
    for number in 1..=3 {
        probe.add(&service, number)?;
    }
    let removed = entries::remove(&probe.keychain, &service, None);
    let left = probe.list(&service)?.len();
    let text = format!("{}; {left} of 3 left", removed.show());
    tally.note("SecItemDelete with a service alone", &text);
    Ok(())
}

fn locked(probe: &mut Probe, tally: &mut Tally) -> Answer {
    println!("== 6. The keychain is locked, questions switched off");
    let service = Probe::service("locked");
    probe.add(&service, 1)?;
    probe.lock()?;
    let before = entries::attempts();
    let list = entries::measured(|| {
        entries::list(&probe.keychain, &service).map(|all| format!("{} entry", all.len()))
    });
    tally.expect("listing", &list, "done");
    let read = entries::read(&probe.keychain, &service, &account(1));
    tally.expect("reading", &read, "Locked");
    let add = entries::add(&probe.keychain, &service, &account(2), SECRET);
    tally.expect("adding", &add, "Locked");
    let remove = entries::remove(&probe.keychain, &service, Some(&account(1)));
    tally.note("removing", &remove.show());
    let unlock = entries::measured(|| probe.keychain.unlock(None).map(|()| "-".to_owned()));
    tally.expect("unlocking without a password", &unlock, "Locked");
    tally.note("questions that were wanted meanwhile", &asked_since(before));
    let unlock = entries::measured(|| {
        let result = probe.keychain.unlock(Some(PASSWORD));
        result.map(|()| "-".to_owned())
    });
    tally.expect("unlocking with its password", &unlock, "done");
    Ok(())
}

/// Does one part; an error there ends only that part.
fn part(tally: &mut Tally, name: &str, what: impl FnOnce(&mut Tally) -> Answer) {
    if let Err(error) = what(tally) {
        tally.open(name, &format!("stopped: {error}"));
    }
}

fn silent(folder: &Path, other: &Path, tally: &mut Tally) -> Answer {
    let keychains = security(&["list-keychains"])?;
    let mut probe = Probe::new(folder, other)?;
    let same = security(&["list-keychains"])? == keychains;
    let text = if same { "no" } else { "YES" };
    tally.judge(
        "a new keychain file joins the user's search list",
        same,
        text,
    );
    {
        let _quiet = quiet()?;
        part(tally, "an entry of our own", |tally| {
            own_entry(&probe, tally)
        });
        part(tally, "the four questions", |tally| {
            four_questions(&probe, tally)
        });
    }
    // It switches them off itself, before it reads anything that is not ours.
    part(tally, "switched off midway", |tally| midway(&probe, tally));
    {
        let _quiet = quiet()?;
        part(tally, "after an update", |tally| {
            after_an_update(&probe, tally)
        });
        part(tally, "a bait", |tally| baits(&probe, tally));
        part(tally, "one or all", |tally| one_or_all(&probe, tally));
        part(tally, "a locked keychain", |tally| {
            locked(&mut probe, tally)
        });
    }
    security(&["delete-keychain", &probe.file])?;
    let same = security(&["list-keychains"])? == keychains;
    let text = if same { "yes" } else { "NO" };
    tally.judge("the user's search list is as before", same, text);
    Ok(())
}

// ---- With windows ----------------------------------------------------------------------------------------

/// Says what to press and leaves time to read it.
fn now(number: u32, what: &str) {
    println!("  NOW {number} of 7: {what}");
    std::thread::sleep(Duration::from_secs(4));
}

/// What a person's answer became.
fn answer(tally: &mut Tally, what: &str, outcome: &Outcome, product: &str) {
    // How long it takes is the person's affair.
    let right = sorted(outcome.code) == product;
    let text = format!("{} (expected: {product})", outcome.show());
    tally.judge(what, right, &text);
}

fn asking(folder: &Path, other: &Path, tally: &mut Tally) -> Answer {
    println!("== Questions on the screen. The password of the made-up keychain is: {PASSWORD}");
    let mut probe = Probe::new(folder, other)?;
    let service = Probe::service("ask");
    probe.add(&service, 1)?;
    probe.add(&service, 2)?;
    let (one, two) = (account(1), account(2));

    now(1, "press Deny. No second window may follow");
    let row = probe.by_other(&["row", &service, &one, &two], ANSWERED)?;
    answer(tally, "Deny", &row[0], "Dismissed");
    match row.get(1) {
        Some(next) => tally.expect(
            "  the next entry, questions switched off after it",
            next,
            "Locked",
        ),
        None => tally.open("  the next entry", "nothing was said"),
    }

    now(
        2,
        "type the password and press Allow (not Always Allow). If a second window comes, do it again",
    );
    let before = entries::attempts();
    let read = probe.by_other(&["read", &service, &one, "ask"], ANSWERED)?;
    answer(tally, "Allow", &read[0], "done");
    tally.note("  questions for it", &asked_since(before));

    now(
        3,
        "type the password and press Always Allow. If a second window comes, do it again",
    );
    let before = entries::attempts();
    let read = probe.by_other(&["read", &service, &one, "ask"], ANSWERED)?;
    answer(tally, "Always Allow", &read[0], "done");
    tally.note(
        "  questions for it (0: Allow had been remembered)",
        &asked_since(before),
    );
    let read = probe.by_other(&["read", &service, &one, "quiet"], SILENT)?;
    tally.expect(
        "  then the same version, questions switched off",
        &read[0],
        "done",
    );
    {
        let _quiet = quiet()?;
        let read = entries::read(&probe.keychain, &service, &one);
        tally.expect("  and we, who made the entry", &read, "done");
    }

    probe.lock()?;
    now(4, "the keychain is locked: press Cancel");
    let read = entries::read(&probe.keychain, &service, &one);
    answer(tally, "reading while locked, Cancel", &read, "Dismissed");

    probe.lock()?;
    now(5, "the keychain is locked: press Cancel once more");
    let add = entries::add(&probe.keychain, &service, &account(3), SECRET);
    answer(tally, "adding while locked, Cancel", &add, "Dismissed");

    probe.lock()?;
    now(6, "the keychain is locked: press Cancel once more");
    let unlock = entries::measured(|| probe.keychain.unlock(None).map(|()| "-".to_owned()));
    answer(tally, "unlocking, Cancel", &unlock, "Dismissed");

    probe.lock()?;
    now(7, "the keychain is locked: type the password");
    let unlock = entries::measured(|| probe.keychain.unlock(None).map(|()| "-".to_owned()));
    answer(tally, "unlocking, the password", &unlock, "done");
    security(&["delete-keychain", &probe.file])?;
    Ok(())
}

// ---- In the user's own keychain --------------------------------------------------------------------------

/// Removes every entry of ours; how many are left.
fn clean() -> Result<usize, Box<dyn Error>> {
    let keychain = entries::open("default")?;
    for name in entries::list(&keychain, SERVICE)? {
        entries::remove(&keychain, SERVICE, Some(&name));
    }
    Ok(entries::list(&keychain, SERVICE)?.len())
}

fn in_the_login_keychain(other: &Path, tally: &mut Tally) -> Answer {
    println!("== One made-up entry in the user's default keychain, questions switched off");
    let _quiet = quiet()?;
    clean()?;
    let result = (|| -> Answer {
        let keychain = entries::open("default")?;
        let add = entries::add(&keychain, SERVICE, &account(1), SECRET);
        if sorted(add.code) != "done" {
            tally.open("adding", &format!("{}; is it locked?", add.show()));
            return Ok(());
        }
        tally.expect("adding", &add, "done");
        let read = entries::read(&keychain, SERVICE, &account(1));
        tally.expect("reading", &read, "done");
        let read = other_does(
            other,
            "default",
            &["read", SERVICE, &account(1), "quiet"],
            SILENT,
        )?;
        tally.expect("the next version reads it", &read[0], "Locked");
        let remove = other_does(other, "default", &["remove", SERVICE, &account(1)], SILENT)?;
        tally.expect("the next version removes it", &remove[0], "done");
        Ok(())
    })();
    let left = clean()?;
    tally.judge(
        "nothing of ours is left",
        left == 0,
        &format!("{left} entries"),
    );
    result
}

// ---- Roles -----------------------------------------------------------------------------------------------

/// What the other version does; one line for each thing.
fn role(arguments: &[&str]) -> Answer {
    let lines = match arguments {
        ["read", file, service, account, how] => {
            let _quiet = (*how == "quiet").then(quiet).transpose()?;
            vec![entries::read(&entries::open(file)?, service, account)]
        }
        ["row", file, service, first, second] => {
            let keychain = entries::open(file)?;
            let one = entries::read(&keychain, service, first);
            let _quiet = quiet()?;
            vec![one, entries::read(&keychain, service, second)]
        }
        ["add", file, service, account] => {
            let _quiet = quiet()?;
            vec![entries::add(
                &entries::open(file)?,
                service,
                account,
                SECRET,
            )]
        }
        ["remove", file, service, account] => {
            let _quiet = quiet()?;
            vec![entries::remove(
                &entries::open(file)?,
                service,
                Some(account),
            )]
        }
        ["list", file, service] => {
            let _quiet = quiet()?;
            let keychain = entries::open(file)?;
            vec![entries::measured(|| {
                entries::list(&keychain, service).map(|all| all.len().to_string())
            })]
        }
        _ => return Err("usage: see the head of main.rs".into()),
    };
    for line in lines {
        println!("{}", line.line());
    }
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let ["run", folder, other, mode] = arguments[..] else {
        if let Err(error) = role(&arguments) {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    };
    let (folder, other) = (Path::new(folder), Path::new(other));
    // Started by `open`, so nobody sees what is printed.
    match File::create(folder.join("said.txt")) {
        // SAFETY: 1 and 2 are this program's own, and the file is open.
        Ok(file) => unsafe {
            libc::dup2(file.as_raw_fd(), 1);
            libc::dup2(file.as_raw_fd(), 2);
        },
        Err(_) => std::process::exit(2),
    }
    let limit = if mode == "ask" { 15 * 60 } else { 4 * 60 };
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(limit));
        println!("== SUMMARY: stopped after {limit} s, as something did not end | NOT ANSWERED");
        // Another thread may hang inside Apple's library, so nothing is tidied here; run.sh does it.
        // SAFETY: ends the process.
        unsafe { libc::_exit(3) };
    });
    let mut tally = Tally::default();
    part(&mut tally, mode, |tally| match mode {
        "quiet" => silent(folder, other, tally),
        "ask" => asking(folder, other, tally),
        "login" => in_the_login_keychain(other, tally),
        "clean" => {
            let _quiet = quiet()?;
            let left = clean()?;
            tally.judge(
                "nothing of ours is left",
                left == 0,
                &format!("{left} entries"),
            );
            Ok(())
        }
        _ => Err("quiet, ask, login or clean".into()),
    });
    println!(
        "== SUMMARY: {} answered, {} of them different from the design, {} not answered",
        tally.answered, tally.different, tally.unanswered
    );
    std::process::exit(i32::from(tally.unanswered > 0));
}
