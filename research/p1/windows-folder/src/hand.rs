//! A worker and the questions to it.

use std::os::windows::io::OwnedHandle;
use std::time::Duration;

use windows_lock::container::Container;
use windows_lock::layers::Layers;
use windows_lock::lock::{Line, PATIENCE};
use windows_lock::spawn::{Program, Worker};
use windows_lock::win::{Failure, Result, describe, raw};

/// Both workers' programs: one starts with the whole lock, the other, the control, with none.
pub struct Programs {
    pub locked: Program,
    pub free: Program,
    pub container: Container,
}

impl Programs {
    pub fn new(container: Container) -> Result<Self> {
        let path = std::env::current_exe()
            .map_err(|error| Failure::of("where this program is", &error))?
            .with_file_name("windows-folder-worker.exe");
        let program = |layers: &Layers| Program::new(&path, layers, &container);
        Ok(Self {
            locked: program(&Layers::full())?,
            free: program(&Layers::none())?,
            container,
        })
    }

    pub fn locked(&self) -> Result<Hand> {
        Hand::start(&self.locked)
    }

    pub fn free(&self) -> Result<Hand> {
        Hand::start(&self.free)
    }

    /// What the system says against the lock of a worker; empty if it holds.
    pub fn faults(&self, hand: &Hand) -> Vec<String> {
        hand.worker
            .inspect(&self.locked.layers, &self.container)
            .into_iter()
            .filter(|line| !line.good)
            .map(|line| format!("{}: {}", line.name, line.text))
            .collect()
    }
}

/// Dropping it ends a locked worker at once, with its job; a free one sees the end of its channel.
pub struct Hand {
    worker: Worker,
}

impl Hand {
    fn start(program: &Program) -> Result<Self> {
        let mut hand = Self {
            worker: program.spawn("")?,
        };
        hand.hear("ready")?;
        Ok(hand)
    }

    /// Copies a file's handle into the worker, with the same rights. The number is the handle's there.
    pub fn give(&self, file: &OwnedHandle) -> Result<usize> {
        // The product gives its worker a copy, and keeps the first itself.
        let handed = file
            .try_clone()
            .map_err(|error| Failure::of("DuplicateHandle", &error))?;
        self.worker.give(raw(&handed), None)
    }

    /// Tells it to do one thing with one handle, or one place in its memory.
    pub fn ask(&mut self, verb: &str, number: usize, more: &str) -> Result<String> {
        self.worker
            .channel
            .send(&format!("{verb}|{number}|{more}"))?;
        self.hear("answer")
    }

    /// The same, for an answer that is a number.
    pub fn number(&mut self, verb: &str, number: usize) -> Result<usize> {
        self.ask(verb, number, "")?
            .parse()
            .map_err(|_| Failure::new("its answer is no number", u32::MAX))
    }

    fn hear(&mut self, wanted: &str) -> Result<String> {
        loop {
            let Some(text) = self.worker.channel.line(PATIENCE)? else {
                let code = self.worker.wait(Duration::from_secs(5));
                let end = code.map_or("closed its channel".to_owned(), |code| {
                    format!("ended with {}", describe(code))
                });
                return Err(Failure::new(format!("the worker {end}"), u32::MAX));
            };
            let Some((kind, line)) = Line::from_wire(&text) else {
                return Err(Failure::new("the worker said something odd", u32::MAX));
            };
            if kind == wanted {
                return match line.code {
                    Some(code) => Err(Failure::new(line.text, code)),
                    None => Ok(line.text),
                };
            }
        }
    }
}
