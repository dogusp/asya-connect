//! S10: does one thing with the network and says when it was done, so that whoever sits at the computer can write
//! down what the system asked meanwhile, and under which name.
//!
//! `loopback`, `everyone`: listens for two minutes, on 127.0.0.1 or on all addresses, and says who came (only
//! that somebody did). `connect ADDRESS:PORT`: connects to a computer in the local network. With `--to FILE`
//! before it the lines go into a file, for a start from the Finder.

use std::fs::File;
use std::io::{ErrorKind, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const LISTENS: Duration = Duration::from_secs(120);

struct Say {
    to: Box<dyn Write>,
    began: Instant,
}

impl Say {
    fn line(&mut self, text: &str) {
        let seconds = self.began.elapsed().as_secs_f64();
        let _ = writeln!(self.to, "{seconds:6.1} s  {text}");
        let _ = self.to.flush();
    }
}

fn listen(say: &mut Say, address: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind((address, 0))?;
    let port = listener.local_addr()?.port();
    say.line(&format!(
        "listens at {address}, port {port}: connect from here, and from another computer"
    ));
    listener.set_nonblocking(true)?;
    let end = Instant::now() + LISTENS;
    while Instant::now() < end {
        match listener.accept() {
            Ok((_, from)) if from.ip().is_loopback() => {
                say.line("somebody came from this computer")
            }
            Ok(_) => say.line("somebody came over the network"),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error),
        }
    }
    say.line("closed");
    Ok(())
}

fn connect(say: &mut Say, address: &str) -> std::io::Result<()> {
    let address: SocketAddr = address.parse().map_err(std::io::Error::other)?;
    for attempt in 1..=3 {
        say.line(&format!("connects, attempt {attempt}"));
        // Without the address, which is somebody's.
        match TcpStream::connect_timeout(&address, Duration::from_secs(30)) {
            Ok(_) => {
                say.line("connected");
                return Ok(());
            }
            Err(error) => say.line(&format!(
                "refused: {:?}, {:?}",
                error.kind(),
                error.raw_os_error()
            )),
        }
        // Time to answer the system's question.
        std::thread::sleep(Duration::from_secs(10));
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let mut words: Vec<&str> = words.iter().map(String::as_str).collect();
    let mut to: Box<dyn Write> = Box::new(std::io::stdout());
    if let ["--to", file, ..] = words[..] {
        to = Box::new(File::create(file)?);
        words.drain(..2);
    }
    let mut say = Say {
        to,
        began: Instant::now(),
    };
    let done = match words[..] {
        ["loopback"] => listen(&mut say, "127.0.0.1"),
        ["everyone"] => listen(&mut say, "0.0.0.0"),
        ["connect", address] => connect(&mut say, address),
        _ => Err(std::io::Error::other("use run.sh")),
    };
    if let Err(error) = &done {
        say.line(&format!(
            "failed: {:?}, {:?}",
            error.kind(),
            error.raw_os_error()
        ));
    }
    done
}
