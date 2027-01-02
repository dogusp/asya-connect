//! What is done at the far end of a connection: by the locked worker through two pipes, and by the main
//! process itself through the socket, to compare.
#![cfg(windows)]

use std::io::{Error, Result};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const BLOCK: usize = 64 * 1024;

/// How much goes each way in the two half closes.
pub const HALF: u64 = 1024 * 1024;

/// The first byte on a connection tells the server what to do; eight bytes with a number follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    /// The server sends, then closes.
    Down,
    /// The worker sends, then closes.
    Up,
    /// Both at the same time.
    Both,
    /// One byte there and back, again and again.
    Ping,
    /// The server sends and closes its half; only then the worker sends.
    ServerFirst,
    /// The worker sends and closes its half; only then the server sends.
    WorkerFirst,
}

impl Job {
    pub const ALL: [Self; 6] = [
        Self::Down,
        Self::Up,
        Self::Both,
        Self::Ping,
        Self::ServerFirst,
        Self::WorkerFirst,
    ];

    pub fn letter(self) -> char {
        match self {
            Self::Down => 'D',
            Self::Up => 'U',
            Self::Both => 'B',
            Self::Ping => 'P',
            Self::ServerFirst => 'S',
            Self::WorkerFirst => 'W',
        }
    }

    pub fn of(letter: char) -> Option<Self> {
        Self::ALL.into_iter().find(|job| job.letter() == letter)
    }

    /// Bytes the server gets, and bytes it sends, for this number.
    pub fn bytes(self, number: u64) -> (u64, u64) {
        match self {
            Self::Down => (0, number),
            Self::Up => (number, 0),
            _ => (number, number),
        }
    }
}

/// Reads to the end and says how much came.
async fn drain(mut from: impl AsyncRead + Unpin) -> Result<u64> {
    let (mut room, mut all) = (vec![0_u8; BLOCK], 0);
    loop {
        match from.read(&mut room).await? {
            0 => return Ok(all),
            count => all += count as u64,
        }
    }
}

/// Writes this much and closes: both a pipe's end and a socket's writing half are closed by dropping them.
async fn fill(mut to: impl AsyncWrite + Unpin, number: u64) -> Result<()> {
    let block = vec![0x5A_u8; BLOCK];
    let mut left = number;
    while left > 0 {
        let count = left.min(BLOCK as u64) as usize;
        to.write_all(&block[..count]).await?;
        left -= count as u64;
    }
    Ok(())
}

/// Does the job. The answer: was everything right, and what there is to say.
pub async fn work<D, U>(job: Job, number: u64, mut down: D, mut up: U) -> Result<(bool, String)>
where
    D: AsyncRead + Unpin + Send + 'static,
    U: AsyncWrite + Unpin + Send + 'static,
{
    let came = match job {
        Job::Down => {
            let came = drain(down).await?;
            drop(up);
            came
        }
        Job::Up | Job::WorkerFirst => {
            fill(up, number).await?;
            drain(down).await?
        }
        Job::ServerFirst => {
            let came = drain(down).await?;
            fill(up, number).await?;
            came
        }
        Job::Both => {
            let filling = tokio::spawn(fill(up, number));
            let came = drain(down).await?;
            filling.await.map_err(Error::other)??;
            came
        }
        Job::Ping => {
            let mut times = Vec::with_capacity(number as usize);
            let mut byte = [0_u8; 1];
            for _ in 0..number {
                let start = Instant::now();
                up.write_all(&byte).await?;
                down.read_exact(&mut byte).await?;
                times.push(start.elapsed());
            }
            drop(up);
            let rest = drain(down).await?;
            times.sort();
            let at = |part: usize| {
                times
                    .get(times.len() * part / 100)
                    .map_or(0.0, |time| time.as_secs_f64() * 1e6)
            };
            return Ok((
                rest == 0,
                format!(
                    "one byte there and back: p50 {:.1} µs, p99 {:.1} µs",
                    at(50),
                    at(99)
                ),
            ));
        }
    };
    let expected = job.bytes(number).1;
    Ok((
        came == expected,
        format!("{came} of {expected} bytes came, then the end"),
    ))
}
