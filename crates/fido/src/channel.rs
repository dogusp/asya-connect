//! CTAPHID (CTAP 2.1, section 11.2): messages to and from one key, in reports of 64 bytes.
//!
//! A [`Channel`] has at most one request on its way. [`Channel::poll`] never waits longer than it is told,
//! so that one thread can wait on several keys at once, notice a cancel in between, and never hangs on a key
//! that sends nothing, or keep-alives for ever.

use std::time::{Duration, Instant};

use crate::cancel::Cancel;
use crate::request;

/// The longest report a key may have: 64 bytes over USB at full speed.
pub(crate) const MAX_REPORT: usize = 64;
/// The shortest that carries anything.
const MIN_REPORT: usize = 8;
/// The longest message there is: one report of the first kind and 128 of the second (section 11.2.4).
pub(crate) const MAX_MESSAGE: usize = MAX_REPORT - 7 + 128 * (MAX_REPORT - 5);

const BROADCAST: u32 = 0xffff_ffff;

const INIT: u8 = 0x06;
const CBOR: u8 = 0x10;
const CANCEL: u8 = 0x11;
const KEEPALIVE: u8 = 0x3b;
const ERROR: u8 = 0x3f;
/// Set in the first report of a message.
const FIRST: u8 = 0x80;

/// In the answer to INIT: the key speaks CTAP2.
const CAPABILITY_CBOR: u8 = 0x04;
/// Errors of CTAPHID (section 11.2.9.1.6).
const ERR_CHANNEL_BUSY: u8 = 0x06;

/// One key as the system gives it: whole reports in and out, without a report number.
pub(crate) trait Device {
    /// How long its reports are.
    fn lengths(&self) -> (usize, usize);

    /// Sends one report of the output length.
    fn write(&mut self, report: &[u8]) -> Result<(), DeviceError>;

    /// Waits up to `wait` for a report and gives its length; `None` when none came.
    fn read(
        &mut self,
        report: &mut [u8; MAX_REPORT],
        wait: Duration,
    ) -> Result<Option<usize>, DeviceError>;
}

/// Why a report could not be sent or received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeviceError {
    /// The key is no longer there.
    Gone,
    /// The system's own error number.
    System(i32),
}

/// Why there is no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trouble {
    Device(DeviceError),
    /// It did not answer in time.
    Silent,
    Cancelled,
    /// Another program's request keeps the key busy.
    Busy,
    Random,
    Misbehaves(&'static str),
}

impl From<DeviceError> for Trouble {
    fn from(error: DeviceError) -> Self {
        Self::Device(error)
    }
}

/// What a wait brought.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Polled {
    /// Nothing yet.
    Nothing,
    /// The key is still at it.
    Alive,
    /// The whole answer.
    Answer(Vec<u8>),
}

/// An answer that is still coming in.
struct Incoming {
    command: u8,
    length: usize,
    data: Vec<u8>,
    sequence: u8,
}

/// A conversation with one key.
pub(crate) struct Channel<D> {
    device: D,
    id: u32,
    cbor: bool,
    incoming: Option<Incoming>,
    /// The request on its way, kept to send it again when the key was busy.
    request: Option<Vec<u8>>,
    /// When to send it again.
    again: Option<Instant>,
}

/// How long to leave a busy key alone.
const BUSY_PAUSE: Duration = Duration::from_millis(100);
/// How long a wait for a key lasts at most before a cancel is looked for.
pub(crate) const SLICE: Duration = Duration::from_millis(50);
/// How long a key that was told to cancel gets to answer.
const CANCEL_WAIT: Duration = Duration::from_millis(500);

impl<D: Device> Channel<D> {
    /// Gets a channel of its own from the key, by `deadline`.
    pub(crate) fn open(device: D, deadline: Instant, cancel: &Cancel) -> Result<Self, Trouble> {
        let (input, output) = device.lengths();
        if !(MIN_REPORT..=MAX_REPORT).contains(&input)
            || !(MIN_REPORT..=MAX_REPORT).contains(&output)
        {
            return Err(Trouble::Misbehaves("the length of its reports"));
        }
        let mut channel = Self {
            device,
            id: BROADCAST,
            cbor: false,
            incoming: None,
            request: None,
            again: None,
        };
        let nonce: [u8; 8] = request::random().map_err(|_| Trouble::Random)?;
        channel.send(INIT, &nonce)?;
        loop {
            // Answers to other programs' INITs come in on the same channel: the nonce tells ours.
            let Some((command, answer)) = channel.message(SLICE)? else {
                if cancel.is_cancelled() {
                    return Err(Trouble::Cancelled);
                }
                if Instant::now() >= deadline {
                    return Err(Trouble::Silent);
                }
                continue;
            };
            if command == INIT
                && let Some(rest) = answer.strip_prefix(&nonce)
            {
                let [
                    a,
                    b,
                    c,
                    d,
                    _version,
                    _major,
                    _minor,
                    _build,
                    capabilities,
                    ..,
                ] = *rest
                else {
                    return Err(Trouble::Misbehaves("its answer to INIT"));
                };
                let id = u32::from_be_bytes([a, b, c, d]);
                if id == 0 || id == BROADCAST {
                    return Err(Trouble::Misbehaves("its channel number"));
                }
                channel.id = id;
                channel.cbor = capabilities & CAPABILITY_CBOR != 0;
                return Ok(channel);
            }
            if Instant::now() >= deadline {
                return Err(Trouble::Silent);
            }
        }
    }

    /// Whether the key speaks CTAP2 at all.
    pub(crate) fn speaks_ctap2(&self) -> bool {
        self.cbor
    }

    /// Sends a CTAP2 request; its answer comes from [`poll`](Self::poll).
    pub(crate) fn start(&mut self, request: Vec<u8>) -> Result<(), Trouble> {
        self.incoming = None;
        self.again = None;
        self.send(CBOR, &request)?;
        self.request = Some(request);
        Ok(())
    }

    /// Waits up to `wait` for the answer to the request on its way.
    pub(crate) fn poll(&mut self, wait: Duration) -> Result<Polled, Trouble> {
        if let Some(again) = self.again {
            let left = again.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                std::thread::sleep(left.min(wait));
                return Ok(Polled::Nothing);
            }
            self.again = None;
            if let Some(request) = self.request.take() {
                self.start(request)?;
            }
        }
        match self.message(wait)? {
            None => Ok(Polled::Nothing),
            Some((KEEPALIVE, _)) => Ok(Polled::Alive),
            Some((CBOR, answer)) => {
                self.request = None;
                Ok(Polled::Answer(answer))
            }
            Some((ERROR, error)) if error.first() == Some(&ERR_CHANNEL_BUSY) => {
                self.again = Some(Instant::now() + BUSY_PAUSE);
                Ok(Polled::Nothing)
            }
            Some((ERROR, _)) => Err(Trouble::Misbehaves("an error of its channel")),
            Some(_) => Err(Trouble::Misbehaves("an answer to nothing asked")),
        }
    }

    /// Whether a request waits for the key to become free.
    pub(crate) fn is_waiting_for_others(&self) -> bool {
        self.again.is_some()
    }

    /// Sends a request and waits for its answer until `deadline`.
    pub(crate) fn ask(
        &mut self,
        request: Vec<u8>,
        deadline: Instant,
        cancel: &Cancel,
    ) -> Result<Vec<u8>, Trouble> {
        self.start(request)?;
        loop {
            if cancel.is_cancelled() {
                self.cancel();
                return Err(Trouble::Cancelled);
            }
            if Instant::now() >= deadline {
                let busy = self.is_waiting_for_others();
                self.cancel();
                return Err(if busy { Trouble::Busy } else { Trouble::Silent });
            }
            if let Polled::Answer(answer) = self.poll(SLICE)? {
                return Ok(answer);
            }
        }
    }

    /// Ends the request on its way, if there is one, so that the key stops asking for a touch. The key
    /// answers the request itself, which is waited for shortly and thrown away. What goes wrong is not told:
    /// nothing is wanted from the key any more.
    pub(crate) fn cancel(&mut self) {
        let waiting = self.again.take().is_some();
        if self.request.take().is_none() || waiting || self.send(CANCEL, &[]).is_err() {
            return;
        }
        let deadline = Instant::now() + CANCEL_WAIT;
        while Instant::now() < deadline {
            match self.message(SLICE) {
                Ok(None | Some((KEEPALIVE, _))) => {}
                Ok(Some(_)) | Err(_) => return,
            }
        }
    }

    /// Sends one message, cut into reports.
    fn send(&mut self, command: u8, data: &[u8]) -> Result<(), Trouble> {
        let (_, length) = self.device.lengths();
        let too_long = Trouble::Misbehaves("a request too long for its channel");
        let count = u16::try_from(data.len()).map_err(|_| too_long)?;
        let (first, mut rest) = data.split_at(data.len().min(length - 7));
        if rest.len().div_ceil(length - 5) > 128 {
            return Err(too_long);
        }
        let mut report = Vec::with_capacity(length);
        report.extend(self.id.to_be_bytes());
        report.push(command | FIRST);
        report.extend(count.to_be_bytes());
        report.extend(first);
        report.resize(length, 0);
        self.device.write(&report)?;
        let mut sequence = 0u8;
        while !rest.is_empty() {
            let (part, after) = rest.split_at(rest.len().min(length - 5));
            report.clear();
            report.extend(self.id.to_be_bytes());
            report.push(sequence);
            report.extend(part);
            report.resize(length, 0);
            self.device.write(&report)?;
            rest = after;
            sequence += 1;
        }
        Ok(())
    }

    /// Waits up to `wait` for one report, and gives the message it completes. Reports of other channels are
    /// other programs', and are passed over.
    fn message(&mut self, wait: Duration) -> Result<Option<(u8, Vec<u8>)>, Trouble> {
        let mut report = [0; MAX_REPORT];
        let Some(length) = self.device.read(&mut report, wait)? else {
            return Ok(None);
        };
        let (input, _) = self.device.lengths();
        let report = report
            .get(..length)
            .filter(|_| length == input)
            .ok_or(Trouble::Misbehaves("the length of a report"))?;
        let Some((channel, [kind, body @ ..])) = report.split_first_chunk::<4>() else {
            return Err(Trouble::Misbehaves("the length of a report"));
        };
        if u32::from_be_bytes(*channel) != self.id {
            return Ok(None);
        }
        let incoming = if kind & FIRST != 0 {
            let Some((count, data)) = body.split_first_chunk::<2>() else {
                return Err(Trouble::Misbehaves("the length of a report"));
            };
            let length = usize::from(u16::from_be_bytes(*count));
            if length > MAX_MESSAGE {
                return Err(Trouble::Misbehaves("an answer that is too long"));
            }
            // A keep-alive between the parts of an answer is not one of them.
            let command = kind & !FIRST;
            if self.incoming.is_some() && command == KEEPALIVE {
                return Ok(Some((KEEPALIVE, Vec::new())));
            }
            Incoming {
                command,
                length,
                data: data.get(..length).unwrap_or(data).to_vec(),
                sequence: 0,
            }
        } else {
            // What is left of an answer that was given up is passed over.
            let Some(mut incoming) = self.incoming.take() else {
                return Ok(None);
            };
            if *kind != incoming.sequence {
                return Err(Trouble::Misbehaves("the order of its reports"));
            }
            let missing = incoming.length - incoming.data.len();
            incoming
                .data
                .extend_from_slice(body.get(..missing).unwrap_or(body));
            incoming.sequence += 1;
            incoming
        };
        if incoming.data.len() == incoming.length {
            return Ok(Some((incoming.command, incoming.data)));
        }
        self.incoming = Some(incoming);
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use proptest::prelude::*;

    use super::*;

    /// A key that says what it was told to say, whatever it is asked. INIT is answered as it should be.
    struct Script {
        says: VecDeque<Vec<u8>>,
        written: Vec<Vec<u8>>,
        init: bool,
    }

    const ID: [u8; 4] = [0, 0, 0, 7];

    fn report(id: [u8; 4], rest: &[u8]) -> Vec<u8> {
        let mut report = id.to_vec();
        report.extend_from_slice(rest);
        report.resize(64, 0);
        report
    }

    impl Device for Script {
        fn lengths(&self) -> (usize, usize) {
            (64, 64)
        }

        fn write(&mut self, report_: &[u8]) -> Result<(), DeviceError> {
            self.written.push(report_.to_vec());
            if !self.init {
                self.init = true;
                let mut answer = vec![INIT | FIRST, 0, 17];
                answer.extend_from_slice(&report_[7..15]);
                answer.extend_from_slice(&ID);
                answer.extend_from_slice(&[2, 5, 4, 3, CAPABILITY_CBOR]);
                self.says.push_front(report([0xff; 4], &answer));
            }
            Ok(())
        }

        fn read(
            &mut self,
            report: &mut [u8; MAX_REPORT],
            _wait: Duration,
        ) -> Result<Option<usize>, DeviceError> {
            let Some(says) = self.says.pop_front() else {
                return Ok(None);
            };
            let length = says.len().min(MAX_REPORT);
            report[..length].copy_from_slice(&says[..length]);
            Ok(Some(says.len()))
        }
    }

    fn channel(says: Vec<Vec<u8>>) -> Channel<Script> {
        let script = Script {
            says: VecDeque::new(),
            written: Vec::new(),
            init: false,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut channel = Channel::open(script, deadline, &Cancel::new()).unwrap();
        channel.device.says = says.into();
        channel
    }

    /// The answer to one request, with no more than a short wait.
    fn answer(says: Vec<Vec<u8>>) -> Result<Vec<u8>, Trouble> {
        let deadline = Instant::now() + Duration::from_millis(20);
        channel(says).ask(vec![4], deadline, &Cancel::new())
    }

    #[test]
    fn a_request_is_cut_into_reports_and_an_answer_put_together() {
        let mut channel = channel(Vec::new());
        assert!(channel.speaks_ctap2());
        let request: Vec<u8> = (0..130).collect();
        channel.start(request.clone()).unwrap();
        let written = &channel.device.written[1..];
        assert_eq!(written.len(), 3);
        assert_eq!(written[0][..7], [0, 0, 0, 7, 0x90, 0, 130]);
        assert_eq!(written[0][7..], request[..57]);
        assert_eq!(written[1][..5], [0, 0, 0, 7, 0]);
        assert_eq!(written[1][5..], request[57..116]);
        assert_eq!(written[2][..5], [0, 0, 0, 7, 1]);
        assert_eq!(written[2][5..19], request[116..]);
        assert!(written[2][19..].iter().all(|byte| *byte == 0));

        channel.device.says = [
            report(ID, &[&[KEEPALIVE | FIRST, 0, 1, 1][..]].concat()),
            // Another program's.
            report([0, 0, 0, 9], &[CBOR | FIRST, 0, 1, 9]),
            report(ID, &[&[CBOR | FIRST, 0, 130][..], &request[..57]].concat()),
            report(ID, &[KEEPALIVE | FIRST, 0, 1, 2]),
            report(ID, &[&[0][..], &request[57..116]].concat()),
            report(ID, &[&[1][..], &request[116..]].concat()),
        ]
        .into();
        let mut seen = Vec::new();
        for _ in 0..6 {
            seen.push(channel.poll(Duration::ZERO).unwrap());
        }
        assert_eq!(seen[0], Polled::Alive);
        assert_eq!(seen[3], Polled::Alive);
        assert_eq!(seen[5], Polled::Answer(request));
    }

    #[test]
    fn the_longest_message_fits_and_a_longer_one_does_not() {
        let mut channel = channel(Vec::new());
        channel.start(vec![1; MAX_MESSAGE]).unwrap();
        assert_eq!(channel.device.written.len(), 1 + 129);
        assert_eq!(channel.device.written[129][4], 127);
        assert!(channel.start(vec![1; MAX_MESSAGE + 1]).is_err());
        assert!(channel.start(vec![1; 70_000]).is_err());
    }

    #[test]
    fn answers_out_of_order_are_refused() {
        let first = report(ID, &[CBOR | FIRST, 0, 130]);
        for bad in [
            vec![first.clone(), report(ID, &[1])],
            vec![first.clone(), report(ID, &[0]), report(ID, &[0])],
            vec![report(ID, &[CBOR | FIRST, 0xff, 0xff])],
            vec![report(ID, &[ERROR | FIRST, 0, 1, 0x7f])],
            vec![report(ID, &[0x01 | FIRST, 0, 1, 0])],
            vec![vec![0, 0, 0, 7, CBOR | FIRST, 0, 1]],
            vec![vec![0; 65]],
            vec![vec![]],
        ] {
            assert!(
                matches!(answer(bad.clone()), Err(Trouble::Misbehaves(_))),
                "{bad:02x?}"
            );
        }
        // A part of an answer nobody began is an old one's.
        assert_eq!(answer(vec![report(ID, &[5])]), Err(Trouble::Silent));
        // A new answer takes the place of one that was not finished.
        assert_eq!(
            answer(vec![first, report(ID, &[CBOR | FIRST, 0, 1, 42])]),
            Ok(vec![42])
        );
    }

    #[test]
    fn a_key_that_only_keeps_alive_is_given_up() {
        let says = vec![report(ID, &[KEEPALIVE | FIRST, 0, 1, 2]); 100_000];
        let mut channel = channel(says);
        let deadline = Instant::now() + Duration::from_millis(20);
        assert_eq!(
            channel.ask(vec![4], deadline, &Cancel::new()),
            Err(Trouble::Silent)
        );
        // It was told to stop.
        assert!(
            channel
                .device
                .written
                .iter()
                .any(|report| report[4] == CANCEL | FIRST)
        );
    }

    #[test]
    fn a_cancel_reaches_the_key() {
        let cancel = Cancel::new();
        cancel.cancel();
        let mut channel = channel(vec![report(ID, &[CBOR | FIRST, 0, 1, 0x2d])]);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            channel.ask(vec![4], deadline, &cancel),
            Err(Trouble::Cancelled)
        );
        assert_eq!(channel.device.written.last().unwrap()[4], CANCEL | FIRST);
        // The answer to what was cancelled was taken, and is not the next one's.
        assert!(channel.device.says.is_empty());
    }

    #[test]
    fn a_busy_key_is_asked_again() {
        let busy = report(ID, &[ERROR | FIRST, 0, 1, ERR_CHANNEL_BUSY]);
        let good = report(ID, &[CBOR | FIRST, 0, 1, 0]);
        let mut channel = channel(vec![busy.clone(), good]);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(channel.ask(vec![4], deadline, &Cancel::new()), Ok(vec![0]));
        // INIT, the request, and the request again.
        assert_eq!(channel.device.written.len(), 3);
        assert_eq!(answer(vec![busy]), Err(Trouble::Busy));
    }

    proptest! {
        /// Whatever a key sends, there is an answer or an error, and no answer is longer than one can be.
        #[test]
        fn hostile_reports(says in proptest::collection::vec(
            (any::<bool>(), proptest::collection::vec(any::<u8>(), 0..70)), 0..20,
        )) {
            let says: Vec<_> = says
                .into_iter()
                .map(|(ours, bytes)| if ours { report(ID, &bytes)[..64].to_vec() } else { bytes })
                .collect();
            let count = says.len();
            let mut channel = channel(says);
            channel.start(vec![4]).unwrap();
            for _ in 0..=count {
                match channel.poll(Duration::ZERO) {
                    Ok(Polled::Answer(answer)) => prop_assert!(answer.len() <= MAX_MESSAGE),
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    }
}
