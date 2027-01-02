//! A security key in software for the tests: it speaks the real bytes, from CTAPHID reports to encrypted
//! answers, is as strict as a strict key, and can be told to be old, slow, hostile or pulled out.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use p256::SecretKey;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::cbor::{self, Map, Value, Writer, is_canonical};
use crate::channel::{Device, DeviceError, MAX_REPORT};
use crate::client::{Keys, OpenError};
use crate::error::FidoError;
use crate::pin::{Agreement, Protocol, point_of};
use crate::request::plain_name;

const INIT: u8 = 0x06;
const CBOR: u8 = 0x10;
const CANCEL: u8 = 0x11;
const KEEPALIVE: u8 = 0x3b;

/// What happens when the key wants to be touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Touch {
    /// After this many keep-alives.
    After(u32),
    Never,
    /// The key gives up with this status.
    Answer(u8),
}

/// One credential, and the key's two secrets for it.
struct Made {
    id: Vec<u8>,
    application: String,
    with_user: [u8; 32],
    without_user: [u8; 32],
    /// An SSH key: what it signs with, and whether it shows itself only to a verified user.
    ssh: Option<(SigningKey, bool)>,
}

/// Changes an answer before it is sent, by the command and how many of it came before.
pub(crate) type Tamper = Box<dyn FnMut(u8, u32, Vec<u8>) -> Vec<u8>>;

/// The key itself. What it is like may be changed before and between conversations.
pub(crate) struct Key {
    pub(crate) pin: Option<&'static str>,
    pub(crate) name: Option<&'static str>,
    pub(crate) tries: u32,
    /// Wrong PINs since it was plugged in.
    pub(crate) wrong_in_a_row: u32,
    pub(crate) versions: Vec<&'static str>,
    pub(crate) extensions: Vec<&'static str>,
    pub(crate) options: Vec<(&'static str, bool)>,
    /// As it lists them; empty for a key of CTAP 2.0, which doesn't.
    pub(crate) protocols: Vec<u64>,
    pub(crate) min_pin: Option<u64>,
    pub(crate) pin_must_change: bool,
    pub(crate) max_credential_id: Option<u64>,
    pub(crate) touch: Touch,
    pub(crate) plugged_in: bool,
    pub(crate) barred: Option<OpenError>,
    /// Taken out after this many more reports were written to it.
    pub(crate) leaves_after: Option<u32>,
    pub(crate) tamper: Option<Tamper>,
    /// The commands it got.
    pub(crate) commands: Vec<u8>,
    pub(crate) cancels: u32,
    pub(crate) touches: u32,
    /// The subcommand the last token was asked for with: 5, or 9 with permissions.
    pub(crate) token_kind: u64,
    made: Vec<Made>,
    agreement: SecretKey,
    token: Vec<u8>,
    /// What the token may still do: both bits for one without permissions.
    permissions: u64,
}

impl Key {
    /// A key of CTAP 2.1 with a PIN that is touched at once.
    pub(crate) fn new() -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(Self {
            pin: Some("2468"),
            name: None,
            tries: 8,
            wrong_in_a_row: 0,
            versions: vec!["U2F_V2", "FIDO_2_0", "FIDO_2_1"],
            extensions: vec!["credProtect", "hmac-secret"],
            options: vec![("rk", true), ("up", true), ("pinUvAuthToken", true)],
            protocols: vec![2, 1],
            min_pin: None,
            pin_must_change: false,
            max_credential_id: Some(128),
            touch: Touch::After(2),
            plugged_in: true,
            barred: None,
            leaves_after: None,
            tamper: None,
            commands: Vec::new(),
            cancels: 0,
            touches: 0,
            token_kind: 0,
            made: Vec::new(),
            agreement: secret_key(),
            token: Vec::new(),
            permissions: 0,
        }))
    }

    /// The same made like a key of CTAP 2.0.
    pub(crate) fn old() -> Rc<RefCell<Self>> {
        let key = Self::new();
        {
            let mut key = key.borrow_mut();
            key.versions = vec!["U2F_V2", "FIDO_2_0"];
            key.options = vec![("rk", true), ("up", true)];
            key.protocols = Vec::new();
            key.max_credential_id = None;
        }
        key
    }

    /// Puts an SSH key on it, as `ssh-keygen -t ecdsa-sk` does; `verifies` as with `-O verify-required`.
    /// Gives its handle and its public key.
    pub(crate) fn hold_ssh_key(
        &mut self,
        application: &str,
        verifies: bool,
    ) -> (Vec<u8>, VerifyingKey) {
        let signing = SigningKey::from(&secret_key());
        let public = *signing.verifying_key();
        let id = random::<64>().to_vec();
        self.made.push(Made {
            id: id.clone(),
            application: application.to_owned(),
            with_user: random(),
            without_user: random(),
            ssh: Some((signing, verifies)),
        });
        (id, public)
    }

    /// How many credentials it was ever asked to make and made.
    pub(crate) fn made(&self) -> usize {
        self.made.len()
    }

    /// Answers a whole request, as if it was touched where it has to be. The second is whether it has.
    fn answer(&mut self, request: &[u8]) -> (Vec<u8>, bool) {
        let (command, body) = request.split_first().expect("an empty request");
        self.commands.push(*command);
        assert!(request.len() <= 1200, "longer than a key takes");
        let (result, touch) = if body.is_empty() {
            match command {
                0x04 => (Ok(self.info()), false),
                0x0b if self.versions.contains(&"FIDO_2_1") => (Ok(Vec::new()), true),
                _ => (Err(0x01), false),
            }
        } else {
            assert!(is_canonical(body), "not canonical: {body:02x?}");
            let value = cbor::read(body).unwrap();
            let map = value.map().unwrap();
            match command {
                0x01 => self.make_credential(map),
                0x02 => self.get_assertion(map),
                0x06 => (self.client_pin(map), false),
                _ => (Err(0x01), false),
            }
        };
        let answer = match result {
            Ok(body) => [&[0][..], &body].concat(),
            Err(status) => vec![status],
        };
        (answer, touch)
    }

    fn info(&self) -> Vec<u8> {
        let lists = [(1, &self.versions), (2, &self.extensions)];
        let mut writer = Writer::default();
        let mut count = 5;
        count += u64::from(!self.protocols.is_empty());
        count += u64::from(self.max_credential_id.is_some());
        count += u64::from(self.pin_must_change);
        count += u64::from(self.min_pin.is_some());
        writer.map(count);
        for (key, list) in lists {
            writer.unsigned(key).array(list.len() as u64);
            for name in list {
                writer.text(name);
            }
        }
        writer.unsigned(3).bytes(&[0xaa; 16]);
        writer.unsigned(4).map(self.options.len() as u64 + 1);
        for (name, value) in &self.options {
            writer.text(name).bool(*value);
        }
        writer.text("clientPin").bool(self.pin.is_some());
        writer.unsigned(5).unsigned(1200);
        if !self.protocols.is_empty() {
            writer.unsigned(6).array(self.protocols.len() as u64);
            for protocol in &self.protocols {
                writer.unsigned(*protocol);
            }
        }
        if let Some(length) = self.max_credential_id {
            writer.unsigned(8).unsigned(length);
        }
        if self.pin_must_change {
            writer.unsigned(12).bool(true);
        }
        if let Some(length) = self.min_pin {
            writer.unsigned(13).unsigned(length);
        }
        writer.finish()
    }

    fn protocol(&self, number: Option<&Value<'_>>) -> Protocol {
        let number = number.map_or(1, |number| number.unsigned().unwrap());
        assert!(
            self.protocols.contains(&number) || (self.protocols.is_empty() && number == 1),
            "a protocol it doesn't have"
        );
        if number == 1 {
            Protocol::One
        } else {
            Protocol::Two
        }
    }

    fn client_pin(&mut self, map: &Map<'_>) -> Result<Vec<u8>, u8> {
        let protocol = self.protocol(map.number(1));
        let number = |key| map.number(key).and_then(Value::unsigned);
        let mut writer = Writer::default();
        match number(2).unwrap() {
            1 => {
                writer.map(2).unsigned(3).unsigned(self.tries.into());
                writer.unsigned(4).bool(self.wrong_in_a_row >= 3);
            }
            2 => {
                let ours =
                    Agreement::from_secret(protocol, &self.agreement, &self.agreement.public_key())
                        .unwrap();
                writer.map(1).unsigned(1);
                ours.write_point(&mut writer);
            }
            kind @ (5 | 9) => {
                if kind == 9 && !self.options.contains(&("pinUvAuthToken", true)) {
                    return Err(0x3e);
                }
                self.token_kind = kind;
                let pin = self.pin.ok_or(0x35)?;
                if self.tries == 0 {
                    return Err(0x32);
                }
                if self.wrong_in_a_row >= 3 {
                    return Err(0x34);
                }
                let theirs = point_of(map.number(3).unwrap().map().unwrap()).unwrap();
                let shared = Agreement::from_secret(protocol, &self.agreement, &theirs).unwrap();
                let hash = shared
                    .decrypt(map.number(6).unwrap().bytes().unwrap())
                    .unwrap();
                self.tries -= 1;
                if hash.as_slice() != &Sha256::digest(pin)[..16] {
                    self.agreement = secret_key();
                    self.wrong_in_a_row += 1;
                    return Err(match (self.tries, self.wrong_in_a_row) {
                        (0, _) => 0x32,
                        (_, 3) => 0x34,
                        _ => 0x31,
                    });
                }
                self.tries = 8;
                self.wrong_in_a_row = 0;
                if self.pin_must_change {
                    return Err(0x37);
                }
                self.permissions = if kind == 9 {
                    assert!(map.number(10).unwrap().text().is_some());
                    number(9).unwrap()
                } else {
                    3
                };
                self.token = random::<32>().to_vec();
                writer.map(1).unsigned(2);
                writer.bytes(&shared.encrypt(&self.token).unwrap());
            }
            _ => return Err(0x02),
        }
        Ok(writer.finish())
    }

    /// Whether a request carries the token's authentication, and the token may do this.
    fn is_authorised(
        &self,
        hash: &[u8],
        proof: Option<&Value<'_>>,
        protocol: Option<&Value<'_>>,
        permission: u64,
    ) -> Result<(), u8> {
        let proof = proof.ok_or(0x36)?.bytes().unwrap();
        let protocol = self.protocol(protocol);
        let right = protocol.authenticate(&self.token, hash).unwrap();
        if self.token.is_empty() || proof != right || self.permissions & permission == 0 {
            return Err(0x33);
        }
        Ok(())
    }

    fn make_credential(&mut self, map: &Map<'_>) -> (Result<Vec<u8>, u8>, bool) {
        let bytes = |key| map.number(key).unwrap().bytes().unwrap();
        let hash = bytes(1);
        assert_eq!(hash.len(), 32);
        if map
            .number(8)
            .and_then(Value::bytes)
            .is_some_and(<[u8]>::is_empty)
        {
            let status = if self.pin.is_some() { 0x31 } else { 0x35 };
            return (Err(status), true);
        }
        if let Err(status) = self.is_authorised(hash, map.number(8), map.number(9), 1) {
            return (Err(status), false);
        }
        let application = map.number(2).unwrap().map().unwrap();
        let application = application.name("id").unwrap().text().unwrap();
        let user = map.number(3).unwrap().map().unwrap();
        assert_eq!(user.name("id").unwrap().bytes().unwrap().len(), 32);
        let algorithms = map.number(4).unwrap().array().unwrap();
        assert_eq!(
            algorithms[0].map().unwrap().name("alg"),
            Some(&Value::Negative(6))
        );
        assert!(map.number(7).is_none(), "nothing is to be stored on it");

        let made = Made {
            id: random::<48>().to_vec(),
            application: application.to_owned(),
            with_user: random(),
            without_user: random(),
            ssh: None,
        };
        let mut data = authenticator_data(application, 0xc5);
        data.extend([0xaa; 16]);
        data.extend([0, 48]);
        data.extend(&made.id);
        let mut writer = Writer::default();
        let public =
            Agreement::from_secret(Protocol::One, &self.agreement, &self.agreement.public_key())
                .unwrap();
        public.write_point(&mut writer);
        let asked = map.number(6).unwrap().map().unwrap();
        let protect = asked.name("credProtect").unwrap().unsigned().unwrap();
        assert_eq!(asked.name("hmac-secret").unwrap().bool(), Some(true));
        writer.map(self.extensions.len() as u64);
        for extension in &self.extensions {
            writer.text(extension);
            match *extension {
                "credProtect" => writer.unsigned(protect),
                _ => writer.bool(true),
            };
        }
        data.extend(writer.finish());
        self.made.push(made);
        self.permissions = 0;

        let mut writer = Writer::default();
        writer.map(3).unsigned(1).text("none");
        writer.unsigned(2).bytes(&data).unsigned(3).map(0);
        (Ok(writer.finish()), true)
    }

    fn get_assertion(&mut self, map: &Map<'_>) -> (Result<Vec<u8>, u8>, bool) {
        let application = map.number(1).unwrap().text().unwrap();
        let hash = map.number(2).unwrap().bytes().unwrap();
        let verified = map.number(6).is_some();
        if (verified || self.options.contains(&("alwaysUv", true)))
            && let Err(status) = self.is_authorised(hash, map.number(6), map.number(7), 2)
        {
            return (Err(status), false);
        }
        let allowed = map.number(3).unwrap().array().unwrap();
        let wanted = allowed[0].map().unwrap().name("id").unwrap();
        let wanted = wanted.bytes().unwrap();
        let Some(made) = self
            .made
            .iter()
            .find(|made| made.id == wanted && made.application == application)
            // Without the PIN it does not even say whether it has one that wants it.
            .filter(|made| verified || matches!(made.ssh, Some((_, false))))
        else {
            return (Err(0x2e), false);
        };
        let touched = map
            .number(5)
            .is_none_or(|options| options.map().unwrap().name("up").unwrap().bool() == Some(true));

        let mut data = authenticator_data(application, if touched { 0x85 } else { 0x04 });
        if let Some(extensions) = map.number(4) {
            assert!(touched, "no secret without a touch");
            let asked = extensions.map().unwrap().name("hmac-secret").unwrap();
            let asked = asked.map().unwrap();
            let protocol = self.protocol(asked.number(4));
            let theirs = point_of(asked.number(1).unwrap().map().unwrap()).unwrap();
            let shared = Agreement::from_secret(protocol, &self.agreement, &theirs).unwrap();
            let sealed = asked.number(2).unwrap().bytes().unwrap();
            let proof = asked.number(3).unwrap().bytes().unwrap();
            if proof != shared.authenticate(sealed).unwrap() {
                return (Err(0x33), false);
            }
            let salt = shared.decrypt(sealed).unwrap();
            assert_eq!(salt.len(), 32);
            // The user is verified whenever a token came with the request.
            assert_ne!(made.with_user, made.without_user);
            let secret = hmac(&made.with_user, &salt);
            let mut writer = Writer::default();
            writer.map(1).text("hmac-secret");
            writer.bytes(&shared.encrypt(&secret).unwrap());
            data.extend(writer.finish());
        } else {
            data[32] = u8::from(touched) | if verified { 0x04 } else { 0 };
        }
        let signature = match &made.ssh {
            Some((key, _)) => {
                let signature: Signature = key.sign(&[&data[..], hash].concat());
                signature.to_der().as_bytes().to_vec()
            }
            None => vec![0; 70],
        };
        let mut writer = Writer::default();
        writer.map(3).unsigned(1).map(2);
        writer.text("id").bytes(wanted);
        writer.text("type").text("public-key");
        writer.unsigned(2).bytes(&data);
        writer.unsigned(3).bytes(&signature);
        if touched {
            self.permissions = 0;
        }
        (Ok(writer.finish()), touched)
    }
}

fn authenticator_data(application: &str, flags: u8) -> Vec<u8> {
    let hash: [u8; 32] = Sha256::digest(application).into();
    [&hash[..], &[flags, 0, 0, 0, 9]].concat()
}

fn hmac(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn random<const N: usize>() -> [u8; N] {
    crate::request::random().unwrap()
}

fn secret_key() -> SecretKey {
    SecretKey::from_slice(&random::<32>()).unwrap()
}

/// What is on the key's end of an open node.
pub(crate) struct Node {
    key: Rc<RefCell<Key>>,
    /// Reports on their way to us.
    out: VecDeque<[u8; MAX_REPORT]>,
    /// A request that is still coming in: its command, its length, its bytes, the next number.
    coming: Option<(u8, usize, Vec<u8>, u8)>,
    /// An answer that waits for a touch, and the keep-alives until then.
    waiting: Option<(Vec<u8>, u32)>,
}

const CHANNEL: [u8; 4] = [0, 0, 1, 2];

impl Node {
    fn say(&mut self, channel: [u8; 4], command: u8, data: &[u8]) {
        let mut head = channel.to_vec();
        head.push(command | 0x80);
        head.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        let (first, rest) = data.split_at(data.len().min(57));
        head.extend(first);
        let mut reports = vec![head];
        for (number, part) in rest.chunks(59).enumerate() {
            let mut report = channel.to_vec();
            report.push(u8::try_from(number).unwrap());
            report.extend(part);
            reports.push(report);
        }
        for mut report in reports {
            report.resize(MAX_REPORT, 0);
            self.out.push_back(report.try_into().unwrap());
        }
    }

    fn requested(&mut self, channel: [u8; 4], command: u8, data: &[u8]) {
        match command {
            INIT => {
                assert_eq!((channel, data.len()), ([0xff; 4], 8));
                let answer = [data, &CHANNEL, &[2, 5, 7, 1, 0x05]].concat();
                // Another program's comes first.
                self.say([0xff; 4], INIT, &[0; 17]);
                self.say([0xff; 4], INIT, &answer);
            }
            CANCEL => {
                self.key.borrow_mut().cancels += 1;
                if self.waiting.take().is_some() {
                    self.say(CHANNEL, CBOR, &[0x2d]);
                }
            }
            CBOR => {
                assert!(self.waiting.is_none(), "two requests at once");
                let mut key = self.key.borrow_mut();
                let (mut answer, touch) = key.answer(data);
                let command = data[0];
                let before = key.commands.iter().filter(|c| **c == command).count();
                let before = u32::try_from(before).unwrap() - 1;
                if let Some(tamper) = &mut key.tamper {
                    answer = tamper(command, before, answer);
                }
                let touching = key.touch;
                let (answer, wait) = match touching {
                    _ if !touch => (answer, None),
                    Touch::After(count) => {
                        key.touches += 1;
                        (answer, Some(count))
                    }
                    Touch::Never => (answer, Some(u32::MAX)),
                    Touch::Answer(status) => (vec![status], None),
                };
                drop(key);
                match wait {
                    Some(count) => self.waiting = Some((answer, count)),
                    None => self.say(CHANNEL, CBOR, &answer),
                }
            }
            other => panic!("an unknown command {other:x}"),
        }
    }
}

impl Device for Node {
    fn lengths(&self) -> (usize, usize) {
        (MAX_REPORT, MAX_REPORT)
    }

    fn write(&mut self, report: &[u8]) -> Result<(), DeviceError> {
        {
            let key = &mut *self.key.borrow_mut();
            if let Some(left) = &mut key.leaves_after {
                if *left == 0 {
                    key.plugged_in = false;
                } else {
                    *left -= 1;
                }
            }
            if !key.plugged_in {
                return Err(DeviceError::Gone);
            }
        }
        assert_eq!(report.len(), MAX_REPORT);
        let channel: [u8; 4] = report[..4].try_into().unwrap();
        assert!(channel == CHANNEL || channel == [0xff; 4]);
        let (command, length, mut data, next) = if report[4] & 0x80 != 0 {
            assert!(self.coming.is_none());
            let length = usize::from(u16::from_be_bytes([report[5], report[6]]));
            (report[4] & 0x7f, length, report[7..].to_vec(), 0)
        } else {
            let (command, length, mut data, next) = self.coming.take().unwrap();
            assert_eq!(report[4], next);
            data.extend(&report[5..]);
            (command, length, data, next + 1)
        };
        if data.len() < length {
            self.coming = Some((command, length, data, next));
        } else {
            assert!(data[length..].iter().all(|byte| *byte == 0));
            data.truncate(length);
            self.requested(channel, command, &data);
        }
        Ok(())
    }

    fn read(
        &mut self,
        report: &mut [u8; MAX_REPORT],
        wait: Duration,
    ) -> Result<Option<usize>, DeviceError> {
        if !self.key.borrow().plugged_in {
            return Err(DeviceError::Gone);
        }
        if self.out.is_empty() {
            match self.waiting.take() {
                Some((answer, 0)) => self.say(CHANNEL, CBOR, &answer),
                Some((answer, count)) => {
                    self.waiting = Some((answer, count.saturating_sub(1)));
                    std::thread::sleep(wait.min(Duration::from_millis(1)));
                    self.say(CHANNEL, KEEPALIVE, &[2]);
                }
                None => {}
            }
        }
        match self.out.pop_front() {
            Some(next) => {
                *report = next;
                Ok(Some(MAX_REPORT))
            }
            None => {
                std::thread::sleep(wait.min(Duration::from_millis(1)));
                Ok(None)
            }
        }
    }
}

/// The computer the keys are plugged into.
#[derive(Clone)]
pub(crate) struct Desk {
    pub(crate) keys: Vec<Rc<RefCell<Key>>>,
    /// How often the keys were looked for, and what happens then.
    pub(crate) looks: Rc<Cell<u32>>,
    pub(crate) at_look: Option<(u32, fn(&[Rc<RefCell<Key>>]))>,
}

impl Desk {
    pub(crate) fn with(keys: &[&Rc<RefCell<Key>>]) -> Self {
        Self {
            keys: keys.iter().copied().map(Rc::clone).collect(),
            looks: Rc::default(),
            at_look: None,
        }
    }
}

impl Keys for Desk {
    type Place = usize;
    type Device = Node;

    fn list(&mut self) -> Result<Vec<usize>, FidoError> {
        self.looks.set(self.looks.get() + 1);
        if let Some((look, happens)) = self.at_look
            && look == self.looks.get()
        {
            happens(&self.keys);
        }
        Ok((0..self.keys.len())
            .filter(|at| self.keys[*at].borrow().plugged_in)
            .collect())
    }

    fn name(&self, place: &usize) -> Option<String> {
        self.keys[*place].borrow().name.and_then(plain_name)
    }

    fn open(&mut self, place: &usize) -> Result<Node, OpenError> {
        let key = Rc::clone(&self.keys[*place]);
        if let Some(error) = key.borrow().barred {
            return Err(error);
        }
        Ok(Node {
            key,
            out: VecDeque::new(),
            coming: None,
            waiting: None,
        })
    }
}
