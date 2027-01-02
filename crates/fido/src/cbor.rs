//! The CBOR of CTAP2 (CTAP 2.1, section 8): writing requests in its canonical form, and reading answers.
//!
//! Reading is for hostile input. Nothing is copied or allocated by a length that was not checked against the
//! bytes that are there, nesting stops at [`MAX_DEPTH`], and anything CTAP2 has no use for (indefinite
//! lengths, tags, floating point, a key twice in a map, bytes left over) is an error. The order of a map's
//! keys is not checked: some keys get it wrong, and nothing here rests on it.

/// How deep maps and arrays may be nested: CTAP2 allows four levels.
const MAX_DEPTH: usize = 4;

/// An answer that is not CBOR as CTAP2 has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

/// One value, borrowing its bytes from the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value<'a> {
    Unsigned(u64),
    /// -1 - n.
    Negative(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Value<'a>>),
    Map(Map<'a>),
    Bool(bool),
    Null,
}

/// A map, its keys all different.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Map<'a>(Vec<(Value<'a>, Value<'a>)>);

impl<'a> Value<'a> {
    pub(crate) fn unsigned(&self) -> Option<u64> {
        match self {
            Self::Unsigned(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn text(&self) -> Option<&'a str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn array(&self) -> Option<&[Value<'a>]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn map(&self) -> Option<&Map<'a>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    pub(crate) fn bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }
}

impl<'a> Map<'a> {
    fn find(&self, key: &Value<'_>) -> Option<&Value<'a>> {
        self.0
            .iter()
            .find_map(|(found, value)| (found == key).then_some(value))
    }

    /// The value under a small number, as CTAP's parameters are.
    pub(crate) fn number(&self, key: u64) -> Option<&Value<'a>> {
        self.find(&Value::Unsigned(key))
    }

    /// The value under -1 - `n`, as a COSE key's coordinates are.
    pub(crate) fn negative(&self, n: u64) -> Option<&Value<'a>> {
        self.find(&Value::Negative(n))
    }

    /// The value under a name.
    pub(crate) fn name(&self, key: &str) -> Option<&Value<'a>> {
        self.find(&Value::Text(key))
    }
}

/// Reads one value and nothing after it.
pub(crate) fn read(bytes: &[u8]) -> Result<Value<'_>, Malformed> {
    let (value, rest) = read_first(bytes)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(Malformed)
    }
}

/// Reads one value, and gives what follows it.
pub(crate) fn read_first(bytes: &[u8]) -> Result<(Value<'_>, &[u8]), Malformed> {
    let mut reader = Reader(bytes);
    let value = reader.value(MAX_DEPTH)?;
    Ok((value, reader.0))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self.0.split_at_checked(count).ok_or(Malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    /// The major type, the low five bits and the argument.
    fn head(&mut self) -> Result<(u8, u8, u64), Malformed> {
        let first = *self.take(1)?.first().ok_or(Malformed)?;
        let (major, info) = (first >> 5, first & 0x1f);
        let argument = match info {
            0..=23 => u64::from(info),
            24..=27 => self
                .take(1 << (info - 24))?
                .iter()
                .fold(0, |n, byte| (n << 8) | u64::from(*byte)),
            _ => return Err(Malformed),
        };
        Ok((major, info, argument))
    }

    /// A number of bytes or items: never more than the bytes that are left, as each takes at least one.
    fn count(&self, argument: u64) -> Result<usize, Malformed> {
        usize::try_from(argument)
            .ok()
            .filter(|count| *count <= self.0.len())
            .ok_or(Malformed)
    }

    fn value(&mut self, depth: usize) -> Result<Value<'a>, Malformed> {
        let (major, info, argument) = self.head()?;
        match major {
            0 => Ok(Value::Unsigned(argument)),
            1 => Ok(Value::Negative(argument)),
            2 => {
                let count = self.count(argument)?;
                Ok(Value::Bytes(self.take(count)?))
            }
            3 => {
                let count = self.count(argument)?;
                let text = std::str::from_utf8(self.take(count)?).map_err(|_| Malformed)?;
                Ok(Value::Text(text))
            }
            4 => {
                let inner = depth.checked_sub(1).ok_or(Malformed)?;
                let count = self.count(argument)?;
                let mut items = Vec::new();
                for _ in 0..count {
                    items.push(self.value(inner)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let inner = depth.checked_sub(1).ok_or(Malformed)?;
                let count = self.count(argument)?;
                let mut map = Map::default();
                for _ in 0..count {
                    let key = self.value(0)?;
                    if map.find(&key).is_some() {
                        return Err(Malformed);
                    }
                    let value = self.value(inner)?;
                    map.0.push((key, value));
                }
                Ok(Value::Map(map))
            }
            // Simple values, in their one-byte form only.
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 | 23 => Ok(Value::Null),
                _ => Err(Malformed),
            },
            _ => Err(Malformed),
        }
    }
}

/// Writes canonical CBOR. The caller writes a map's keys in their canonical order: shorter ones first, then
/// by their bytes.
#[derive(Debug, Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    fn head(&mut self, major: u8, argument: u64) {
        let major = major << 5;
        let bytes = argument.to_be_bytes();
        let [.., b4, b5, b6, b7] = bytes;
        match argument {
            0..=23 => self.0.push(major | b7),
            24..=0xff => self.0.extend([major | 24, b7]),
            0x100..=0xffff => self.0.extend([major | 25, b6, b7]),
            0x1_0000..=0xffff_ffff => self.0.extend([major | 26, b4, b5, b6, b7]),
            _ => {
                self.0.push(major | 27);
                self.0.extend(bytes);
            }
        }
    }

    pub(crate) fn unsigned(&mut self, n: u64) -> &mut Self {
        self.head(0, n);
        self
    }

    /// Writes -1 - `n`.
    pub(crate) fn negative(&mut self, n: u64) -> &mut Self {
        self.head(1, n);
        self
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.head(2, bytes.len() as u64);
        self.0.extend_from_slice(bytes);
        self
    }

    pub(crate) fn text(&mut self, text: &str) -> &mut Self {
        self.head(3, text.len() as u64);
        self.0.extend_from_slice(text.as_bytes());
        self
    }

    /// Begins an array of `count` items, which follow.
    pub(crate) fn array(&mut self, count: u64) -> &mut Self {
        self.head(4, count);
        self
    }

    /// Begins a map of `count` pairs, which follow.
    pub(crate) fn map(&mut self, count: u64) -> &mut Self {
        self.head(5, count);
        self
    }

    pub(crate) fn bool(&mut self, value: bool) -> &mut Self {
        self.0.push(if value { 0xf5 } else { 0xf4 });
        self
    }

    /// Appends what another writer wrote.
    #[cfg(test)]
    pub(crate) fn raw(&mut self, encoded: &[u8]) -> &mut Self {
        self.0.extend_from_slice(encoded);
        self
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Whether `bytes` are one value in CTAP2's canonical form, as a strict key wants it.
#[cfg(test)]
pub(crate) fn is_canonical(bytes: &[u8]) -> bool {
    read(bytes).is_ok_and(|value| encode(&value, true) == bytes)
}

/// Writes a value, its maps in the order they are in or in the canonical one: by the keys' encoded bytes,
/// which is by major type, length and bytes.
#[cfg(test)]
fn encode(value: &Value<'_>, sorted: bool) -> Vec<u8> {
    let mut writer = Writer::default();
    match value {
        Value::Unsigned(n) => writer.unsigned(*n),
        Value::Negative(n) => writer.negative(*n),
        Value::Bytes(bytes) => writer.bytes(bytes),
        Value::Text(text) => writer.text(text),
        Value::Array(items) => {
            writer.array(items.len() as u64);
            for item in items {
                writer.raw(&encode(item, sorted));
            }
            &mut writer
        }
        Value::Map(Map(pairs)) => {
            writer.map(pairs.len() as u64);
            let mut pairs: Vec<_> = pairs
                .iter()
                .map(|(key, value)| (encode(key, sorted), encode(value, sorted)))
                .collect();
            if sorted {
                pairs.sort();
            }
            for (key, value) in pairs {
                writer.raw(&key).raw(&value);
            }
            &mut writer
        }
        Value::Bool(value) => writer.bool(*value),
        Value::Null => writer.raw(&[0xf6]),
    };
    writer.finish()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Examples of RFC 8949, appendix A, of the kinds CTAP2 uses.
    #[test]
    fn the_examples_of_the_standard() {
        let numbers: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (100, &[0x18, 0x64]),
            (1000, &[0x19, 0x03, 0xe8]),
            (1_000_000, &[0x1a, 0x00, 0x0f, 0x42, 0x40]),
            (
                1_000_000_000_000,
                &[0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00],
            ),
            (
                u64::MAX,
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ];
        for (number, encoded) in numbers {
            let mut writer = Writer::default();
            writer.unsigned(*number);
            assert_eq!(writer.finish(), *encoded);
            assert_eq!(read(encoded), Ok(Value::Unsigned(*number)));
        }
        assert_eq!(read(&[0x38, 0x63]), Ok(Value::Negative(99)));
        assert_eq!(
            read(b"\x44\x01\x02\x03\x04"),
            Ok(Value::Bytes(&[1, 2, 3, 4]))
        );
        assert_eq!(read(b"\x62\xc3\xbc"), Ok(Value::Text("\u{fc}")));
        assert_eq!(read(&[0xf4]), Ok(Value::Bool(false)));
        assert_eq!(read(&[0xf6]), Ok(Value::Null));
        // {"a": 1, "b": [2, 3]}
        let value = read(b"\xa2\x61a\x01\x61b\x82\x02\x03").unwrap();
        let map = value.map().unwrap();
        assert_eq!(map.name("a").unwrap().unsigned(), Some(1));
        assert_eq!(map.name("b").unwrap().array().unwrap().len(), 2);
        assert!(map.name("c").is_none());
    }

    #[test]
    fn what_is_refused() {
        let cases: &[&[u8]] = &[
            b"",
            // Cut short.
            b"\x18",
            b"\x44\x01\x02\x03",
            b"\x82\x01",
            b"\xa1\x01",
            // A length beyond every memory.
            b"\x5b\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\xbb\xff\xff\xff\xff\xff\xff\xff\xff",
            // Bytes left over.
            b"\x01\x01",
            // Indefinite lengths, a tag, floating point, a break, a two-byte simple value.
            b"\x5f\x41\x01\xff",
            b"\x9f\x01\xff",
            b"\xc0\x01",
            b"\xf9\x00\x00",
            b"\xff",
            b"\xf8\x14",
            b"\x1c",
            // Not UTF-8.
            b"\x61\xff",
            // The same key twice.
            b"\xa2\x01\x01\x01\x02",
            // A map as a key.
            b"\xa1\xa0\x01",
            // Five levels.
            b"\x81\x81\x81\x81\x80",
        ];
        for case in cases {
            assert_eq!(read(case), Err(Malformed), "{case:02x?}");
        }
        read(b"\x81\x81\x81\x80").unwrap();
    }

    #[test]
    fn the_canonical_form() {
        assert!(is_canonical(b"\xa3\x01\x01\x20\x01\x61b\x01"));
        assert!(!is_canonical(b"\xa2\x20\x01\x01\x01"));
        assert!(!is_canonical(b"\xa2\x62aa\x01\x61b\x01"));
        assert!(!is_canonical(b"\x18\x01"));
    }

    proptest! {
        /// Any bytes give a value or an error, and a value written again reads the same.
        #[test]
        fn anything_is_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            if let Ok((value, rest)) = read_first(&bytes) {
                prop_assert!(rest.len() < bytes.len());
                let written = encode(&value, false);
                prop_assert_eq!(read(&written), Ok(value));
            }
        }
    }
}
