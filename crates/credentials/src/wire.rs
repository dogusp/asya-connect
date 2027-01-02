//! The data types of SSH (RFC 4251 section 5), read strictly and written.

/// Reads from the front of some bytes. Every length is checked against what is there.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    pub(crate) fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    /// A `boolean` as it has to be written: 0 or 1.
    pub(crate) fn boolean(&mut self) -> Option<bool> {
        match self.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub(crate) fn number(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    /// A `string`: a length and as many bytes.
    pub(crate) fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.number()?).ok()?;
        self.take(length)
    }

    pub(crate) fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.string()?).ok()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// How many bytes `strings` take when each is written with its length.
pub(crate) fn size_of(strings: &[&[u8]]) -> usize {
    strings.iter().map(|bytes| bytes.len() + 4).sum()
}

/// Writes a `string`.
///
/// Everything written here is far below 4 GiB: a key, a signature or a text that was bounded when it was
/// read. What is not is cut off, which the other side then refuses, rather than written with a wrong length.
pub(crate) fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(0);
    let taken = if length == 0 { &[] } else { bytes };
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(taken);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn lengths_are_checked() {
        for short in [&[][..], &[0, 0, 0], &[0, 0, 0, 2, 1], &[255; 8]] {
            assert!(Reader::new(short).string().is_none());
        }
        let mut reader = Reader::new(&[0, 0, 0, 1, b'a', 1, 2]);
        assert_eq!(reader.text(), Some("a"));
        assert_eq!(reader.boolean(), Some(true));
        assert_eq!(reader.boolean(), None);
        assert!(reader.is_empty());
        assert!(Reader::new(&[0, 0, 0, 1, 0xff]).text().is_none());
    }

    proptest! {
        #[test]
        fn what_is_written_is_read(strings: Vec<Vec<u8>>) {
            let mut out = Vec::new();
            for string in &strings {
                put(&mut out, string);
            }
            let borrowed: Vec<&[u8]> = strings.iter().map(Vec::as_slice).collect();
            prop_assert_eq!(out.len(), size_of(&borrowed));
            let mut reader = Reader::new(&out);
            for string in &borrowed {
                prop_assert_eq!(reader.string(), Some(*string));
            }
            prop_assert!(reader.is_empty());
        }
    }
}
