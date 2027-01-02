//! Reading a HID report descriptor (Device Class Definition for HID 1.11, section 6.2.2) far enough to tell
//! a FIDO key, as systemd's `fido_id` and libfido2 do, and how long its reports are.

/// The usage page of FIDO and its one usage, a CTAPHID device (CTAP 2.1, section 11.2.8.2).
const FIDO_PAGE: u32 = 0xf1d0;
const FIDO_USAGE: u32 = 0x01;

/// How many bytes a key's reports have, without a report number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReportLengths {
    pub(crate) input: usize,
    pub(crate) output: usize,
}

/// The lengths of a FIDO key's reports; `None` for every other device, and for a descriptor that can't be
/// read to its end. A key has one collection and no report numbers, so the global items need no stack.
pub(crate) fn fido_reports(descriptor: &[u8]) -> Option<ReportLengths> {
    let (mut page, mut usage) = (0, None);
    let (mut size, mut count) = (0u32, 0u32);
    let (mut input, mut output) = (0u32, 0u32);
    let mut fido = false;
    let mut rest = descriptor;
    while let Some((prefix, after)) = rest.split_first() {
        // A long item: its length is the next byte, then a tag of one byte.
        if *prefix == 0xfe {
            let length = usize::from(*after.first()?) + 2;
            rest = after.get(length..)?;
            continue;
        }
        let length = match prefix & 0x03 {
            3 => 4,
            short => usize::from(short),
        };
        let (data, after) = after.split_at_checked(length)?;
        rest = after;
        let value = data
            .iter()
            .rev()
            .fold(0u32, |value, byte| (value << 8) | u32::from(*byte));
        match prefix & 0xfc {
            0x04 => page = value,
            // A usage of four bytes has its page in the upper half.
            0x08 if length == 4 => usage = Some((value >> 16, value & 0xffff)),
            0x08 => usage = Some((page, value)),
            // The first collection says what the device is.
            0xa0 => {
                if !fido {
                    if usage != Some((FIDO_PAGE, FIDO_USAGE)) {
                        return None;
                    }
                    fido = true;
                }
                usage = None;
            }
            0x74 => size = value,
            // Report numbers: no key has them, and the lengths below would be wrong.
            0x84 => return None,
            0x94 => count = value,
            0x80 => {
                input = input.checked_add(size.checked_mul(count)?)?;
                usage = None;
            }
            0x90 => {
                output = output.checked_add(size.checked_mul(count)?)?;
                usage = None;
            }
            _ => {}
        }
    }
    let bytes = |bits: u32| (bits % 8 == 0).then_some(usize::try_from(bits / 8).ok()?);
    fido.then_some(ReportLengths {
        input: bytes(input)?,
        output: bytes(output)?,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The descriptor CTAP 2.1 gives as its example (section 11.2.8.2), which keys use as it is.
    const KEY: &[u8] = &[
        0x06, 0xd0, 0xf1, // Usage Page (FIDO Alliance)
        0x09, 0x01, // Usage (CTAPHID)
        0xa1, 0x01, // Collection (Application)
        0x09, 0x20, // Usage (Data In)
        0x15, 0x00, // Logical Minimum (0)
        0x26, 0xff, 0x00, // Logical Maximum (255)
        0x75, 0x08, // Report Size (8)
        0x95, 0x40, // Report Count (64)
        0x81, 0x02, // Input (Data, Absolute, Variable)
        0x09, 0x21, // Usage (Data Out)
        0x15, 0x00, // Logical Minimum (0)
        0x26, 0xff, 0x00, // Logical Maximum (255)
        0x75, 0x08, // Report Size (8)
        0x95, 0x40, // Report Count (64)
        0x91, 0x02, // Output (Data, Absolute, Variable)
        0xc0, // End Collection
    ];

    #[test]
    fn a_key_is_told_from_a_keyboard() {
        let lengths = ReportLengths {
            input: 64,
            output: 64,
        };
        assert_eq!(fido_reports(KEY), Some(lengths));
        // The same with the page inside the usage.
        let mut long = vec![0x0b, 0x01, 0x00, 0xd0, 0xf1];
        long.extend_from_slice(&KEY[5..]);
        assert_eq!(fido_reports(&long), Some(lengths));
        // A keyboard: Generic Desktop, Keyboard.
        assert_eq!(
            fido_reports(&[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0xc0]),
            None
        );
        assert_eq!(fido_reports(&[]), None);
        // With report numbers, and with a length nobody can have.
        let mut numbered = KEY.to_vec();
        numbered.splice(7..7, [0x85, 0x01]);
        assert_eq!(fido_reports(&numbered), None);
        let mut endless = KEY.to_vec();
        endless.splice(16..18, [0x97, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(fido_reports(&endless), None);
    }

    proptest! {
        #[test]
        fn anything_is_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = fido_reports(&bytes);
        }

        #[test]
        fn a_changed_key_is_read_or_refused(at in 0..KEY.len(), byte in any::<u8>(), end in 0..=KEY.len()) {
            let mut bytes = KEY.to_vec();
            bytes[at] = byte;
            let _ = fido_reports(&bytes[..end]);
        }
    }
}
