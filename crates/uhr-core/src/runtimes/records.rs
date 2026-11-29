//! The frames a sampler walked, as it hands them to uhr.

use super::{Interpreter, WalkedFrame};

/// The bytes of a frame's address, which each record starts with.
const ADDRESS: usize = 8;

/// A record for each frame a walk found, all of one size: the frame's
/// address, then what the walk says to copy of it, then its reads. The last
/// are of the functions that waited for the outermost of the program's
/// frames, which are on no stack.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Records<'a> {
    bytes: &'a [u8],
    record_bytes: usize,
    awaited: usize,
}

impl<'a> Records<'a> {
    /// The records in `bytes`, each of `record_bytes`, the last `awaited`
    /// of functions that waited. None where a record could not hold its
    /// frame's address.
    pub fn new(bytes: &'a [u8], record_bytes: usize, awaited: usize) -> Self {
        match record_bytes >= ADDRESS {
            true => Self {
                bytes,
                record_bytes,
                awaited,
            },
            false => Self::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.bytes.len().checked_div(self.record_bytes).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// From the innermost frame outward, then the functions that waited,
    /// nearest first.
    pub fn iter(&self) -> impl Iterator<Item = Record<'a>> + use<'a> {
        let on_stack = self.len().saturating_sub(self.awaited);
        self.bytes
            .chunks_exact(self.record_bytes.max(ADDRESS))
            .enumerate()
            .map(move |(at, record)| {
                let (address, bytes) = record.split_at(ADDRESS);
                Record {
                    address: u64::from_ne_bytes(address.try_into().expect("eight bytes")),
                    awaited: at >= on_stack,
                    bytes,
                }
            })
    }
}

/// What a walk has of one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    pub address: u64,
    /// Whether it is of a function that waited, on no stack.
    pub awaited: bool,
    /// Its copy, then its reads.
    bytes: &'a [u8],
}

impl Record<'_> {
    /// The bytes at `at` of its copy and reads, zeros where they end before.
    pub fn bytes<const N: usize>(&self, at: usize) -> [u8; N] {
        at.checked_add(N)
            .and_then(|end| self.bytes.get(at..end))
            .and_then(|bytes| bytes.try_into().ok())
            .unwrap_or([0; N])
    }

    pub fn word(&self, at: usize) -> u64 {
        u64::from_ne_bytes(self.bytes(at))
    }

    pub fn byte(&self, at: usize) -> u8 {
        self.bytes::<1>(at)[0]
    }

    /// What `interpreter` says the frame is. Of a function that waited the
    /// sampler has only its code, at no instruction.
    pub fn frame(&self, interpreter: &dyn Interpreter) -> WalkedFrame {
        if !self.awaited {
            return interpreter.frame(self);
        }
        match interpreter.waiting(self) {
            Some(code) => WalkedFrame::Code {
                code,
                instruction: 0,
                entered: false,
            },
            None => WalkedFrame::Native,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_the_bytes_into_a_record_for_each_frame() {
        let mut bytes = Vec::new();
        for (address, word, byte) in [(0x10u64, 7u64, 1u8), (0x20, 8, 2), (0x30, 9, 3)] {
            bytes.extend(address.to_ne_bytes());
            bytes.extend(word.to_ne_bytes());
            bytes.push(byte);
        }
        let records = Records::new(&bytes, 17, 1);
        assert_eq!(records.len(), 3);
        let read: Vec<_> = records
            .iter()
            .map(|r| (r.address, r.awaited, r.word(0), r.byte(8)))
            .collect();
        assert_eq!(
            read,
            [(0x10, false, 7, 1), (0x20, false, 8, 2), (0x30, true, 9, 3)]
        );
        // Past what the sampler copied reads as zeros.
        let first = records.iter().next().unwrap();
        assert_eq!((first.word(2), first.byte(9)), (0, 0));
    }

    #[test]
    fn has_no_record_too_short_for_its_frames_address() {
        for record_bytes in 0..8 {
            let records = Records::new(&[1; 16], record_bytes, 0);
            assert!(records.is_empty(), "{record_bytes}");
            assert_eq!(records.iter().count(), 0, "{record_bytes}");
        }
        // A size that leaves bytes over has only the whole records.
        assert_eq!(Records::new(&[1; 20], 9, 0).iter().count(), 2);
    }
}
