//! What uhr needs to read what the programs wrote: their types as bytes of
//! their maps, and the samples in their ring buffers.

use core::fmt;
use core::mem::size_of;

use aya::Pod;

use crate::{
    Awaits, CallKey, Calls, Read, SampleHeader, Start, Target, UserRegisters, Wakeup, Walk, event,
};

// SAFETY: plain data of fixed layout without padding.
unsafe impl Pod for Target {}
unsafe impl Pod for Start {}
unsafe impl Pod for CallKey {}
unsafe impl Pod for Calls {}
unsafe impl Pod for Walk {}
unsafe impl Pod for Read {}
unsafe impl Pod for Awaits {}
unsafe impl Pod for SampleHeader {}
unsafe impl Pod for Wakeup {}
unsafe impl Pod for UserRegisters {}

/// A sample as it is in the programs' ring buffers: its header, and the
/// parts the header says follow it.
#[derive(Clone, Copy, Debug)]
pub struct Sample<'a> {
    pub header: SampleHeader,
    /// Of a wakeup: the thread woken, and what woke it.
    pub wakeup: Option<Wakeup>,
    frames: &'a [u8],
    /// Of a sample that copied its user stack in place of walking it.
    pub copy: Option<StackCopy<'a>>,
    pub walked: Records<'a>,
}

/// A frame of a sample's stacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub address: u64,
    /// Where it ends on the stack, for a user frame of a sample whose frame
    /// pointers the programs walked. `None` for the outermost.
    pub end: Option<u64>,
}

/// The user registers of a sampled thread, and its stack from the stack
/// pointer up, for uhr to unwind.
#[derive(Clone, Copy, Debug)]
pub struct StackCopy<'a> {
    pub registers: UserRegisters,
    pub stack: &'a [u8],
}

/// The interpreter frames a sample's walk copied, innermost first: a record
/// each, of `record_bytes`, a frame's address and then what was copied of it.
#[derive(Clone, Copy, Debug)]
pub struct Records<'a> {
    pub records: &'a [u8],
    /// At least the 8 of an address, where there are records.
    pub record_bytes: usize,
}

/// Why bytes are not a sample the programs wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SampleError {
    /// Fewer bytes than a header.
    Header { len: usize },
    /// A wakeup of fewer bytes than its header and its `Wakeup`.
    Wakeup { len: usize },
    /// Not the bytes its header says its parts take.
    Parts {
        len: usize,
        frame_words: u64,
        copy: u64,
        walked: u64,
    },
    /// Interpreter frames in records too short for a frame's address.
    Record { bytes: u32 },
}

impl fmt::Display for SampleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Header { len } => write!(f, "an eBPF sample of {len} bytes"),
            Self::Wakeup { len } => write!(f, "a wakeup of {len} bytes"),
            Self::Parts {
                len,
                frame_words,
                copy,
                walked,
            } => write!(
                f,
                "an eBPF sample of {len} bytes with {frame_words} frames, a {copy}-byte copy and \
                 {walked} bytes of interpreter frames"
            ),
            Self::Record { bytes } => write!(
                f,
                "an eBPF sample with interpreter frames of {bytes} bytes each"
            ),
        }
    }
}

impl core::error::Error for SampleError {}

/// The `T` that `bytes` start with, and the bytes after it.
fn take<T: Pod>(bytes: &[u8]) -> Option<(T, &[u8])> {
    let (of, rest) = bytes.split_at_checked(size_of::<T>())?;
    // SAFETY: as many bytes as a `T`, which is plain data, any bits of
    // which are valid.
    let value = unsafe { core::ptr::read_unaligned(of.as_ptr().cast()) };
    Some((value, rest))
}

impl<'a> Sample<'a> {
    /// The sample that `bytes` are, all of them.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SampleError> {
        let len = bytes.len();
        let (header, rest) = take::<SampleHeader>(bytes).ok_or(SampleError::Header { len })?;
        let (wakeup, rest) = match header.event {
            event::WAKEUP => {
                let (wakeup, rest) = take::<Wakeup>(rest).ok_or(SampleError::Wakeup { len })?;
                (Some(wakeup), rest)
            }
            _ => (None, rest),
        };
        let frame_words = header.frame_words();
        let copy = match header.copy {
            0 => 0,
            _ => size_of::<UserRegisters>() as u64 + u64::from(header.stack_bytes),
        };
        let walked = u64::from(header.walked_frames) * u64::from(header.walked_bytes);
        let parts = frame_words
            .saturating_mul(8)
            .saturating_add(copy)
            .saturating_add(walked);
        if rest.len() as u64 != parts {
            return Err(SampleError::Parts {
                len,
                frame_words,
                copy,
                walked,
            });
        }
        if walked != 0 && (header.walked_bytes as usize) < size_of::<u64>() {
            return Err(SampleError::Record {
                bytes: header.walked_bytes,
            });
        }
        // The parts are within the bytes, so each fits a `usize`.
        let (frames, rest) = rest.split_at(frame_words as usize * 8);
        let (copy, records) = rest.split_at(copy as usize);
        Ok(Self {
            header,
            wakeup,
            frames,
            copy: take(copy).map(|(registers, stack)| StackCopy { registers, stack }),
            walked: Records {
                records,
                record_bytes: header.walked_bytes as usize,
            },
        })
    }

    /// Its frames: the kernel's, then the user's, each leaf first.
    pub fn frames(&self) -> impl Iterator<Item = Frame> + use<'a> {
        let word = |bytes: &[u8; 8]| u64::from_ne_bytes(*bytes);
        let kernel = self.header.kernel_frames as usize * 8;
        let (kernel, user) = self.frames.split_at(kernel);
        let kernel = kernel.as_chunks().0.iter().map(move |address| Frame {
            address: word(address),
            end: None,
        });
        let each = 8usize.saturating_mul(1usize.saturating_add(self.header.frame_ends as usize));
        let user = user.chunks_exact(each).map(move |frame| {
            let (words, _) = frame.as_chunks();
            Frame {
                address: word(&words[0]),
                // 0 for the outermost.
                end: words.get(1).map(word).filter(|&end| end != 0),
            }
        });
        kernel.chain(user)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::ToString;
    use std::vec::Vec;

    use super::*;
    use crate::{mode, walk};

    fn bytes_of<T: Pod>(value: &T) -> &[u8] {
        // SAFETY: plain data without padding, read as its bytes.
        unsafe { core::slice::from_raw_parts((value as *const T).cast(), size_of::<T>()) }
    }

    fn header() -> SampleHeader {
        SampleHeader {
            time_ns: 7,
            ip: 0x1010,
            period: 1000,
            address: 0,
            event: event::CPU_CLOCK,
            tgid: 1,
            tid: 2,
            cpu: 3,
            mode: mode::USER,
            kernel_frames: 0,
            user_frames: 0,
            stack_bytes: 0,
            copy: 0,
            walk: walk::NONE,
            walked_frames: 0,
            walked_bytes: 0,
            frame_ends: 0,
            exec: 0,
            mapped: 0,
            awaited: 0,
        }
    }

    /// As the programs write a sample: its header, then its parts.
    fn written(header: &SampleHeader, parts: &[&[u8]]) -> Vec<u8> {
        let mut bytes = bytes_of(header).to_vec();
        for part in parts {
            bytes.extend_from_slice(part);
        }
        bytes
    }

    fn words(words: &[u64]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    fn frame(address: u64, end: Option<u64>) -> Frame {
        Frame { address, end }
    }

    #[test]
    fn reads_the_frames_and_where_the_walked_ones_end() {
        let header = SampleHeader {
            kernel_frames: 2,
            user_frames: 2,
            frame_ends: 1,
            walk: walk::DONE,
            walked_frames: 2,
            walked_bytes: 12,
            awaited: 1,
            ..header()
        };
        let frames = words(&[0xffff_1000, 0xffff_2000, 0x1010, 0x7000, 0x2020, 0]);
        let records = [1u8; 24];
        let bytes = written(&header, &[&frames, &records]);
        let sample = Sample::parse(&bytes).unwrap();
        assert_eq!(sample.header.tid, 2);
        assert!(sample.wakeup.is_none() && sample.copy.is_none());
        assert_eq!(
            sample.frames().collect::<Vec<_>>(),
            [
                frame(0xffff_1000, None),
                frame(0xffff_2000, None),
                frame(0x1010, Some(0x7000)),
                frame(0x2020, None),
            ]
        );
        assert_eq!(
            (sample.walked.records, sample.walked.record_bytes),
            (&records[..], 12)
        );

        // The kernel's walk of the user stack says no ends.
        let header = SampleHeader {
            kernel_frames: 1,
            user_frames: 2,
            ..self::header()
        };
        let bytes = written(&header, &[&words(&[0xffff_1000, 0x1010, 0x2020])]);
        assert_eq!(
            Sample::parse(&bytes).unwrap().frames().collect::<Vec<_>>(),
            [
                frame(0xffff_1000, None),
                frame(0x1010, None),
                frame(0x2020, None)
            ]
        );
    }

    #[test]
    fn reads_the_registers_and_the_stack_of_a_copy() {
        let header = SampleHeader {
            kernel_frames: 1,
            stack_bytes: 5,
            copy: 1,
            walked_frames: 1,
            walked_bytes: 8,
            ..header()
        };
        let registers = UserRegisters {
            ip: 0x1010,
            sp: 0x7000,
            bp: 0x7040,
            compat: 0,
        };
        let parts: [&[u8]; 4] = [
            &words(&[0xffff_1000]),
            bytes_of(&registers),
            b"stack",
            &words(&[0x9000]),
        ];
        let bytes = written(&header, &parts);
        let sample = Sample::parse(&bytes).unwrap();
        assert_eq!(sample.frames().count(), 1);
        let copy = sample.copy.unwrap();
        assert_eq!((copy.registers.sp, copy.stack), (0x7000, &b"stack"[..]));
        assert_eq!(sample.walked.records, words(&[0x9000]));
    }

    #[test]
    fn reads_the_thread_a_wakeup_woke() {
        let header = SampleHeader {
            event: event::WAKEUP,
            kernel_frames: 1,
            user_frames: 1,
            ..header()
        };
        let wakeup = Wakeup {
            tgid: 5,
            tid: 6,
            interrupt: 0,
            pad: 0,
            comm: *b"waker\0\0\0\0\0\0\0\0\0\0\0",
        };
        let frames = words(&[0xffff_1000, 0x1010]);
        let bytes = written(&header, &[bytes_of(&wakeup), &frames]);
        let sample = Sample::parse(&bytes).unwrap();
        assert_eq!(sample.wakeup.map(|woken| woken.tid), Some(6));
        assert_eq!(sample.frames().count(), 2);

        let short = &bytes[..size_of::<SampleHeader>() + 8];
        let error = Sample::parse(short).unwrap_err();
        assert_eq!(error, SampleError::Wakeup { len: 104 });
        assert_eq!(error.to_string(), "a wakeup of 104 bytes");
    }

    #[test]
    fn refuses_bytes_that_are_not_what_the_header_says() {
        let error = Sample::parse(&[0; 95]).unwrap_err();
        assert_eq!(error.to_string(), "an eBPF sample of 95 bytes");

        let header = SampleHeader {
            kernel_frames: 1,
            user_frames: 1,
            stack_bytes: 16,
            copy: 1,
            walked_frames: 2,
            walked_bytes: 9,
            ..header()
        };
        let mut bytes = written(&header, &[&[0; 16 + 32 + 16 + 18]]);
        assert!(Sample::parse(&bytes).is_ok());
        for change in [-1isize, 1] {
            bytes.resize(bytes.len().wrapping_add_signed(change), 0);
            let error = Sample::parse(&bytes).unwrap_err();
            assert!(matches!(error, SampleError::Parts { .. }), "{error}");
            bytes.resize(bytes.len().wrapping_add_signed(-change), 0);
        }
        bytes.pop();
        assert_eq!(
            Sample::parse(&bytes).unwrap_err().to_string(),
            "an eBPF sample of 177 bytes with 2 frames, a 48-byte copy and 18 bytes of \
             interpreter frames"
        );

        // Numbers no sample has room for.
        let huge = SampleHeader {
            kernel_frames: u32::MAX,
            user_frames: u32::MAX,
            frame_ends: u32::MAX,
            walked_frames: u32::MAX,
            walked_bytes: u32::MAX,
            ..self::header()
        };
        let error = Sample::parse(bytes_of(&huge)).unwrap_err();
        assert!(matches!(error, SampleError::Parts { .. }), "{error}");
    }

    #[test]
    fn refuses_records_too_short_for_an_address() {
        let header = SampleHeader {
            walked_frames: 3,
            walked_bytes: 7,
            ..header()
        };
        let bytes = written(&header, &[&[0; 21]]);
        let error = Sample::parse(&bytes).unwrap_err();
        assert_eq!(error, SampleError::Record { bytes: 7 });

        // Without records, their size says nothing.
        let none = SampleHeader {
            walked_bytes: 7,
            ..self::header()
        };
        assert!(Sample::parse(bytes_of(&none)).is_ok());
    }
}
