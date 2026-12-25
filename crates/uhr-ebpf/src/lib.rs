//! What uhr's eBPF programs and uhr share: the layout of the programs'
//! maps and of the samples they write, and the numbers each side tells the
//! other by.
#![no_std]

#[cfg(feature = "user")]
mod user;

#[cfg(feature = "user")]
pub use user::{Frame, Records, Sample, SampleError, StackCopy};

/// Latency buckets: bucket `i` counts calls of at least `2^i` ns and less
/// than `2^(i + 1)`, and the last one also every longer call.
pub const BUCKETS: usize = 36;

/// Calls are counted by the interval they returned in, of `1 <<
/// CALL_INTERVAL_SHIFT` ns on the kernel's monotonic clock, about 1.07 s,
/// which a shift finds without a division.
pub const CALL_INTERVAL_SHIFT: u32 = 30;

/// The syscall numbers `SKIPPED` has room for, past the last of the tables
/// of the architectures uhr samples on.
pub const SYSCALL_NUMBERS: u32 = 1024;

/// A process's state in `TARGETS`.
pub const HELD: u64 = 0;
pub const ACTIVE: u64 = 1;

/// A followed process in `TARGETS`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Target {
    /// `HELD` before its exec or `ACTIVE` once followed.
    pub state: u64,
    /// How many times the process has mapped a file's code since the
    /// programs started.
    pub mapped: u64,
}

/// What `RUNNING` holds: whether the capture runs.
pub mod capture {
    pub const STOPPED: u32 = 0;
    pub const RUNNING: u32 = 1;
}

/// What `SKIPPED` holds for a syscall uhr was asked not to count.
pub const SKIP: u8 = 1;

/// Where a field is in one of the kernel's structs, for a field the
/// kernel's BTF does not say the place of.
pub const NO_OFFSET: u32 = u32::MAX;

/// A syscall a thread is in, by its thread id in `STARTS`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Start {
    /// When it started, or 0 once it returned.
    pub ns: u64,
    pub tgid: u32,
    pub nr: u32,
    /// The thread's name, by its key in `NAMES`, kept as the kernel
    /// renames it. One 8-byte write sets it, so a call that returns as
    /// another thread renames this one reads the old name or the new.
    pub name: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallKey {
    pub tgid: u32,
    pub tid: u32,
    pub nr: u32,
    /// The interval the calls returned in: their time shifted right by
    /// `CALL_INTERVAL_SHIFT`.
    pub interval: u32,
    /// The thread's name when the calls returned, by its key in `NAMES`.
    pub name: u64,
}

/// The calls a thread made to one syscall that returned in one interval.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Calls {
    pub calls: u64,
    pub ns: u64,
    /// No thread returns from 2^32 calls in an interval.
    pub buckets: [u32; BUCKETS],
}

/// The most frames of a sample's stacks, kernel and user together, as
/// the kernel's default `perf_event_max_stack`.
pub const MAX_FRAMES: usize = 127;
// The programs bound a count of frames by masking it with this.
const _: () = assert!((MAX_FRAMES + 1).is_power_of_two());

/// What a CPU ran when sampled.
pub mod mode {
    pub const USER: u32 = 0;
    pub const KERNEL: u32 = 1;
    /// A virtual machine's guest, whose frames a sample has none of.
    pub const GUEST: u32 = 2;
}

/// What a sample was taken at.
pub mod event {
    /// A tick of the CPU's clock.
    pub const CPU_CLOCK: u32 = 0;
    pub const PAGE_FAULT: u32 = 1;
    /// The kernel waking one of the target's threads that slept. The
    /// sample is of what the CPU ran as it did, and a `Wakeup` follows its
    /// header.
    pub const WAKEUP: u32 = 2;
}

/// The thread a wakeup woke, and what woke it.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Wakeup {
    pub tgid: u32,
    pub tid: u32,
    /// 1 if the CPU ran an interrupt, which woke the thread rather than
    /// the thread it interrupted, which the sample is of. Then the sample
    /// has only its kernel frames.
    pub interrupt: u32,
    pub pad: u32,
    /// The name of the thread the CPU ran.
    pub comm: [u8; 16],
}

/// The most bytes of user stack a sample copies, as perf's limit.
pub const MAX_STACK_COPY: usize = 65528;

/// What starts a sample in the ring buffer. Then come, after a wakeup's
/// `Wakeup`, its kernel frames, then its user frames, each leaf first. A
/// sample with a stack copy has no user frames, but then `UserRegisters`
/// and the copy.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SampleHeader {
    pub time_ns: u64,
    /// The instruction the CPU was at.
    pub ip: u64,
    /// The events the sample stands for, the kernel's period at it: the
    /// nanoseconds of the CPU's clock, or the page faults on the CPU since
    /// the sample before.
    pub period: u64,
    /// Where a page fault was, the memory touched. 0 for a tick.
    pub address: u64,
    /// Of `event`.
    pub event: u32,
    pub tgid: u32,
    pub tid: u32,
    pub cpu: u32,
    /// What the CPU ran, of `mode`.
    pub mode: u32,
    pub kernel_frames: u32,
    pub user_frames: u32,
    /// Bytes of user stack copied, after the user registers.
    pub stack_bytes: u32,
    /// Whether `UserRegisters` and the copy follow the frames.
    pub copy: u32,
    /// How the walk of interpreter frames went, of `walk`.
    pub walk: u32,
    /// Interpreter frames copied, innermost first, after all else, and
    /// the bytes of each: its address, then the bytes copied of it.
    pub walked_frames: u32,
    pub walked_bytes: u32,
    /// Whether each user frame is followed by where it ends on the stack,
    /// from walking its frame pointers: the frame pointer of its function
    /// and 16, as the canonical frame address. 0 for the outermost.
    pub frame_ends: u32,
    /// How many times the process had exec'd, as its task counts, so that
    /// samples of one program tell apart from those of the next. 0 where
    /// uhr can't tell.
    pub exec: u32,
    /// How many times the process had mapped a file's code since the
    /// programs started, its low 32 bits.
    pub mapped: u32,
    /// How many of the interpreter frames, the last ones, are of functions
    /// that waited for the outermost one the thread ran, nearest first, and
    /// were on no stack.
    pub awaited: u32,
}

const _: () = assert!(core::mem::size_of::<SampleHeader>() == 96);

impl SampleHeader {
    /// The 8-byte words its frames take: one for each kernel frame, then
    /// one for each user frame, and another for where it ends if
    /// `frame_ends`.
    #[inline(always)]
    pub fn frame_words(&self) -> u64 {
        self.kernel_frames as u64 + self.user_frames as u64 * (1 + self.frame_ends as u64)
    }
}

/// The most interpreter frames a sample walks. Each frame's address, its
/// copy and its reads take at most `MAX_WALKED_BYTES`, a power of two, and
/// all of them less than `WALKED_BYTES`, another.
pub const MAX_WALKED_FRAMES: usize = 127;
pub const MAX_WALKED_BYTES: usize = 128;
pub const WALKED_BYTES: usize = 1 << 14;
const _: () = assert!(MAX_WALKED_FRAMES * MAX_WALKED_BYTES < WALKED_BYTES);

/// The programs a sample goes on in to walk interpreter frames, by their
/// places in `PROGRAMS`, where uhr puts them.
pub mod tail_call {
    /// `walk_frames`, which finds a thread's state in the runtime.
    pub const WALK_FRAMES: u32 = 0;
    /// `walk_native`, which walks frames on the native stack.
    pub const WALK_NATIVE: u32 = 1;
    /// `walk_memory`, which walks frames in the runtime's memory from the
    /// state `walk_frames` found.
    pub const WALK_MEMORY: u32 = 2;
    /// `walk_awaited`, which adds the functions that wait to what
    /// `walk_native` copied.
    pub const WALK_AWAITED: u32 = 3;
    /// How many they are.
    pub const PROGRAMS: u32 = 4;
}

/// The most pointers followed to a process's lists of thread states, or
/// from a state to its innermost frame.
pub const MAX_PATH: usize = 4;

/// The most thread states searched for the sampled thread's, and lists of
/// them gone through.
pub const MAX_THREADS: usize = 256;

/// `Walk::next_list` for a process with one list of thread states.
pub const ONE_LIST: u32 = u32::MAX;

/// `Walk::base_frame` for a runtime that keeps none.
pub const NO_BASE_FRAME: u32 = u32::MAX;

/// The most words read for each frame, after its copy.
pub const MAX_READS: usize = 2;

/// Where a walk finds the frames, of `Walk::frames`.
pub mod frames {
    /// In the runtime's memory: from the sampled thread's state, which it
    /// keeps in lists, to the innermost frame, then from frame to frame.
    pub const STATES: u32 = 0;
    /// On the native stack: each frame the sampler's walk of frame pointers
    /// finds, at its frame pointer.
    pub const NATIVE: u32 = 1;
    /// In the runtime's memory: from the sampled thread's thread pointer
    /// to the innermost frame, as for a runtime that keeps it in a
    /// thread-local, then from frame to frame.
    pub const THREAD_POINTER: u32 = 2;
    /// In the runtime's memory: from the state at `Walk::base`, for a
    /// runtime that runs on one thread, then from frame to frame.
    pub const GLOBAL: u32 = 3;
}

/// How a walk in the runtime's memory gets from a frame to the next one
/// outward, of `Walk::step`.
pub mod step {
    /// By the pointer at `Walk::next_frame` in the frame.
    pub const POINTER: u32 = 0;
    /// `Walk::next_frame` bytes on, as in an array of frames.
    pub const STRIDE: u32 = 1;
}

/// The most functions followed that wait for the one a sampled thread runs.
pub const MAX_AWAITED: usize = 32;

/// The most steps of a path, the most paths tried from one function that
/// waits to the next, and the most words of a frame's record checked.
pub const MAX_STEPS: usize = 8;
pub const MAX_NEXT: usize = 4;
pub const MAX_FRAME_CHECKS: usize = 3;

/// Of `PathStep::flags`.
pub mod path_step {
    /// The word checked is the one at `via` from the word read.
    pub const VIA: u32 = 1;
    /// The word checked, under `mask`, is `value` or more, not `value`.
    pub const AT_LEAST: u32 = 2;
}

/// A step of a path through a process's memory. It reads the word at
/// `offset` from the address the path is at, and ends the path unless that
/// word, or the one it points to as `flags` say, under `mask` is `value`.
/// Then the path goes on from the word read under `pointer`, or from where
/// it is if that is 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PathStep {
    pub offset: i32,
    pub via: i32,
    /// Of `path_step`.
    pub flags: u32,
    pub pad: u32,
    pub mask: u64,
    pub value: u64,
    pub pointer: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Path {
    pub steps: [PathStep; MAX_STEPS],
    pub len: u32,
    pub pad: u32,
}

/// What a word of a frame's record is under `mask`: the word `word` bytes
/// into its copy, which its reads follow.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameCheck {
    pub word: u32,
    pub pad: u32,
    pub mask: u64,
    pub value: u64,
}

/// How to find the functions that wait for the result of the outermost one
/// a thread runs, which are on no stack, for a runtime that keeps a state
/// for each such function in its memory. uhr sets it for each process whose
/// runtime has them, and the programs know no runtime.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Awaits {
    /// A frame is one of the program's where all of these hold.
    pub frame: [FrameCheck; MAX_FRAME_CHECKS],
    pub frame_len: u32,
    /// Where a frame's copy holds the code it runs.
    pub copy_code: u32,
    /// From the address of the outermost of the program's frames to the
    /// state of the function that was resumed in it.
    pub start: Path,
    /// Ends unless it starts at a state.
    pub state: Path,
    /// From a state to the code a frame of its function runs.
    pub code: Path,
    /// From a state to that of the function that waits for it: the first of
    /// these that does not end.
    pub next: [Path; MAX_NEXT],
    pub next_len: u32,
    pub pad: u32,
}

/// A word read at the time of a sample at a signed offset from a pointer a
/// frame's copy holds. Offsets in paths in `Walk` are signed too.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Read {
    /// Where the copy holds the pointer.
    pub word: u32,
    pub offset: i32,
}

/// How uhr's programs find and copy a runtime's frames in one process. uhr
/// sets it for each process whose runtime it knows, and the programs know
/// no runtime.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Walk {
    /// Where the frames are, of `frames`.
    pub frames: u32,
    /// Whether to walk the user stack by its frame pointers, keeping where
    /// each frame ends, which `frames::NATIVE` needs, and so that the
    /// interpreter's frames can be placed by where it keeps some of them on
    /// the native stack.
    pub frame_pointers: u32,
    /// For `frames::STATES`: the thread states are in lists, one for each
    /// entry of an outer list, as CPython keeps one for each interpreter.
    /// The first entry is at the pointer `lists[0]` past `base`, then at the
    /// pointer each next offset past the one before, and each next entry at
    /// the pointer `next_list` past it.
    pub base: u64,
    /// The process's PID namespace, by the device and inode of its file,
    /// which the thread ids in states are in.
    pub pid_namespace: [u64; 2],
    pub lists: [i32; MAX_PATH],
    pub lists_len: u32,
    pub next_list: u32,
    /// Where an entry holds its first state, and a state the next one.
    pub first_state: u32,
    pub next_state: u32,
    /// Where a state holds its thread's id, as a 64-bit number in the
    /// process's PID namespace.
    pub thread_id: u32,
    /// A thread can have a state in several lists. The one it runs in has a
    /// bit of `active_mask` set in the 32-bit word at `active`, where the
    /// runtime marks it so, and else is the first with frames. A mask of 0
    /// for a runtime that does not.
    pub active: u32,
    pub active_mask: u32,
    /// For `frames::THREAD_POINTER`: the pointers to follow from the
    /// thread pointer to the thread's state, as for `lists`.
    pub state: [i32; MAX_PATH],
    pub state_len: u32,
    /// The pointers to follow from a thread's state to its innermost frame,
    /// as for `lists`.
    pub frame: [i32; MAX_PATH],
    pub frame_len: u32,
    /// For `frames::STATES`: where a state holds the frame its frames end
    /// at, which runs no code, so that a state whose innermost frame it is
    /// has none. `NO_BASE_FRAME` for a runtime whose frames end at a null
    /// one.
    pub base_frame: u32,
    /// How to get from a frame to the next one outward, of `step`, and
    /// where the frame holds it or how far on it is.
    pub step: u32,
    pub next_frame: u32,
    /// For `step::STRIDE`: the frames end at the pointer the state holds at
    /// `end_start`, plus `end_scale` times the number it holds at
    /// `end_count`.
    pub end_start: u32,
    pub end_count: u32,
    pub end_scale: u32,
    /// Where each frame's copy starts, from its address, and its bytes.
    pub copy_from: i32,
    pub frame_bytes: u32,
    /// The words to read for each frame, which follow its copy.
    pub reads: [Read; MAX_READS],
    pub reads_len: u32,
    /// For `frames::NATIVE`: 1 if the process has an `Awaits`.
    pub awaits: u32,
    pub pad: u32,
}

// No padding, which `Pod` needs.
const _: () = assert!(core::mem::size_of::<Target>() == 16);
const _: () = assert!(core::mem::size_of::<Start>() == 24);
const _: () = assert!(core::mem::size_of::<CallKey>() == 24);
const _: () = assert!(core::mem::size_of::<Calls>() == 16 + 4 * BUCKETS);
const _: () = assert!(core::mem::size_of::<Wakeup>() == 32);
const _: () = assert!(core::mem::size_of::<Read>() == 8);
const _: () = assert!(core::mem::size_of::<Walk>() == 176);
const _: () = assert!(core::mem::size_of::<PathStep>() == 40);
const _: () = assert!(core::mem::size_of::<FrameCheck>() == 24);
const _: () = assert!(
    core::mem::size_of::<Awaits>()
        == MAX_FRAME_CHECKS * 24 + 16 + (3 + MAX_NEXT) * (MAX_STEPS * 40 + 8)
);

/// How a sample's walk of interpreter frames went.
pub mod walk {
    /// Its process has no walk.
    pub const NONE: u32 = 0;
    /// The runtime keeps no state for the thread, as for one it does not
    /// run on.
    pub const NO_THREAD: u32 = 1;
    /// To the outermost frame.
    pub const DONE: u32 = 2;
    /// Cut at `MAX_WALKED_FRAMES`.
    pub const CUT: u32 = 3;
    /// A thread's state or frame could not be read, or the native stack's
    /// frame pointers were not walked.
    pub const FAILED: u32 = 4;
    /// The thread's state was not among the first `MAX_THREADS` searched.
    pub const UNSEARCHED: u32 = 5;
}

/// The user registers a stack copy is unwound from.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UserRegisters {
    pub ip: u64,
    pub sp: u64,
    pub bp: u64,
    /// Whether they are those of 32-bit code.
    pub compat: u64,
}

const _: () = assert!(core::mem::size_of::<UserRegisters>() == 32);
