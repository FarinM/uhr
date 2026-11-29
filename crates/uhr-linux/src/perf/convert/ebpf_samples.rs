//! The samples of uhr's eBPF programs, of CPU time, page faults and
//! wakeups, as they are read from the file the programs' samples went to.

use std::fs::File;
use std::io::{self, BufReader, Read};
use std::mem::size_of;
use std::os::unix::fs::FileExt;
use std::path::Path;

use uhr_core::recording::{FaultSample, Mode, Sample, StackCoverage, Waker, Wakeup};
use uhr_core::runtimes::stacks;
use uhr_core::runtimes::walker::Status;
use uhr_ebpf::{MAX_FRAMES, SampleHeader, UserRegisters, event, mode, walk};

use super::super::unwind::UserCopy;
use super::super::{Result, io_error};
use super::{ChainContext, EbpfSamples, State, ThreadId, Unwound, lossy, unexpected, unwinding};
use crate::interpreters::Interpreters;

pub(super) fn ebpf_coverage(
    state: &State,
    max_stack_depth: u32,
    samples: EbpfSamples,
) -> StackCoverage {
    let stack_bytes = samples.stack_bytes;
    let (unwinding, _) = unwinding(stack_bytes);
    StackCoverage {
        unwinding,
        stack_copy_bytes: stack_bytes,
        samples: state.ebpf_samples,
        page_fault_samples: samples
            .page_faults
            .then_some(state.page_faults.len() as u64),
        off_cpu_intervals: None,
        // The kernel reports throttling in an event's buffer, and the
        // events the programs sample at have none.
        throttle_events: None,
        max_stack_depth: ebpf_depth(max_stack_depth),
        stacks_at_stack_limit: state.ebpf_stacks.at_limit,
        stacks_cut_at_stack_copy: stack_bytes.map(|_| state.ebpf_stacks.cut_at_copy),
        stacks_not_unwound: stack_bytes.map(|_| state.ebpf_stacks.not_unwound),
        interpreters: state.interpreted.coverage(),
    }
}

/// The deepest stack uhr's eBPF programs take, kernel and user frames
/// together: the kernel's limit, or their room for frames if lower.
fn ebpf_depth(max_stack_depth: u32) -> u32 {
    max_stack_depth.min(MAX_FRAMES as u32)
}

/// The samples of uhr's eBPF programs, in the order they were taken. The
/// ring buffer they come through has them in the order the CPUs wrote
/// them, which is not quite that.
pub(super) struct EbpfReader<'a> {
    path: &'a Path,
    file: File,
    /// Where each sample is, by time.
    index: Vec<Indexed>,
    next: usize,
    period_ns: u64,
    /// The bytes of user stack each copy was asked for.
    stack_bytes: Option<u32>,
    interpreters: &'a Interpreters,
    buffer: Vec<u8>,
}

/// When a sample was taken, and where in the file it is. In this order, so
/// that they sort by time.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Indexed {
    time_ns: u64,
    at: u64,
    len: u32,
}

impl<'a> EbpfReader<'a> {
    pub(super) fn open(samples: EbpfSamples<'a>) -> Result<Self> {
        let path = samples.path;
        let file = File::open(path).map_err(io_error("opening", path))?;
        let mut reader = BufReader::new(&file);
        let mut index = Vec::new();
        let mut at = 0;
        loop {
            let mut len = [0; 4];
            match reader.read_exact(&mut len) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                result => result.map_err(io_error("reading", path))?,
            }
            let len = u32::from_le_bytes(len);
            if (len as usize) < size_of::<SampleHeader>() {
                return Err(unexpected(format!("an eBPF sample of {len} bytes")));
            }
            // The time comes first.
            let mut time = [0; 8];
            reader
                .read_exact(&mut time)
                .map_err(io_error("reading", path))?;
            reader
                .seek_relative(i64::from(len) - 8)
                .map_err(io_error("reading", path))?;
            index.push(Indexed {
                time_ns: u64::from_ne_bytes(time),
                at: at + 4,
                len,
            });
            at += 4 + u64::from(len);
        }
        index.sort_unstable();
        Ok(Self {
            path,
            file,
            index,
            next: 0,
            period_ns: samples.period_ns,
            stack_bytes: samples.stack_bytes,
            interpreters: samples.interpreters,
            buffer: Vec::new(),
        })
    }

    /// Adds the samples taken before `until` to `state`, or all that are
    /// left.
    pub(super) fn add(&mut self, state: &mut State, until: Option<u64>) -> Result<()> {
        while let Some(&Indexed { time_ns, at, len }) = self.index.get(self.next) {
            if until.is_some_and(|until| time_ns >= until) {
                break;
            }
            self.buffer.resize(len as usize, 0);
            self.file
                .read_exact_at(&mut self.buffer, at)
                .map_err(io_error("reading", self.path))?;
            // SAFETY: the sample is longer than the header, which is plain
            // numbers, any bits of which are valid.
            let header: SampleHeader =
                unsafe { std::ptr::read_unaligned(self.buffer.as_ptr().cast()) };
            let mut rest = &self.buffer[size_of::<SampleHeader>()..];
            let wakeup = match header.event {
                event::WAKEUP if rest.len() >= size_of::<uhr_ebpf::Wakeup>() => {
                    let wakeup: uhr_ebpf::Wakeup;
                    (wakeup, rest) = (
                        // SAFETY: as for the header.
                        unsafe { std::ptr::read_unaligned(rest.as_ptr().cast()) },
                        &rest[size_of::<uhr_ebpf::Wakeup>()..],
                    );
                    Some(wakeup)
                }
                event::WAKEUP => {
                    return Err(unexpected(format!("a wakeup of {len} bytes")));
                }
                _ => None,
            };
            let (kernel, user) = (header.kernel_frames as usize, header.user_frames as usize);
            let ends = header.frame_ends != 0;
            let count = kernel + user * (1 + usize::from(ends));
            let copied = match header.copy {
                0 => 0,
                _ => size_of::<UserRegisters>() + header.stack_bytes as usize,
            };
            let walked = header.walked_frames as usize * header.walked_bytes as usize;
            if rest.len() != count * 8 + copied + walked {
                return Err(unexpected(format!(
                    "an eBPF sample of {len} bytes with {count} frames, a {copied}-byte copy \
                     and {walked} bytes of interpreter frames"
                )));
            }
            let (frames, rest) = rest.split_at(count * 8);
            let (rest, walked) = rest.split_at(copied);
            let word =
                |at: usize| u64::from_ne_bytes(frames[at * 8..at * 8 + 8].try_into().unwrap());
            let frames: Vec<(u64, Option<u64>)> = (0..kernel)
                .map(|i| (word(i), None))
                .chain((0..user).map(|i| match ends {
                    // 0 for the outermost.
                    true => (
                        word(kernel + 2 * i),
                        Some(word(kernel + 2 * i + 1)).filter(|&e| e != 0),
                    ),
                    false => (word(kernel + i), None),
                }))
                .collect();
            let copy = (header.copy != 0).then(|| {
                let (registers, stack) = rest.split_at(size_of::<UserRegisters>());
                // SAFETY: as for the header, plain numbers, as many bytes.
                let registers: UserRegisters =
                    unsafe { std::ptr::read_unaligned(registers.as_ptr().cast()) };
                UserCopy {
                    ip: registers.ip,
                    sp: registers.sp,
                    bp: registers.bp,
                    compat: registers.compat != 0,
                    stack,
                    full: Some(header.stack_bytes) == self.stack_bytes,
                }
            });
            match wakeup {
                Some(wakeup) => state.wakeup(&header, &wakeup, frames.into_iter(), copy),
                None => state.ebpf_sample(
                    &header,
                    frames.into_iter(),
                    copy,
                    Some(Walked {
                        interpreters: self.interpreters,
                        records: walked,
                    }),
                    self.period_ns,
                ),
            }
            self.next += 1;
        }
        Ok(())
    }
}

/// Whether the kernel function `name` is where it enters an interrupt or
/// an exception, past which a stack taken in the interrupt goes on into the
/// code it interrupted: on x86-64 each has an `asm_` stub, and on arm64 one
/// for those taken in the kernel. A softirq can run on the stack of the
/// thread that enabled them, with no entry, from `handle_softirqs`, or
/// `__do_softirq` on older kernels.
pub(super) fn interrupt_entry(name: &str) -> bool {
    name.starts_with("asm_")
        || name.starts_with("el1h_64_")
        || name == "handle_softirqs"
        || name == "__do_softirq"
}

/// The first of `frames`, leaf first, in one of the sorted `functions`.
fn first_frame_in(functions: &[(u64, u64)], frames: &[(u64, Option<u64>)]) -> Option<usize> {
    frames.iter().enumerate().position(|(i, &(address, _))| {
        // All but the leaf are return addresses.
        let address = address.saturating_sub(u64::from(i > 0));
        let after = functions.partition_point(|&(start, _)| start <= address);
        after
            .checked_sub(1)
            .is_some_and(|i| address < functions[i].1)
    })
}

/// The interpreter frames a sample's walk copied, one record each, and the
/// interpreters that say what they are of.
struct Walked<'a> {
    interpreters: &'a Interpreters,
    records: &'a [u8],
}

/// A sample's frames, leaf first, and where each ends on the stack, where
/// known.
struct EbpfFrames {
    stack: Vec<u32>,
    ends: Vec<Option<u64>>,
    /// With a stack copy, how unwinding it went.
    unwound: Option<Unwound>,
}

impl State {
    /// A sample of uhr's eBPF programs, with its kernel frames and then its
    /// user frames, each leaf first, or with the user registers and stack
    /// to unwind instead of the user frames.
    fn ebpf_sample(
        &mut self,
        header: &SampleHeader,
        frames: impl Iterator<Item = (u64, Option<u64>)>,
        copy: Option<UserCopy>,
        walked: Option<Walked>,
        period_ns: u64,
    ) {
        let (pid, tid, time_ns) = (header.tgid, header.tid, header.time_ns);
        let thread = ThreadId { pid, tid };
        // perf follows a thread from its start, or from when it attached,
        // until it exits. One the target started while perf attached has no
        // record, nor do its mappings, and a later thread with the ids of one
        // that exited is another.
        let alive = self
            .threads
            .get(&thread)
            .is_some_and(|thread| thread.end_ns.is_none_or(|end| time_ns <= end));
        if !alive {
            self.ebpf_untracked += 1;
            return;
        }
        self.seen_at(time_ns);
        self.thread(thread);
        self.off_cpu.seen_on_cpu(thread, time_ns);
        let EbpfFrames {
            mut stack,
            mut ends,
            unwound,
        } = self.ebpf_frames(header, frames, copy);
        let limit = ebpf_depth(self.max_stack_depth) as usize;
        let (mode, context) = match header.mode {
            mode::KERNEL => (Mode::Kernel, ChainContext::Kernel),
            mode::USER => (Mode::User, ChainContext::User),
            _ => (Mode::Unknown, ChainContext::Other),
        };
        // In a guest, or both walks failed.
        if stack.is_empty() {
            stack.push(self.frame(pid, context, header.ip, false));
            ends.push(None);
        }
        // Whether the native stack lost its outer end.
        let cut_short = self.ebpf_stacks.add(stack.len(), limit, unwound);
        if let Some(walked) = walked {
            self.add_walked(header, &mut stack, &ends, walked, cut_short);
        }
        let stack = self.stacks.intern(stack);
        if header.event == event::PAGE_FAULT {
            self.page_faults.push(FaultSample {
                time_ns,
                pid,
                tid,
                cpu: Some(header.cpu),
                mode,
                stack,
                faults: header.period,
                address: header.address,
            });
            return;
        }
        self.ebpf_samples += 1;
        self.samples.push(Sample {
            time_ns,
            pid,
            tid,
            cpu: Some(header.cpu),
            mode,
            stack: Some(stack),
            cpu_ns: period_ns,
        });
    }

    /// The frames of a sample of uhr's eBPF programs, its kernel frames and
    /// then its user frames, or with the user frames unwound from `copy`.
    fn ebpf_frames(
        &mut self,
        header: &SampleHeader,
        frames: impl Iterator<Item = (u64, Option<u64>)>,
        copy: Option<UserCopy>,
    ) -> EbpfFrames {
        let pid = header.tgid;
        let kernel = header.kernel_frames as usize;
        let mut stack = Vec::new();
        let mut ends = Vec::new();
        for (i, (address, end)) in frames.enumerate() {
            let context = if i < kernel {
                ChainContext::Kernel
            } else {
                ChainContext::User
            };
            let first = i == 0 || i == kernel;
            stack.push(self.frame(pid, context, address, !first));
            ends.push(end);
        }
        let mut unwound = None;
        if let (Some(copy), Some(unwinding)) = (copy, self.unwinding.as_mut()) {
            let ids = self.processes.get(&pid).map_or(&[][..], Vec::as_slice);
            let limit = ebpf_depth(self.max_stack_depth) as usize;
            let room = limit.saturating_sub(stack.len());
            let user = unwinding.unwind(&copy, pid, ids, &self.mappings, room);
            unwound = Some(Unwound::of(&user));
            for frame in user.frames {
                stack.push(self.frame(
                    pid,
                    ChainContext::User,
                    frame.address,
                    frame.return_address,
                ));
                ends.push(frame.end);
            }
        }
        EbpfFrames {
            stack,
            ends,
            unwound,
        }
    }

    /// The kernel waking a thread of the target's, as uhr's eBPF programs
    /// saw it, with the stack of what the CPU ran: an interrupt, or the
    /// thread that woke it.
    pub(super) fn wakeup(
        &mut self,
        header: &SampleHeader,
        wakeup: &uhr_ebpf::Wakeup,
        frames: impl Iterator<Item = (u64, Option<u64>)>,
        copy: Option<UserCopy>,
    ) {
        self.seen_at(header.time_ns);
        let mut frames: Vec<_> = frames.collect();
        let waker = match wakeup.interrupt {
            0 => {
                let name = wakeup.comm.split(|&b| b == 0).next().unwrap_or_default();
                Waker::Thread {
                    pid: header.tgid,
                    tid: header.tid,
                    name: lossy(name),
                }
            }
            _ => {
                // The code the interrupt interrupted had no part in it.
                if let Some(entry) = first_frame_in(&self.interrupt_entries, &frames) {
                    frames.truncate(entry + 1);
                }
                Waker::Interrupt
            }
        };
        // Frames before it are the kernel's way to the program, which is
        // longer on arm64, or with another probe on the tracepoint.
        let own = first_frame_in(&self.wake_functions, &frames).unwrap_or(0);
        frames.drain(..own);
        let header = &SampleHeader {
            kernel_frames: header.kernel_frames - own as u32,
            ..*header
        };
        let EbpfFrames { stack, unwound, .. } = self.ebpf_frames(header, frames.into_iter(), copy);
        let limit = ebpf_depth(self.max_stack_depth) as usize;
        self.ebpf_stacks.add(stack.len() + own, limit, unwound);
        let stack = (!stack.is_empty()).then(|| self.stacks.intern(stack));
        let woken = ThreadId {
            pid: wakeup.tgid,
            tid: wakeup.tid,
        };
        self.off_cpu.wake(
            woken,
            Wakeup {
                time_ns: header.time_ns,
                waker,
                stack,
            },
        );
    }

    /// Puts the interpreter frames a sample walked into its native stack,
    /// leaf first. `cut_short` if the native stack lost its outer end.
    fn add_walked(
        &mut self,
        header: &SampleHeader,
        stack: &mut Vec<u32>,
        ends: &[Option<u64>],
        walked: Walked,
        cut_short: bool,
    ) {
        let Walked {
            interpreters,
            records,
        } = walked;
        let program = (header.tgid, header.exec);
        let (at, first) = interpreters.of(program, header.time_ns);
        let Some(of) = at.or(first) else {
            return;
        };
        let status = match header.walk {
            walk::NONE => None,
            walk::NO_THREAD => Some(Status::NoThread),
            walk::UNSEARCHED => Some(Status::Unsearched),
            walk::FAILED => Some(Status::Failed),
            walk::CUT => Some(Status::Cut),
            _ => Some(Status::Done),
        };
        let code = |address| interpreters.code(program, address, header.time_ns);
        let walk = stacks::Walk {
            program,
            walked: at,
            of,
            status,
            records,
            // A record is a frame's address, then what was copied of the frame.
            record_bytes: header.walked_bytes.max(9) as usize,
            awaited: header.awaited as usize,
            code: &code,
            cut_short,
            frame_pointers: header.frame_ends != 0,
        };
        self.interpreted.add(&mut self.frames, stack, ends, &walk);
    }
}

/// A CPU sample taken in the kernel with nothing in it, for a test to fill
/// in.
#[cfg(test)]
pub(super) fn empty_sample() -> SampleHeader {
    SampleHeader {
        time_ns: 0,
        ip: 0,
        period: 0,
        address: 0,
        event: event::CPU_CLOCK,
        tgid: 0,
        tid: 0,
        cpu: 0,
        mode: mode::KERNEL,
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

#[cfg(test)]
mod tests {
    use super::super::ids;
    use super::*;

    #[test]
    fn leaves_out_ebpf_samples_of_threads_perf_has_no_record_of_then() {
        let mut state = State::new(127);
        // A kernel thread, which has no mappings, and a thread that exits.
        state.comm(ids(1, 1), "rcu_preempt".into(), false, None);
        state.comm(ids(3, 3), "short".into(), false, None);
        state.exit(ids(3, 3), Some(4));
        let header = |tgid| SampleHeader {
            time_ns: 5,
            ip: 0xffff_0000_1000,
            period: 1000,
            tgid,
            tid: tgid,
            kernel_frames: 1,
            ..empty_sample()
        };
        for pid in [1, 2, 3] {
            state.ebpf_sample(
                &header(pid),
                [(0xffff_0000_1000, None)].into_iter(),
                None,
                None,
                1000,
            );
        }
        assert_eq!((state.samples.len(), state.ebpf_untracked), (1, 2));
        assert_eq!(state.samples[0].pid, 1);
        assert!(!state.threads.contains_key(&ids(2, 2)));
    }

    #[test]
    fn takes_an_exec_by_another_thread_for_a_new_main_thread() {
        let mut state = State::new(127);
        state.comm(ids(1, 1), "app".into(), false, None);
        state.fork(ids(1, 2), Some(ids(1, 1)), Some(1));
        state.exit(ids(1, 1), Some(5));
        state.comm(ids(1, 1), "worker".into(), true, Some(6));
        let header = SampleHeader {
            time_ns: 7,
            ip: 0x1010,
            period: 1000,
            tgid: 1,
            tid: 1,
            mode: mode::USER,
            user_frames: 1,
            ..empty_sample()
        };
        state.ebpf_sample(&header, [(0x1010, None)].into_iter(), None, None, 1000);
        assert_eq!((state.samples.len(), state.ebpf_untracked), (1, 0));
        let threads = state.take_threads();
        let main: Vec<_> = threads
            .iter()
            .filter(|t| t.tid == 1)
            .map(|t| (t.start_ns, t.end_ns))
            .collect();
        assert_eq!(main, [(None, Some(5)), (Some(6), None)]);
    }

    #[test]
    fn puts_ebpf_samples_of_page_faults_apart_with_their_period() {
        let mut state = State::new(127);
        state.comm(ids(1, 1), "app".into(), false, None);
        let header = |event, period, address| SampleHeader {
            time_ns: 7,
            ip: 0x1010,
            period,
            address,
            event,
            tgid: 1,
            tid: 1,
            mode: mode::USER,
            user_frames: 1,
            ..empty_sample()
        };
        for header in [
            header(event::CPU_CLOCK, 1000, 0),
            header(event::PAGE_FAULT, 167, 0x7f00_0000),
        ] {
            state.ebpf_sample(&header, [(0x1010, None)].into_iter(), None, None, 1000);
        }
        assert_eq!((state.samples.len(), state.ebpf_samples), (1, 1));
        let faults: Vec<_> = state
            .page_faults
            .iter()
            .map(|f| (f.pid, f.faults, f.address))
            .collect();
        assert_eq!(faults, [(1, 167, 0x7f00_0000)]);
        assert_eq!(Some(state.page_faults[0].stack), state.samples[0].stack);
    }

    #[test]
    fn takes_softirq_functions_for_entries() {
        for name in [
            "handle_softirqs",
            "__do_softirq",
            "asm_sysvec_apic_timer_interrupt",
        ] {
            assert!(interrupt_entry(name), "{name}");
        }
        for name in ["__local_bh_enable_ip", "do_softirq", "irq_exit_rcu"] {
            assert!(!interrupt_entry(name), "{name}");
        }
    }
}
