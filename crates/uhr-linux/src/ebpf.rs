//! uhr's own eBPF programs, which sample the target's stacks, see its
//! threads woken, and count and time its syscalls.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, Map, MapData, MapError, PerCpuArray, ProgramArray, RingBuf};
use aya::programs::fexit::FExitLinkId;
use aya::programs::perf_event::{
    PerfEventConfig, PerfEventLinkId, PerfEventScope, SamplePolicy, SoftwareEvent,
};
use aya::programs::raw_trace_point::RawTracePointLinkId;
use aya::programs::trace_point::TracePointLinkId;
use aya::programs::{FExit, PerfEvent, ProgramError, RawTracePoint, TracePoint};
use aya::util::{nr_cpus, online_cpus};
use aya::{Btf, Ebpf, EbpfLoader};
use syscalls::Sysno;
use tracing::{debug, warn};
use uhr_core::error::with_causes;
use uhr_core::recording::SyscallCalls;
use uhr_ebpf::{
    ACTIVE, BUCKETS, CALL_INTERVAL_SHIFT, CallKey, Calls, HELD, NO_OFFSET, SKIP, Sample, Start,
    capture, tail_call,
};

use crate::btf;
use crate::clock::monotonic_ns;
use crate::interpreters::{Finder, Interpreters, Maps, Walked};

/// Why the eBPF collector could not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "this uhr was built without its eBPF programs, which need nightly Rust with rust-src \
         and bpf-linker to build"
    )]
    NotBuilt,
    #[error("loading eBPF needs root, or CAP_BPF and CAP_PERFMON")]
    NotPermitted,
    #[error("loading uhr's eBPF programs")]
    Load(#[source] aya::EbpfError),
    #[error("the eBPF program {0}")]
    Program(&'static str, #[source] aya::programs::ProgramError),
    #[error("the eBPF map {0}")]
    Map(&'static str, #[source] aya::maps::MapError),
    #[error("reading the kernel's BTF")]
    Btf(#[source] aya::BtfError),
    #[error("uhr's eBPF programs have no {0}")]
    Missing(&'static str),
    #[error("without the kernel's BTF, uhr's eBPF programs can't tell which thread it woke")]
    NoTaskLayout,
    #[error(
        "uhr's eBPF programs found no preempt count to tell the kernel's interrupts apart from \
         the threads they interrupt"
    )]
    NoPreemptCount,
    #[error(
        "uhr runs in a PID namespace of its own, as in a container, and its eBPF programs know \
         processes by their ids outside it"
    )]
    PidNamespace,
    #[error("reading uhr's PID namespace")]
    Namespace(#[source] io::Error),
    #[error("reading which CPUs the host has")]
    Cpus(#[source] io::Error),
    #[error("writing the samples to {}", .path.display())]
    Samples {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl Error {
    /// The kernel refuses with EPERM wherever it is first asked, which is
    /// deep in aya's errors.
    fn or_not_permitted(self) -> Self {
        let mut source = self.source();
        while let Some(error) = source {
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error()))
            {
                return Error::NotPermitted;
            }
            source = error.source();
        }
        self
    }
}

/// The object file of the programs, which a uhr built without the toolchain
/// for them has not.
#[cfg(uhr_ebpf)]
static OBJECT: Option<&[u8]> = Some(aya::include_bytes_aligned!(concat!(
    env!("OUT_DIR"),
    "/uhr-ebpf"
)));
#[cfg(not(uhr_ebpf))]
static OBJECT: Option<&[u8]> = None;

/// One of uhr's eBPF programs, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Program {
    name: &'static str,
    hook: Hook,
    /// Whether it serves sampling, which only some architectures have.
    samples: bool,
}

/// Where the kernel runs a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hook {
    /// The tracepoint of the program's name, in this category.
    Tracepoint(&'static str),
    /// The raw tracepoint of the program's name.
    RawTracepoint,
    /// An event of each CPU, or another program at one that goes on in it.
    PerfEvent,
    /// The return of this kernel function.
    FExit(&'static str),
}

impl Program {
    const fn new(name: &'static str, hook: Hook) -> Self {
        Self {
            name,
            hook,
            samples: false,
        }
    }

    const fn sampling(name: &'static str, hook: Hook) -> Self {
        Self {
            name,
            hook,
            samples: true,
        }
    }
}

const SAMPLER: Program = Program::sampling("sample", Hook::PerfEvent);

/// The sampler at page faults.
const FAULT_SAMPLER: Program = Program::sampling("sample_fault", Hook::PerfEvent);

/// The programs the sampler goes on in to walk interpreter frames, each
/// with its place among the tail calls.
const WALKERS: [(u32, Program); tail_call::PROGRAMS as usize] = [
    (
        tail_call::WALK_FRAMES,
        Program::sampling("walk_frames", Hook::PerfEvent),
    ),
    (
        tail_call::WALK_NATIVE,
        Program::sampling("walk_native", Hook::PerfEvent),
    ),
    (
        tail_call::WALK_MEMORY,
        Program::sampling("walk_memory", Hook::PerfEvent),
    ),
    (
        tail_call::WALK_AWAITED,
        Program::sampling("walk_awaited", Hook::PerfEvent),
    ),
];

/// The programs that follow the processes the target starts.
const FOLLOWERS: [Program; 2] = [
    Program::new("task_newtask", Hook::Tracepoint("task")),
    Program::new("sched_process_exec", Hook::Tracepoint("sched")),
];

/// The programs that let go of a process: when its last thread exits, or,
/// where the kernel's BTF does not say how to see that, once it is freed,
/// by when a new process can have taken its id.
const LET_GO: Program = Program::new("sched_process_exit", Hook::Tracepoint("sched"));
const LET_GO_LATE: Program = Program::new("sched_process_free", Hook::Tracepoint("sched"));

/// The program that sees CPUs go offline and online.
const HOTPLUG: Program = Program::sampling("cpuhp_enter", Hook::Tracepoint("cpuhp"));

/// The program that sees the target's threads woken.
const WAKER: Program = Program::sampling("sched_waking", Hook::RawTracepoint);

/// The program that counts the times each process maps a file's code.
const MAPPING: Program = Program::sampling("mmap_return", Hook::FExit("ksys_mmap_pgoff"));

/// The programs that count syscalls, and keep the names of the threads that
/// make them.
const SYSCALLS: [Program; 3] = [
    Program::new("sys_enter", Hook::RawTracepoint),
    Program::new("sys_exit", Hook::RawTracepoint),
    Program::new("task_rename", Hook::RawTracepoint),
];

/// Every program, in the order a recording lists the tags of those that
/// ran.
fn all_programs() -> impl Iterator<Item = Program> {
    [SAMPLER, FAULT_SAMPLER]
        .into_iter()
        .chain(WALKERS.map(|(_, walker)| walker))
        .chain(FOLLOWERS)
        .chain([LET_GO, LET_GO_LATE, HOTPLUG, WAKER, MAPPING])
        .chain(SYSCALLS)
}

/// Whether the programs can sample here: the sampler reads the registers
/// of these architectures only.
pub(crate) const CAN_SAMPLE: bool = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));

/// Room for samples while uhr is between reads, a few milliseconds apart.
const SAMPLE_BUFFER: u32 = 16 << 20;

/// Room for each CPU's samples with stack copies, for a few times as long.
const COPY_BUFFER_PER_CPU: u32 = 2 << 20;

/// The most kernel memory, which it can't swap out, that samples with
/// stack copies take.
const MAX_COPY_BUFFER: u32 = 1 << 30;

/// How often the samples are copied out of the ring buffer.
const READ_EVERY: Duration = Duration::from_millis(20);

pub(crate) struct Options {
    pub(crate) syscalls: bool,
    /// Syscalls not to count, of those `syscalls` counts.
    pub(crate) skipped: Vec<Sysno>,
    pub(crate) sampling: Option<Sampling>,
    /// See the target's threads woken, if they sample.
    pub(crate) wakeups: bool,
}

/// Sampling at every tick of each CPU's clock, `period_ns` apart, into
/// `path`, stacks of up to `max_stack` frames.
pub(crate) struct Sampling {
    pub(crate) period_ns: u64,
    /// Sampling at page faults too, one in every this many on each CPU.
    pub(crate) fault_period: Option<u64>,
    pub(crate) path: PathBuf,
    pub(crate) max_stack: u32,
    /// The bytes of user stack to copy with each sample, for uhr to unwind.
    /// `None` to walk user stacks with frame pointers.
    pub(crate) stack_bytes: Option<u32>,
}

/// What the syscall programs counted.
pub(crate) struct Counted {
    pub(crate) calls: Vec<SyscallCalls>,
    /// Calls that found the programs' table of calls full.
    pub(crate) lost: u64,
    /// Renames of a thread by another that the programs could not follow,
    /// for which the calls have no thread names.
    pub(crate) missed_renames: u64,
}

pub(crate) struct Samples {
    /// Samples that found the ring buffer full.
    pub(crate) dropped: u64,
    pub(crate) interpreters: Interpreters,
    /// One in every how many page faults they sampled, if they did.
    pub(crate) fault_period: Option<u64>,
    /// CPUs that came online during the capture, and those that could not
    /// be sampled by its end.
    pub(crate) late_cpus: u32,
    pub(crate) unsampled_cpus: u32,
    /// CPUs that went offline and back during the capture, as across a
    /// suspend, whose sampling uhr restarted, and at most how long they
    /// went unsampled until then, in all.
    pub(crate) restarted_cpus: u32,
    pub(crate) unsampled_ns: u64,
    /// Whether samples tell a thread running a virtual machine's guest
    /// apart.
    pub(crate) tells_guests: bool,
}

/// What the programs found. Each part is `None` if it was not asked for.
pub(crate) struct Found {
    pub(crate) syscalls: Option<Counted>,
    pub(crate) samples: Option<Samples>,
    /// Whether they saw the target's threads woken, with the wakeups that
    /// found their ring buffer full, or why not.
    pub(crate) wakeups: Option<Result<u64, Error>>,
    /// Processes the target started that found the programs' table of
    /// processes full, which they then did not follow.
    pub(crate) unfollowed: u64,
    /// Whether the programs let go of a process only once it was freed.
    pub(crate) let_go_late: bool,
    /// The tags of the programs that ran, in hex.
    pub(crate) tags: Vec<String>,
}

/// The programs count and sample only between `begin` and `end`, so that
/// they can start before the capture and fail before it too.
pub(crate) struct Programs {
    ebpf: Ebpf,
    /// Those that follow the processes the target starts, and let go of
    /// those that end.
    followers: Vec<Attached>,
    let_go_late: bool,
    counter: Option<Counter>,
    sampler: Option<Sampler>,
    /// When the capture ended, once it has, or why it could not be ended.
    ended: Option<Result<u64, Error>>,
}

/// What the programs found, and the programs: detached, but loaded until
/// unloaded, so that the kernel's symbols still name them.
pub(crate) struct Stopped {
    found: Found,
    loaded: Ebpf,
}

impl Stopped {
    pub(crate) fn unload(self) -> Found {
        drop(self.loaded);
        self.found
    }
}

impl Programs {
    /// Loads the programs `options` asks for, for `pid` and the processes it
    /// starts, which they count and sample from `begin` on, or for a target
    /// `held` before its exec, from the exec.
    pub(crate) fn start(pid: u32, held: bool, options: &Options) -> Result<Self, Error> {
        let wakeups = options.wakeups && options.sampling.is_some();
        let layout = Layout::read(wakeups);
        let mut ebpf = load_all(options.sampling.as_ref(), wakeups, layout)?;
        let state = if held { HELD } else { ACTIVE };
        let mut targets = targets(&mut ebpf)?;
        targets
            .insert(pid, state, 0)
            .map_err(|e| targets.error(e).or_not_permitted())?;
        let let_go = if layout.exits.is_some() {
            LET_GO
        } else {
            LET_GO_LATE
        };
        let mut followers = Vec::new();
        for program in FOLLOWERS.into_iter().chain([let_go]) {
            followers.push(attach(&mut ebpf, program).map_err(Error::or_not_permitted)?);
        }
        let counter = match options.syscalls {
            true => Some(Counter::start(&mut ebpf, &options.skipped)?),
            false => None,
        };
        let sampler = match &options.sampling {
            Some(sampling) => Some(Sampler::start(&mut ebpf, sampling, wakeups, layout)?),
            None => None,
        };
        Ok(Self {
            ebpf,
            followers,
            let_go_late: layout.exits.is_none(),
            counter,
            sampler,
            ended: None,
        })
    }

    /// Keeps every online CPU sampled while the capture runs.
    pub(crate) fn follow_cpus(&mut self) {
        if let (Some(sampler), None) = (&mut self.sampler, &self.ended) {
            sampler.follow_cpus(&mut self.ebpf);
        }
    }

    /// Takes the calls of the intervals that ended out of their map, which
    /// then stays small.
    pub(crate) fn drain_calls(&mut self) {
        if let (Some(counter), None) = (&mut self.counter, &self.ended) {
            counter.drain(&mut self.ebpf);
        }
    }

    pub(crate) fn samples(&self) -> bool {
        self.sampler.is_some()
    }

    /// Starts the capture.
    pub(crate) fn begin(&mut self) -> Result<(), Error> {
        self.run(capture::RUNNING)
    }

    /// Ends the capture, at once.
    pub(crate) fn end(&mut self) {
        if self.ended.is_none() {
            let now = monotonic_ns();
            self.ended = Some(self.run(capture::STOPPED).map(|()| now));
        }
    }

    fn run(&mut self, running: u32) -> Result<(), Error> {
        let mut map = running_flag(&mut self.ebpf)?;
        map.set(0, running, 0).map_err(|e| map.error(e))
    }

    /// Stops the programs, and reads what they found.
    pub(crate) fn stop(mut self) -> Result<Stopped, Error> {
        let now = match self.ended.take() {
            Some(ended) => ended?,
            None => {
                let now = monotonic_ns();
                self.run(capture::STOPPED)?;
                now
            }
        };
        let Self {
            mut ebpf,
            followers,
            let_go_late,
            mut counter,
            mut sampler,
            ..
        } = self;

        let mut ran = Vec::new();
        if let Some(sampler) = &mut sampler {
            sampler.detach(&mut ebpf, &mut ran)?;
        }
        for attached in followers {
            ran.push(detach(&mut ebpf, attached)?);
        }
        // So their maps stay as they are while read.
        if let Some(counter) = &mut counter {
            counter.detach(&mut ebpf, &mut ran)?;
        }
        let tags = all_programs()
            .filter(|program| ran.contains(program))
            .map(|program| tag(&ebpf, program))
            .collect::<Result<_, _>>()?;

        let (samples, wakeups) = match sampler {
            Some(sampler) => {
                let (samples, wakeups) = sampler.read(&mut ebpf)?;
                (Some(samples), wakeups)
            }
            None => (None, None),
        };
        let syscalls = match counter {
            Some(counter) => Some(counter.read(&mut ebpf, now)?),
            None => None,
        };
        Ok(Stopped {
            found: Found {
                syscalls,
                samples,
                wakeups,
                unfollowed: sum(&mut ebpf, "UNFOLLOWED")?,
                let_go_late,
                tags,
            },
            loaded: ebpf,
        })
    }
}

/// The programs that sample, what serves them, and what reads their
/// samples while they run.
struct Sampler {
    period_ns: u64,
    fault_period: Option<u64>,
    /// Each CPU's events, with when they were opened.
    events: BTreeMap<u32, (Events, u64)>,
    /// The programs that see CPUs come and go, processes map code, and the
    /// target's threads woken, until detached.
    attached: Vec<Attached>,
    /// Whether it sees the target's threads woken, if asked to, or why not.
    wakeups: Option<Result<(), Error>>,
    late_cpus: u32,
    unsampled_cpus: BTreeSet<u32>,
    restarted_cpus: BTreeSet<u32>,
    unsampled_ns: u64,
    /// Every CPU sampled yet, and since when each that went offline since
    /// was not.
    sampled_cpus: BTreeSet<u32>,
    down_since: BTreeMap<u32, u64>,
    tells_guests: bool,
    /// The kernel empties a program array once uhr no longer has it open.
    _tail_calls: ProgramArray<MapData>,
    reader: Reader,
    finder: Finder,
}

/// A CPU's sampling events: at its clock, and at its page faults if asked
/// for.
struct Events {
    clock: Attached,
    faults: Option<Attached>,
}

impl Sampler {
    /// Samples as `sampling` says, and sees the target's threads woken if
    /// `wakeups`.
    fn start(
        ebpf: &mut Ebpf,
        sampling: &Sampling,
        wakeups: bool,
        layout: Layout,
    ) -> Result<Self, Error> {
        let mut rings = vec![samples_ring(ebpf)?];
        if wakeups {
            rings.push(wakeups_ring(ebpf)?);
        }
        load(ebpf, SAMPLER).map_err(Error::or_not_permitted)?;
        if sampling.fault_period.is_some() {
            load(ebpf, FAULT_SAMPLER).map_err(Error::or_not_permitted)?;
        }
        let mut tail_calls = tail_calls(ebpf)?;
        for (place, walker) in WALKERS {
            load(ebpf, walker).map_err(Error::or_not_permitted)?;
            let walker = typed::<PerfEvent>(ebpf, walker)?
                .fd()
                .map_err(|e| Error::Program(walker.name, e))?;
            tail_calls
                .set(place, walker, 0)
                .map_err(|e| tail_calls.error(e))?;
        }
        // Before the CPUs' events, so no step of a CPU's goes unseen.
        let mut attached = vec![attach(ebpf, HOTPLUG).map_err(Error::or_not_permitted)?];
        // A kernel can be built without BTF, or without the trampolines
        // that fexit programs run from, as arm64 before Linux 6.0.
        match attach(ebpf, MAPPING) {
            Ok(mapping) => attached.push(mapping),
            Err(error) => warn!(
                error = with_causes(&error),
                "a runtime loaded after the exec gets its frames read only a while later"
            ),
        }
        let mut events = BTreeMap::new();
        for cpu in online_cpus().map_err(|(_, e)| Error::Cpus(e))? {
            // Before the event opens, so a CPU that goes offline and back in
            // between is seen to.
            let opened = monotonic_ns();
            let of_cpu = Events::open(ebpf, cpu, sampling.period_ns, sampling.fault_period)?;
            events.insert(cpu, (of_cpu, opened));
        }
        let finder = Finder::start(finder_maps(ebpf)?, sampling.stack_bytes.is_none());
        let reader = Reader::start(rings, &sampling.path, finder.sender())?;
        // After the reader, which reads their ring buffer with the samples'.
        let wakeups = wakeups.then(|| {
            let waker = watch_wakeups(ebpf, layout)?;
            attached.push(waker);
            Ok(())
        });
        Ok(Self {
            period_ns: sampling.period_ns,
            fault_period: sampling.fault_period,
            sampled_cpus: events.keys().copied().collect(),
            events,
            attached,
            wakeups,
            late_cpus: 0,
            unsampled_cpus: BTreeSet::new(),
            restarted_cpus: BTreeSet::new(),
            unsampled_ns: 0,
            down_since: BTreeMap::new(),
            tells_guests: layout.task_flags.is_some(),
            _tail_calls: tail_calls.map,
            reader,
            finder,
        })
    }

    /// Keeps every online CPU sampled. The kernel samples none at an event
    /// opened while its CPU was offline, and drops that of a CPU going
    /// offline, which can go and come back between two of uhr's looks, as
    /// across a suspend.
    fn follow_cpus(&mut self, ebpf: &mut Ebpf) {
        let Ok(online) = online_cpus() else {
            return;
        };
        let (down, up) = (cpu_steps(ebpf, "WENT_DOWN"), cpu_steps(ebpf, "CAME_UP"));
        let now = monotonic_ns();
        let opened: Vec<(u32, u64)> = self
            .events
            .iter()
            .map(|(&cpu, &(_, opened))| (cpu, opened))
            .collect();
        for (cpu, opened) in opened {
            let went = down.get(&cpu).copied().filter(|&ns| ns > opened);
            if went.is_some() || !online.contains(&cpu) {
                if let Some((of_cpu, _)) = self.events.remove(&cpu) {
                    of_cpu.close(ebpf);
                }
                self.down_since.entry(cpu).or_insert(went.unwrap_or(now));
            }
        }
        for cpu in online {
            // Not before it is back up from its last step down.
            if self.events.contains_key(&cpu) || down.get(&cpu) > up.get(&cpu) {
                continue;
            }
            // A CPU can show online before perf can sample on it, so one
            // that fails is tried again.
            let Ok(of_cpu) = Events::open(ebpf, cpu, self.period_ns, self.fault_period) else {
                self.unsampled_cpus.insert(cpu);
                continue;
            };
            self.events.insert(cpu, (of_cpu, now));
            self.unsampled_cpus.remove(&cpu);
            if let Some(went) = self.down_since.remove(&cpu) {
                self.restarted_cpus.insert(cpu);
                self.unsampled_ns += now.saturating_sub(went);
            } else if self.sampled_cpus.insert(cpu) {
                self.late_cpus += 1;
            }
        }
    }

    /// Detaches its programs, and adds them to `ran`.
    fn detach(&mut self, ebpf: &mut Ebpf, ran: &mut Vec<Program>) -> Result<(), Error> {
        ran.push(SAMPLER);
        ran.extend(self.fault_period.map(|_| FAULT_SAMPLER));
        ran.extend(WALKERS.map(|(_, walker)| walker));
        for (of_cpu, _) in std::mem::take(&mut self.events).into_values() {
            detach(ebpf, of_cpu.clock)?;
            if let Some(faults) = of_cpu.faults {
                detach(ebpf, faults)?;
            }
        }
        for attached in self.attached.drain(..) {
            ran.push(detach(ebpf, attached)?);
        }
        Ok(())
    }

    /// What it sampled, and the wakeups that found their ring buffer full,
    /// or why it saw none, once detached.
    fn read(self, ebpf: &mut Ebpf) -> Result<(Samples, Option<Result<u64, Error>>), Error> {
        self.reader.finish()?;
        let samples = Samples {
            dropped: sum(ebpf, "DROPPED")?,
            interpreters: self.finder.finish(),
            fault_period: self.fault_period,
            late_cpus: self.late_cpus,
            unsampled_cpus: self.unsampled_cpus.len() as u32,
            restarted_cpus: self.restarted_cpus.len() as u32,
            unsampled_ns: self.unsampled_ns,
            tells_guests: self.tells_guests,
        };
        // After the reader, which has the last of them.
        let wakeups = match self.wakeups {
            Some(Ok(())) => Some(Ok(sum(ebpf, "WAKEUPS_DROPPED")?)),
            Some(Err(error)) => Some(Err(error)),
            None => None,
        };
        Ok((samples, wakeups))
    }
}

impl Events {
    /// Samples `cpu` once every `period_ns`, and at one in every
    /// `fault_period` of its page faults.
    fn open(
        ebpf: &mut Ebpf,
        cpu: u32,
        period_ns: u64,
        fault_period: Option<u64>,
    ) -> Result<Self, Error> {
        let clock = attach_cpu(ebpf, SAMPLER, cpu, SoftwareEvent::CpuClock, period_ns)?;
        let Some(period) = fault_period else {
            return Ok(Self {
                clock,
                faults: None,
            });
        };
        match attach_cpu(ebpf, FAULT_SAMPLER, cpu, SoftwareEvent::PageFaults, period) {
            Ok(faults) => Ok(Self {
                clock,
                faults: Some(faults),
            }),
            // So the CPU is sampled at both or neither.
            Err(error) => {
                let _ = detach(ebpf, clock);
                Err(error)
            }
        }
    }

    fn close(self, ebpf: &mut Ebpf) {
        let _ = detach(ebpf, self.clock);
        if let Some(faults) = self.faults {
            let _ = detach(ebpf, faults);
        }
    }
}

/// Has the kernel run the program that sees the target's threads woken.
fn watch_wakeups(ebpf: &mut Ebpf, layout: Layout) -> Result<Attached, Error> {
    if layout.woken.is_none() {
        return Err(Error::NoTaskLayout);
    }
    if layout.preempt_count.is_none() {
        return Err(Error::NoPreemptCount);
    }
    attach(ebpf, WAKER)
}

/// When each CPU last took a step one way, by `name`'s map.
fn cpu_steps(ebpf: &Ebpf, name: &str) -> BTreeMap<u32, u64> {
    let map = ebpf.map(name);
    let steps = map.and_then(|map| HashMap::<_, u32, u64>::try_from(map).ok());
    steps.map_or_else(BTreeMap::new, |steps| steps.iter().flatten().collect())
}

/// The programs that count syscalls, and what they counted so far.
struct Counter {
    attached: Vec<Attached>,
    /// The calls taken out of their map as the capture goes on, and the
    /// interval they were taken up to, exclusive.
    calls: BTreeMap<CallKey, SyscallCalls>,
    drained_to: u32,
}

impl Counter {
    /// Counts the calls of every syscall but `skipped`.
    fn start(ebpf: &mut Ebpf, skipped: &[Sysno]) -> Result<Self, Error> {
        skip(ebpf, skipped)?;
        let mut attached = Vec::new();
        for program in SYSCALLS {
            attached.push(attach(ebpf, program).map_err(Error::or_not_permitted)?);
        }
        Ok(Self {
            attached,
            calls: BTreeMap::new(),
            drained_to: 0,
        })
    }

    /// Takes the intervals that ended half an interval ago or more out of
    /// the map of calls, which then keeps two at most.
    fn drain(&mut self, ebpf: &mut Ebpf) {
        // The map reuses a removed entry at once, so a program still adding
        // to one would add to another key's. Those that add to an interval
        // run as its calls return, and are long done half an interval on.
        let half = 1 << (CALL_INTERVAL_SHIFT - 1);
        let before = (monotonic_ns().saturating_sub(half) >> CALL_INTERVAL_SHIFT) as u32;
        if before <= self.drained_to {
            return;
        }
        // What is left in the map is read at the end instead.
        let started = Instant::now();
        match drain(ebpf, before, &mut self.calls) {
            Ok(drained) => debug!(
                drained,
                ms = started.elapsed().as_secs_f64() * 1e3,
                "took the counted syscalls of intervals that ended out of their map"
            ),
            Err(error) => warn!(%error, "taking the counted syscalls out of their map"),
        }
        self.drained_to = before;
    }

    /// Detaches its programs, and adds them to `ran`.
    fn detach(&mut self, ebpf: &mut Ebpf, ran: &mut Vec<Program>) -> Result<(), Error> {
        for attached in self.attached.drain(..) {
            ran.push(detach(ebpf, attached)?);
        }
        Ok(())
    }

    /// What it counted until `now`, when the capture ended, once detached.
    fn read(self, ebpf: &mut Ebpf, now: u64) -> Result<Counted, Error> {
        counted(ebpf, now, self.calls)
    }
}

/// Has the syscall programs leave the calls of `skipped` uncounted.
fn skip(ebpf: &mut Ebpf, skipped: &[Sysno]) -> Result<(), Error> {
    let mut map = skipped_syscalls(ebpf)?;
    for &syscall in skipped {
        map.set(syscall as u32, SKIP, 0).map_err(|e| map.error(e))?;
    }
    Ok(())
}

/// Moves the calls of the intervals before `before` out of `CALLS`, into
/// `rows`, and returns how many entries it moved.
fn drain(
    ebpf: &mut Ebpf,
    before: u32,
    rows: &mut BTreeMap<CallKey, SyscallCalls>,
) -> Result<usize, Error> {
    let mut map = calls(ebpf)?;
    let mut ended = Vec::new();
    for entry in map.iter() {
        let (key, calls) = entry.map_err(|e| map.error(e))?;
        if key.interval < before {
            ended.push((key, calls));
        }
    }
    // A key seen twice, as the programs add to the map meanwhile, is
    // removed once.
    let mut drained = 0;
    for (key, calls) in ended {
        if map.remove(&key).is_ok() {
            add(rows, key, &calls);
            drained += 1;
        }
    }
    Ok(drained)
}

fn add(rows: &mut BTreeMap<CallKey, SyscallCalls>, key: CallKey, calls: &Calls) {
    let row = rows.entry(key).or_insert_with(|| row(&key));
    row.calls += calls.calls;
    row.time_ns += calls.ns;
    for (sum, &bucket) in row.latency.iter_mut().zip(&calls.buckets) {
        *sum += u64::from(bucket);
    }
}

/// `rows` holds the calls taken out of `CALLS` during the capture.
fn counted(
    ebpf: &mut Ebpf,
    now: u64,
    mut rows: BTreeMap<CallKey, SyscallCalls>,
) -> Result<Counted, Error> {
    let names = thread_names(ebpf)?;
    let names =
        (names.iter().collect::<Result<BTreeMap<_, _>, _>>()).map_err(|e| names.error(e))?;
    let missed_renames = sum(ebpf, "MISSED_RENAMES")?;
    // Some thread's calls are under a name it no longer had, and which
    // thread's is unknown.
    let name = |key: u64| match missed_renames {
        0 => names.get(&key).map(thread_name),
        _ => None,
    };
    let left = calls(ebpf)?;
    for entry in left.iter() {
        let (key, calls) = entry.map_err(|e| left.error(e))?;
        add(&mut rows, key, &calls);
    }
    let starts = call_starts(ebpf)?;
    for entry in starts.iter() {
        let (tid, start) = entry.map_err(|e| starts.error(e))?;
        // A thread that exits lets go of its entry, but where the programs
        // see only its task freed, it can be there until then.
        let ends = [Sysno::exit, Sysno::exit_group].map(|s| s as u32);
        let alive = Path::new(&format!("/proc/{}/task/{tid}", start.tgid)).exists();
        if start.ns == 0 || !alive || ends.contains(&start.nr) {
            continue;
        }
        let key = CallKey {
            tgid: start.tgid,
            tid,
            nr: start.nr,
            interval: (now >> CALL_INTERVAL_SHIFT) as u32,
            name: start.name,
        };
        rows.entry(key).or_insert_with(|| row(&key)).unfinished_ns =
            Some(now.saturating_sub(start.ns));
    }
    // A thread's calls under each name it had come together.
    let mut rows: Vec<(CallKey, SyscallCalls)> = rows.into_iter().collect();
    rows.sort_by_key(|(key, _)| (key.tgid, key.tid, key.name, key.nr, key.interval));
    let calls = rows.into_iter().map(|(key, row)| SyscallCalls {
        thread_name: name(key.name),
        ..row
    });
    Ok(Counted {
        calls: calls.collect(),
        lost: sum(ebpf, "LOST")?,
        missed_renames,
    })
}

/// A thread's name as the kernel keeps it, which ends at the first zero.
fn thread_name(comm: &[u8; 16]) -> String {
    let name = comm.split(|&b| b == 0).next().unwrap_or_default();
    String::from_utf8_lossy(name).into_owned()
}

/// The total of a per-CPU counter.
fn sum(ebpf: &mut Ebpf, name: &'static str) -> Result<u64, Error> {
    let counter: Named<PerCpuArray<MapData, u64>> = take(ebpf, name)?;
    let values = counter.get(&0, 0).map_err(|e| counter.error(e))?;
    Ok(values.iter().sum())
}

/// One of the programs' maps, by its name.
struct Named<M> {
    name: &'static str,
    map: M,
}

impl<M> Named<M> {
    fn error(&self, error: MapError) -> Error {
        Error::Map(self.name, error)
    }
}

impl<M> Deref for Named<M> {
    type Target = M;

    fn deref(&self) -> &M {
        &self.map
    }
}

impl<M> DerefMut for Named<M> {
    fn deref_mut(&mut self) -> &mut M {
        &mut self.map
    }
}

/// The map `name`, which stays the programs'.
fn map<'a, M>(ebpf: &'a mut Ebpf, name: &'static str) -> Result<Named<M>, Error>
where
    M: TryFrom<&'a mut Map, Error = MapError>,
{
    let map = ebpf.map_mut(name).ok_or(Error::Missing(name))?;
    let map = M::try_from(map).map_err(|e| Error::Map(name, e))?;
    Ok(Named { name, map })
}

/// The map `name`, which uhr takes from the programs: to hold it while
/// they run, or to read it once they stopped.
fn take<M>(ebpf: &mut Ebpf, name: &'static str) -> Result<Named<M>, Error>
where
    M: TryFrom<Map, Error = MapError>,
{
    let map = ebpf.take_map(name).ok_or(Error::Missing(name))?;
    let map = M::try_from(map).map_err(|e| Error::Map(name, e))?;
    Ok(Named { name, map })
}

/// A hash map the programs keep.
type Kept<'a, K, V> = Named<HashMap<&'a mut MapData, K, V>>;

/// The processes the programs follow, each held before its exec or active.
fn targets(ebpf: &mut Ebpf) -> Result<Kept<'_, u32, u8>, Error> {
    map(ebpf, "TARGETS")
}

/// Whether the capture runs.
fn running_flag(ebpf: &mut Ebpf) -> Result<Named<Array<&mut MapData, u32>>, Error> {
    map(ebpf, "RUNNING")
}

/// By syscall number, whether its calls go uncounted.
fn skipped_syscalls(ebpf: &mut Ebpf) -> Result<Named<Array<&mut MapData, u8>>, Error> {
    map(ebpf, "SKIPPED")
}

fn calls(ebpf: &mut Ebpf) -> Result<Kept<'_, CallKey, Calls>, Error> {
    map(ebpf, "CALLS")
}

/// By thread, the call it is in.
fn call_starts(ebpf: &mut Ebpf) -> Result<Kept<'_, u32, Start>, Error> {
    map(ebpf, "STARTS")
}

/// The names threads had, by the keys the calls have for them.
fn thread_names(ebpf: &mut Ebpf) -> Result<Kept<'_, u64, [u8; 16]>, Error> {
    map(ebpf, "NAMES")
}

fn samples_ring(ebpf: &mut Ebpf) -> Result<RingBuf<MapData>, Error> {
    Ok(take(ebpf, "SAMPLES")?.map)
}

fn wakeups_ring(ebpf: &mut Ebpf) -> Result<RingBuf<MapData>, Error> {
    Ok(take(ebpf, "WAKEUPS")?.map)
}

/// The programs the sampler goes on in, by their places.
fn tail_calls(ebpf: &mut Ebpf) -> Result<Named<ProgramArray<MapData>>, Error> {
    take(ebpf, "PROGRAMS")
}

/// What tells the programs how to walk each process's interpreter frames.
fn finder_maps(ebpf: &mut Ebpf) -> Result<Maps, Error> {
    Ok(Maps {
        walks: take(ebpf, "WALKS")?.map,
        awaits: take(ebpf, "AWAITS")?.map,
        threads: take(ebpf, "THREADS")?.map,
    })
}

/// Copies samples, and wakeups, from their ring buffers to a file while
/// recording, each after its length as a 32-bit number.
struct Reader {
    stop: Arc<AtomicBool>,
    /// `None` once joined.
    thread: Option<JoinHandle<io::Result<()>>>,
    path: PathBuf,
}

impl Reader {
    fn start(
        rings: Vec<RingBuf<MapData>>,
        path: &Path,
        walked: Sender<Walked>,
    ) -> Result<Self, Error> {
        let error = |source| Error::Samples {
            path: path.to_owned(),
            source,
        };
        let file = create_private(path).map_err(error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            thread::spawn(move || copy(rings, BufWriter::new(file), &stop, &walked))
        };
        Ok(Self {
            stop,
            thread: Some(thread),
            path: path.to_owned(),
        })
    }

    /// Copies what is left.
    fn finish(mut self) -> Result<(), Error> {
        self.stop.store(true, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        let copied = thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        copied.map_err(|source| Error::Samples {
            path: self.path.clone(),
            source,
        })
    }
}

/// Left running, the thread would copy until uhr exits.
impl Drop for Reader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Only its owner may read it, as perf's data: samples give away where the
/// kernel and the target keep their code, and copies of the target's
/// stack.
fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600).open(path)
}

fn copy(
    mut rings: Vec<RingBuf<MapData>>,
    mut out: BufWriter<File>,
    stop: &AtomicBool,
    walked: &Sender<Walked>,
) -> io::Result<()> {
    loop {
        // Before the last read, so that it gets every sample from before.
        let stopping = stop.load(Ordering::Acquire);
        for ring in &mut rings {
            while let Some(sample) = ring.next() {
                out.write_all(&(sample.len() as u32).to_le_bytes())?;
                out.write_all(&sample)?;
                if let Some(found) = walked_frames(&sample) {
                    // Gone only once uhr stops sampling.
                    let _ = walked.send(found);
                }
            }
        }
        if stopping {
            return out.flush();
        }
        thread::sleep(READ_EVERY);
    }
}

/// What a sample says of its interpreter frames. `None` for a wakeup, which
/// walks none, and can be of any process.
fn walked_frames(sample: &[u8]) -> Option<Walked> {
    // The conversion says why one can't be read.
    let sample = Sample::parse(sample).ok()?;
    if sample.wakeup.is_some() {
        return None;
    }
    let header = sample.header;
    Some(Walked {
        pid: header.tgid,
        exec: header.exec,
        mapped: header.mapped,
        time_ns: header.time_ns,
        status: header.walk,
        record_bytes: sample.walked.record_bytes,
        records: sample.walked.records.to_vec(),
        awaited: header.awaited,
    })
}

/// Loads every program without running them, as recording would. Recording
/// goes on without the one that counts the times processes map code, so
/// why that can't load, if it can't, comes apart.
pub fn check() -> Result<Option<Error>, Error> {
    let mut ebpf = load_all(None, false, Layout::default())?;
    let mut unmapped = None;
    for program in all_programs().filter(|program| CAN_SAMPLE || !program.samples) {
        match load(&mut ebpf, program) {
            Ok(()) => {}
            Err(error) if program == MAPPING => unmapped = Some(error),
            Err(error) => return Err(error.or_not_permitted()),
        }
    }
    Ok(unmapped)
}

/// `program`, as the kind of program it is.
fn typed<'a, T>(ebpf: &'a mut Ebpf, program: Program) -> Result<&'a mut T, Error>
where
    &'a mut T: TryFrom<&'a mut aya::programs::Program, Error = ProgramError>,
{
    let name = program.name;
    let found = ebpf.program_mut(name).ok_or(Error::Missing(name))?;
    found.try_into().map_err(|e| Error::Program(name, e))
}

/// Has the kernel take `program`, which it runs nowhere yet.
fn load(ebpf: &mut Ebpf, program: Program) -> Result<(), Error> {
    let loaded = match program.hook {
        Hook::Tracepoint(_) => typed::<TracePoint>(ebpf, program)?.load(),
        Hook::RawTracepoint => typed::<RawTracePoint>(ebpf, program)?.load(),
        Hook::PerfEvent => typed::<PerfEvent>(ebpf, program)?.load(),
        Hook::FExit(function) => {
            let btf = Btf::from_sys_fs().map_err(Error::Btf)?;
            typed::<FExit>(ebpf, program)?.load(function, &btf)
        }
    };
    loaded.map_err(|e| Error::Program(program.name, e))
}

/// A program the kernel runs somewhere, until it is detached from there.
struct Attached {
    program: Program,
    link: Link,
}

enum Link {
    Tracepoint(TracePointLinkId),
    RawTracepoint(RawTracePointLinkId),
    PerfEvent(PerfEventLinkId),
    FExit(FExitLinkId),
}

/// Loads `program`, and has the kernel run it at its hook.
fn attach(ebpf: &mut Ebpf, program: Program) -> Result<Attached, Error> {
    load(ebpf, program)?;
    let name = program.name;
    let link = match program.hook {
        Hook::Tracepoint(category) => typed::<TracePoint>(ebpf, program)?
            .attach(category, name)
            .map(Link::Tracepoint),
        Hook::RawTracepoint => typed::<RawTracePoint>(ebpf, program)?
            .attach(name)
            .map(Link::RawTracepoint),
        Hook::FExit(_) => typed::<FExit>(ebpf, program)?.attach().map(Link::FExit),
        // Its events are opened for each CPU, by `attach_cpu`.
        Hook::PerfEvent => Err(ProgramError::UnexpectedProgramType),
    };
    let link = link.map_err(|e| Error::Program(name, e))?;
    Ok(Attached { program, link })
}

/// Has the kernel run `program`, which is loaded, once in every `period` of
/// `event` on `cpu`.
fn attach_cpu(
    ebpf: &mut Ebpf,
    program: Program,
    cpu: u32,
    event: SoftwareEvent,
    period: u64,
) -> Result<Attached, Error> {
    let link = typed::<PerfEvent>(ebpf, program)?
        .attach(
            PerfEventConfig::Software(event),
            PerfEventScope::AllProcessesOneCpu { cpu },
            SamplePolicy::Period(period),
            false,
        )
        .map_err(|e| Error::Program(program.name, e).or_not_permitted())?;
    Ok(Attached {
        program,
        link: Link::PerfEvent(link),
    })
}

/// Returns the program, which stays loaded.
fn detach(ebpf: &mut Ebpf, attached: Attached) -> Result<Program, Error> {
    let program = attached.program;
    let detached = match attached.link {
        Link::Tracepoint(link) => typed::<TracePoint>(ebpf, program)?.detach(link),
        Link::RawTracepoint(link) => typed::<RawTracePoint>(ebpf, program)?.detach(link),
        Link::PerfEvent(link) => typed::<PerfEvent>(ebpf, program)?.detach(link),
        Link::FExit(link) => typed::<FExit>(ebpf, program)?.detach(link),
    };
    detached.map_err(|e| Error::Program(program.name, e))?;
    Ok(program)
}

/// The tag of a loaded program, in hex.
fn tag(ebpf: &Ebpf, program: Program) -> Result<String, Error> {
    let name = program.name;
    let loaded = ebpf.program(name).ok_or(Error::Missing(name))?;
    let info = loaded.info().map_err(|e| Error::Program(name, e))?;
    Ok(format!("{:016x}", info.tag()))
}

/// Where the kernel keeps what the programs read of its tasks, from its BTF.
#[derive(Clone, Copy, Default)]
struct Layout {
    /// `task_struct.flags`, which say whether a thread runs a guest.
    task_flags: Option<u32>,
    /// `task_struct.signal`, and `signal_struct.live`, how many threads a
    /// process has live.
    exits: Option<(u32, u32)>,
    /// `task_struct.self_exec_id`, how many times the process exec'd.
    exec_id: Option<u32>,
    /// Where a `task_struct` keeps the user thread pointer, which
    /// thread-locals are found from.
    thread_pointer: Option<u32>,
    /// `task_struct.tgid` and `pid`: whose a woken thread is.
    woken: Option<(u32, u32)>,
    /// `task_struct.softirq_disable_cnt`, which only `PREEMPT_RT` has.
    softirqs: Option<u32>,
    preempt_count: Option<PreemptCount>,
}

/// Where the kernel keeps the preempt count, which says whether the CPU
/// runs an interrupt.
#[derive(Clone, Copy)]
struct PreemptCount {
    /// The address of `__per_cpu_offset`, which holds each CPU's area by
    /// CPU, or 0 for a count kept in each task.
    per_cpu_offsets: u64,
    /// How far into the CPU's area, or the task, it is.
    at: u64,
}

impl Layout {
    /// With where the preempt count is if `wakeups`, which can take reading
    /// the kernel's symbols.
    fn read(wakeups: bool) -> Self {
        let [
            task_flags,
            signal,
            live,
            exec_id,
            thread_pointer,
            tgid,
            pid,
            softirqs,
            in_task,
            in_cpu,
        ] = btf::kernel_member_offsets([
            ("task_struct", "flags"),
            ("task_struct", "signal"),
            ("signal_struct", "live"),
            ("task_struct", "self_exec_id"),
            ("task_struct", btf::THREAD_POINTER),
            ("task_struct", "tgid"),
            ("task_struct", "pid"),
            ("task_struct", "softirq_disable_cnt"),
            ("task_struct", "thread_info.preempt_count"),
            ("pcpu_hot", "preempt_count"),
        ]);
        Self {
            task_flags,
            exits: signal.zip(live),
            exec_id,
            thread_pointer,
            woken: tgid.zip(pid),
            softirqs,
            preempt_count: wakeups.then(|| preempt_count(in_task, in_cpu)).flatten(),
        }
    }
}

/// arm64 keeps the count in the task.
#[cfg(target_arch = "aarch64")]
fn preempt_count(in_task: Option<u32>, _in_cpu: Option<u32>) -> Option<PreemptCount> {
    Some(PreemptCount {
        per_cpu_offsets: 0,
        at: in_task?.into(),
    })
}

/// x86-64 keeps the count in each CPU's area: as a variable of its own, or
/// from Linux 6.2 in `pcpu_hot`, at `in_cpu`.
#[cfg(target_arch = "x86_64")]
fn preempt_count(_in_task: Option<u32>, in_cpu: Option<u32>) -> Option<PreemptCount> {
    let [offsets, alone, hot] =
        crate::kallsyms::addresses(["__per_cpu_offset", "__preempt_count", "pcpu_hot"]);
    let at = match alone {
        Some(at) => at,
        None => hot? + u64::from(in_cpu?),
    };
    Some(PreemptCount {
        // 0 where the kernel hides its addresses.
        per_cpu_offsets: offsets.filter(|&a| a != 0)?,
        at,
    })
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn preempt_count(_in_task: Option<u32>, _in_cpu: Option<u32>) -> Option<PreemptCount> {
    None
}

/// The ring buffer's size for samples with stack copies from `cpus` CPUs,
/// a power of two as the kernel wants.
fn copy_buffer(cpus: usize) -> u32 {
    let size = (cpus as u64).saturating_mul(COPY_BUFFER_PER_CPU.into());
    let size = size.clamp(SAMPLE_BUFFER.into(), MAX_COPY_BUFFER.into());
    size.next_power_of_two() as u32
}

/// Loads the programs, with room in their ring buffers for `sampling`, and
/// for wakeups if `wakeups`.
fn load_all(sampling: Option<&Sampling>, wakeups: bool, layout: Layout) -> Result<Ebpf, Error> {
    let object = OBJECT.ok_or(Error::NotBuilt)?;
    let stack_bytes = sampling.and_then(|s| s.stack_bytes);
    // A copy of the stack for each CPU, which the kernel wants room for in
    // every one it may bring online.
    let copies = match stack_bytes {
        Some(_) => nr_cpus().map_err(|(_, e)| Error::Cpus(e))? as u32,
        None => 1,
    };
    let size = match (sampling, stack_bytes) {
        // By the CPUs online: the kernel may say it could bring up many
        // more, and one it brings up later shares the room.
        (Some(_), Some(_)) => copy_buffer(online_cpus().map_err(|(_, e)| Error::Cpus(e))?.len()),
        (Some(_), None) => SAMPLE_BUFFER,
        // Without sampling, the smallest size the kernel allows, a page.
        (None, _) => rustix::param::page_size() as u32,
    };
    // As many as samples, at most.
    let wakeup_size = match wakeups {
        true => size,
        false => rustix::param::page_size() as u32,
    };
    let max_stack = sampling.map_or(uhr_ebpf::MAX_FRAMES as u32, |s| s.max_stack);
    let stack_bytes = stack_bytes.unwrap_or(0);
    let task_flags = layout.task_flags.unwrap_or(NO_OFFSET);
    let exec_id = layout.exec_id.unwrap_or(NO_OFFSET);
    let thread_pointer = layout.thread_pointer.unwrap_or(NO_OFFSET);
    let (signal, live) = layout.exits.unwrap_or((NO_OFFSET, NO_OFFSET));
    let (tgid, pid) = layout.woken.unwrap_or((NO_OFFSET, NO_OFFSET));
    let softirqs = layout.softirqs.unwrap_or(NO_OFFSET);
    let (per_cpu_offsets, preempt_count) = layout
        .preempt_count
        .map_or((0, u64::MAX), |p| (p.per_cpu_offsets, p.at));
    check_namespace()?;
    EbpfLoader::new()
        .map_max_entries("SAMPLES", size)
        .map_max_entries("WAKEUPS", wakeup_size)
        .map_max_entries("COPIES", copies)
        .map_max_entries("WOKEN_COPIES", copies)
        .override_global("MAX_STACK", &max_stack, CAN_SAMPLE)
        .override_global("STACK_BYTES", &stack_bytes, CAN_SAMPLE)
        .override_global("TASK_FLAGS", &task_flags, CAN_SAMPLE)
        .override_global("TASK_EXEC_ID", &exec_id, CAN_SAMPLE)
        .override_global("TASK_THREAD_POINTER", &thread_pointer, CAN_SAMPLE)
        .override_global("TASK_TGID", &tgid, true)
        .override_global("TASK_PID", &pid, true)
        .override_global("TASK_SOFTIRQS", &softirqs, CAN_SAMPLE)
        .override_global("PER_CPU_OFFSETS", &per_cpu_offsets, CAN_SAMPLE)
        .override_global("PREEMPT_COUNT", &preempt_count, CAN_SAMPLE)
        .override_global("TASK_SIGNAL", &signal, true)
        .override_global("SIGNAL_LIVE", &live, true)
        .load(object)
        .map_err(|e| Error::Load(e).or_not_permitted())
}

/// The inode of the kernel's first PID namespace, which is fixed.
const FIRST_PID_NAMESPACE: u64 = 0xEFFF_FFFC;

/// The programs see processes by their ids in the kernel's first PID
/// namespace, and uhr knows them by their ids in its own.
fn check_namespace() -> Result<(), Error> {
    let namespace =
        rustix::fs::stat("/proc/self/ns/pid").map_err(|e| Error::Namespace(e.into()))?;
    if namespace.st_ino != FIRST_PID_NAMESPACE {
        return Err(Error::PidNamespace);
    }
    Ok(())
}

/// A row with no calls yet, and no thread name until uhr reads them.
fn row(key: &CallKey) -> SyscallCalls {
    SyscallCalls {
        pid: key.tgid,
        tid: key.tid,
        thread_name: None,
        number: key.nr,
        name: Sysno::new(key.nr as usize).map(|s| s.name().to_owned()),
        interval_start_ns: Some(u64::from(key.interval) << CALL_INTERVAL_SHIFT),
        calls: 0,
        time_ns: 0,
        latency: vec![0; BUCKETS],
        unfinished_ns: None,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn sizes_the_buffer_for_stack_copies_within_bounds() {
        assert_eq!(copy_buffer(1), SAMPLE_BUFFER);
        assert_eq!(copy_buffer(12), 32 << 20);
        for cpus in [1025, 1536, 2048, usize::MAX] {
            assert_eq!(copy_buffer(cpus), MAX_COPY_BUFFER);
        }
    }

    #[test]
    fn creates_the_samples_file_for_its_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("samples");
        create_private(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
