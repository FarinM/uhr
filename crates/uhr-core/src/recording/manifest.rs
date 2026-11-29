use serde::{Deserialize, Serialize};

/// Readers reject other versions. Version 0 makes no compatibility promise.
pub const FORMAT_VERSION: u32 = 0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: u32,
    pub platform: Platform,
    pub target: Target,
    pub clock: Clock,
    /// When the capture started and stopped: the first and last event from
    /// any collector, or the interrupt that stopped it if that came later.
    pub start_ns: Option<u64>,
    pub end_ns: Option<u64>,
    /// CLOCK_REALTIME read against `clock` as the capture started and as it
    /// stopped, so its times can be told as times of day. `None` in a
    /// recording from before uhr read it.
    #[serde(default)]
    pub wall_clock: Option<WallClock>,
    pub streams: Vec<Stream>,
    /// The signals of collectors that could not run, each with the reason.
    pub missing_signals: Vec<MissingSignal>,
    pub kernel_symbols: KernelSymbols,
}

impl Manifest {
    /// Of this build's format, with no times and no streams yet.
    pub fn new(platform: Platform, target: Target, kernel_symbols: KernelSymbols) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            platform,
            target,
            clock: Clock::Monotonic,
            start_ns: None,
            end_ns: None,
            wall_clock: None,
            streams: Vec::new(),
            missing_signals: Vec::new(),
            kernel_symbols,
        }
    }

    /// Whether a collector captured `signal`.
    pub fn recorded(&self, signal: Signal) -> bool {
        self.streams.iter().any(|s| s.signals.contains(&signal))
    }

    /// Why its numbers break the format, if they do: results divide by
    /// them and take their differences unchecked.
    pub(crate) fn check(&self) -> Result<(), String> {
        if let Some((start, end)) = self.start_ns.zip(self.end_ns)
            && end < start
        {
            return Err("the capture ends before it starts".into());
        }
        for stream in &self.streams {
            let sampling = stream.collector.sampling();
            if sampling.is_some_and(|sampling| sampling.frequency_hz == 0) {
                return Err(format!("stream {} samples at 0 Hz", stream.id));
            }
            if let Collector::Ebpf {
                call_interval_ns: Some(0),
                ..
            } = stream.collector
            {
                return Err(format!(
                    "stream {} counts calls in intervals of no time",
                    stream.id
                ));
            }
        }
        Ok(())
    }
}

/// The system the target ran on, which says how to read what was recorded,
/// such as the names of its kernel's functions. As Rust names them: `linux`
/// and `x86_64`, for one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

impl Platform {
    pub fn is_linux(&self) -> bool {
        self.os == "linux"
    }

    pub fn is_macos(&self) -> bool {
        self.os == "macos"
    }
}

/// Whether the names of kernel code were saved while recording, the only
/// time they can be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum KernelSymbols {
    /// The ones kernel frames fall in, in the recording's kernel symbols.
    Saved,
    /// Kernel frames have no names, for this reason.
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Target {
    pub command: Vec<String>,
    pub launched: bool,
    /// The runtimes whose perf maps were on in the target's environment, so
    /// that they named the code they compiled. `None` for a process uhr
    /// attached to, whose environment it did not see.
    pub runtime_support: Option<Vec<String>>,
    /// `None` if the target was still running when the recording stopped.
    pub exit: Option<Exit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    Code(i32),
    Signal(i32),
    /// The status that was observed says nothing reliable about the target,
    /// for the reason given.
    Unknown(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Clock {
    #[serde(rename = "CLOCK_MONOTONIC")]
    Monotonic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WallClock {
    pub start: ClockReading,
    pub end: ClockReading,
}

/// Both clocks, read at nearly the same moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockReading {
    /// On the recording's clock.
    pub time_ns: u64,
    /// CLOCK_REALTIME: nanoseconds since 1970 began in UTC, leap seconds
    /// left out.
    pub realtime_ns: i64,
}

impl ClockReading {
    /// The real time at the middle of two readings of the recording's
    /// clock, from the closest of a few tries, as a thread can be
    /// preempted between them.
    pub fn read(clock_ns: impl Fn() -> u64, realtime_ns: impl Fn() -> i64) -> Self {
        let read = || {
            let before = clock_ns();
            let realtime_ns = realtime_ns();
            let took = clock_ns() - before;
            let reading = Self {
                time_ns: before + took / 2,
                realtime_ns,
            };
            (took, reading)
        };
        (0..5)
            .map(|_| read())
            .min_by_key(|&(took, _)| took)
            .expect("five readings")
            .1
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stream {
    pub id: String,
    pub collector: Collector,
    /// What was captured, not what was requested. The gap is in `missing_signals`.
    pub signals: Vec<Signal>,
    pub missing_signals: Vec<MissingSignal>,
    pub coverage: StreamCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "name", rename_all = "snake_case")]
pub enum Collector {
    Perf {
        version: String,
        sampling: Option<Sampling>,
        /// How perf sampled page faults, if it did.
        page_faults: Option<FaultSampling>,
        /// Whether perf recorded every context switch, and the stack of each
        /// thread going off CPU.
        context_switches: bool,
    },
    /// uhr's own eBPF programs.
    Ebpf {
        /// Their tags, in hex. The kernel names a program's code
        /// `bpf_prog_<tag>_<name>`, so its frames can be told apart.
        programs: Vec<String>,
        sampling: Option<Sampling>,
        /// How they sampled page faults, if they did.
        page_faults: Option<FaultSampling>,
        /// How long the intervals are that they counted syscalls in, by
        /// when the calls returned. `None` if they counted none, or in a
        /// recording from before they counted by interval, whose counts
        /// are of the whole capture.
        #[serde(default)]
        call_interval_ns: Option<u64>,
        /// The syscalls they were asked not to count, by name. None in a
        /// recording from before they could be, which has no such field.
        #[serde(default)]
        skipped_syscalls: Vec<String>,
    },
    /// uhr reading the processes' files in `/proc`.
    Procfs {
        /// How often it read them.
        interval_ns: u64,
    },
    /// uhr's own sampler on macOS, which polls each thread's CPU time and
    /// state through its process's task port, and walks the stack of each
    /// thread that ran since the last poll.
    Mach { sampling: Option<Sampling> },
    /// uhr reading each process's memory counts with `task_info` on macOS.
    TaskInfo {
        /// How often it read them.
        interval_ns: u64,
    },
}

impl Collector {
    pub fn sampling(&self) -> Option<&Sampling> {
        match self {
            Collector::Perf { sampling, .. }
            | Collector::Ebpf { sampling, .. }
            | Collector::Mach { sampling } => sampling.as_ref(),
            Collector::Procfs { .. } | Collector::TaskInfo { .. } => None,
        }
    }
}

/// The most a collector samples in a second: the time between two samples
/// is a whole number of nanoseconds.
pub const MAX_FREQUENCY_HZ: u64 = 1_000_000_000;

/// How a collector sampled CPU time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sampling {
    pub event: String,
    /// What it sampled at. perf lowers requests above the kernel's limit.
    pub frequency_hz: u64,
    pub requested_frequency_hz: u64,
}

/// How a collector sampled page faults: one in every `period`, which each
/// sample stands for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultSampling {
    pub event: String,
    pub period: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unwinding {
    FramePointers,
    /// From each sample's copy of the user stack, with the unwind tables of
    /// the mapped files.
    Dwarf,
    /// From the stack in the process's memory while its thread is held
    /// still, with the unwind tables of its images as loaded there: compact
    /// unwind info, then DWARF CFI, then frame pointers for code with
    /// neither.
    UnwindTables,
}

/// CPU samples are split by mode because a sampler can leave one mode out,
/// and then the time spent in it is missing, not just its frames. Off-CPU
/// time and its stacks are split because the stacks need kernel sampling,
/// which the times do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Signal {
    #[serde(rename = "user_cpu_samples")]
    UserCPUSamples,
    #[serde(rename = "kernel_cpu_samples")]
    KernelCPUSamples,
    #[serde(rename = "user_stacks")]
    UserStacks,
    #[serde(rename = "kernel_stacks")]
    KernelStacks,
    /// When each thread went off CPU and came back, and whether it was
    /// preempted or blocked.
    #[serde(rename = "off_cpu_time")]
    OffCPUTime,
    /// The stack of each thread going off CPU.
    #[serde(rename = "off_cpu_stacks")]
    OffCPUStacks,
    /// When each thread that blocked was woken, and what woke it, with its
    /// stack.
    #[serde(rename = "wakeups")]
    Wakeups,
    /// How often each thread called each syscall, and how long the calls
    /// took.
    #[serde(rename = "syscall_calls")]
    SyscallCalls,
    /// Samples of the page faults threads took, with their stacks.
    #[serde(rename = "page_faults")]
    PageFaults,
    /// How much memory each process had resident and in swap, over time.
    #[serde(rename = "resident_memory")]
    ResidentMemory,
    /// The regions of each process's memory, as it mapped them.
    #[serde(rename = "memory_regions")]
    MemoryRegions,
    /// How much memory each process had resident and in swap in each kind
    /// of region, over time.
    #[serde(rename = "region_memory")]
    RegionMemory,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::UserCPUSamples => "user_cpu_samples",
            Signal::KernelCPUSamples => "kernel_cpu_samples",
            Signal::UserStacks => "user_stacks",
            Signal::KernelStacks => "kernel_stacks",
            Signal::OffCPUTime => "off_cpu_time",
            Signal::OffCPUStacks => "off_cpu_stacks",
            Signal::Wakeups => "wakeups",
            Signal::SyscallCalls => "syscall_calls",
            Signal::PageFaults => "page_faults",
            Signal::ResidentMemory => "resident_memory",
            Signal::MemoryRegions => "memory_regions",
            Signal::RegionMemory => "region_memory",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingSignal {
    pub signal: Signal,
    pub reason: String,
}

/// Counts are measured; `None` means the value is unknown, never zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamCoverage {
    /// Events the collector dropped.
    pub lost_events: u64,
    /// `None` for a collector that takes no stacks.
    pub stacks: Option<StackCoverage>,
    pub overhead_ns: Option<u64>,
    pub known_biases: Vec<String>,
}

/// The stack counts cover every stack recorded: one per CPU sample, one per
/// page-fault sample, one per thread going off CPU, and one per wakeup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackCoverage {
    pub unwinding: Unwinding,
    /// Bytes of user stack copied with each stack, as the collector used it.
    /// `None` without DWARF unwinding.
    pub stack_copy_bytes: Option<u32>,
    pub samples: u64,
    /// `None` without page faults.
    pub page_fault_samples: Option<u64>,
    /// `None` without context switches.
    pub off_cpu_intervals: Option<u64>,
    /// `None` where the collector does not see them.
    pub throttle_events: Option<u64>,
    /// Stacks longer than this were cut by the kernel.
    pub max_stack_depth: u32,
    pub stacks_at_stack_limit: u64,
    /// Stacks that went on past the end of their stack copy, so their outer
    /// callers are missing. `None` without DWARF unwinding.
    pub stacks_cut_at_stack_copy: Option<u64>,
    /// Stacks of 32-bit code, which DWARF unwinding cannot walk. They keep
    /// only the instruction they were taken at. `None` without DWARF
    /// unwinding.
    pub stacks_not_unwound: Option<u64>,
    /// The interpreters whose frames the collector read, by runtime and
    /// version.
    pub interpreters: Vec<InterpreterCoverage>,
}

/// How the frames of one runtime and version were read, over the samples of
/// the processes that ran it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterpreterCoverage {
    pub runtime: String,
    pub version: String,
    pub processes: u64,
    pub samples: u64,
    /// Samples taken before uhr found the runtime, which have none of its
    /// frames.
    pub before_found: u64,
    /// Samples of threads the runtime keeps no state for, such as ones it
    /// does not run on, which have none of its frames.
    pub no_thread: u64,
    /// Samples of threads whose state the collector did not search as far
    /// as, of a process with more threads than it searches, which have none
    /// of its frames.
    pub unsearched: u64,
    /// Samples whose frames could not be read, and those whose frames went
    /// on past the most the collector reads, whose outer frames are missing.
    pub failed: u64,
    pub cut: u64,
    /// Its frames in all samples, and those whose code could not be read.
    pub frames: u64,
    pub unread_frames: u64,
    /// Samples of an interpreter that does not say where its calls start,
    /// with calls whose eval-loop frames the native stack does not show:
    /// frame-pointer stacks lose the caller of a leaf that set up no frame,
    /// often the eval loop. Where those calls' frames go is a guess, just
    /// above the native leaf.
    pub unmatched: u64,
}
