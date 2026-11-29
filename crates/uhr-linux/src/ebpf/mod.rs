//! uhr's own eBPF programs, which sample the target's stacks, see its
//! threads woken, and count and time its syscalls.

mod counter;
mod load;
mod maps;
mod programs;
mod sampler;

use std::error::Error as _;
use std::io;
use std::path::PathBuf;

use aya::Ebpf;
use syscalls::Sysno;
use uhr_core::recording::SyscallCalls;
use uhr_ebpf::{ACTIVE, HELD, capture};

use self::counter::Counter;
use self::load::{Layout, load_all};
use self::maps::{running_flag, sum, targets};
use self::programs::{
    Attached, FOLLOWERS, LET_GO, LET_GO_LATE, MAPPING, all_programs, attach, detach, load, tag,
};
use self::sampler::Sampler;
use crate::clock::monotonic_ns;
use crate::interpreters::Interpreters;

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

/// Whether the programs can sample here: the sampler reads the registers
/// of these architectures only.
pub(crate) const CAN_SAMPLE: bool = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));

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
