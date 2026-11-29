//! Each of uhr's eBPF programs, with where the kernel runs it, and how uhr
//! has the kernel take one, run it and let go of it.

use aya::programs::fexit::FExitLinkId;
use aya::programs::perf_event::{
    PerfEventConfig, PerfEventLinkId, PerfEventScope, SamplePolicy, SoftwareEvent,
};
use aya::programs::raw_trace_point::RawTracePointLinkId;
use aya::programs::trace_point::TracePointLinkId;
use aya::programs::{FExit, PerfEvent, ProgramError, RawTracePoint, TracePoint};
use aya::{Btf, Ebpf};
use uhr_ebpf::tail_call;

use super::Error;

/// One of uhr's eBPF programs, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Program {
    pub(super) name: &'static str,
    hook: Hook,
    /// Whether it serves sampling, which only some architectures have.
    pub(super) samples: bool,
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

pub(super) const SAMPLER: Program = Program::sampling("sample", Hook::PerfEvent);

/// The sampler at page faults.
pub(super) const FAULT_SAMPLER: Program = Program::sampling("sample_fault", Hook::PerfEvent);

/// The programs the sampler goes on in to walk interpreter frames, each
/// with its place among the tail calls.
pub(super) const WALKERS: [(u32, Program); tail_call::PROGRAMS as usize] = [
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
pub(super) const FOLLOWERS: [Program; 2] = [
    Program::new("task_newtask", Hook::Tracepoint("task")),
    Program::new("sched_process_exec", Hook::Tracepoint("sched")),
];

/// The programs that let go of a process: when its last thread exits, or,
/// where the kernel's BTF does not say how to see that, once it is freed,
/// by when a new process can have taken its id.
pub(super) const LET_GO: Program = Program::new("sched_process_exit", Hook::Tracepoint("sched"));
pub(super) const LET_GO_LATE: Program =
    Program::new("sched_process_free", Hook::Tracepoint("sched"));

/// The program that sees CPUs go offline and online.
pub(super) const HOTPLUG: Program = Program::sampling("cpuhp_enter", Hook::Tracepoint("cpuhp"));

/// The program that sees the target's threads woken.
pub(super) const WAKER: Program = Program::sampling("sched_waking", Hook::RawTracepoint);

/// The program that counts the times each process maps a file's code.
pub(super) const MAPPING: Program =
    Program::sampling("mmap_return", Hook::FExit("ksys_mmap_pgoff"));

/// The programs that count syscalls, and keep the names of the threads that
/// make them.
pub(super) const SYSCALLS: [Program; 3] = [
    Program::new("sys_enter", Hook::RawTracepoint),
    Program::new("sys_exit", Hook::RawTracepoint),
    Program::new("task_rename", Hook::RawTracepoint),
];

/// Every program, in the order a recording lists the tags of those that
/// ran.
pub(super) fn all_programs() -> impl Iterator<Item = Program> {
    [SAMPLER, FAULT_SAMPLER]
        .into_iter()
        .chain(WALKERS.map(|(_, walker)| walker))
        .chain(FOLLOWERS)
        .chain([LET_GO, LET_GO_LATE, HOTPLUG, WAKER, MAPPING])
        .chain(SYSCALLS)
}

/// `program`, as the kind of program it is.
pub(super) fn typed<'a, T>(ebpf: &'a mut Ebpf, program: Program) -> Result<&'a mut T, Error>
where
    &'a mut T: TryFrom<&'a mut aya::programs::Program, Error = ProgramError>,
{
    let name = program.name;
    let found = ebpf.program_mut(name).ok_or(Error::Missing(name))?;
    found.try_into().map_err(|e| Error::Program(name, e))
}

/// Has the kernel take `program`, which it runs nowhere yet.
pub(super) fn load(ebpf: &mut Ebpf, program: Program) -> Result<(), Error> {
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
pub(super) struct Attached {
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
pub(super) fn attach(ebpf: &mut Ebpf, program: Program) -> Result<Attached, Error> {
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
pub(super) fn attach_cpu(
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
pub(super) fn detach(ebpf: &mut Ebpf, attached: Attached) -> Result<Program, Error> {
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
pub(super) fn tag(ebpf: &Ebpf, program: Program) -> Result<String, Error> {
    let name = program.name;
    let loaded = ebpf.program(name).ok_or(Error::Missing(name))?;
    let info = loaded.info().map_err(|e| Error::Program(name, e))?;
    Ok(format!("{:016x}", info.tag()))
}
