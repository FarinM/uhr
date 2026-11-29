mod ebpf_samples;
mod off_cpu;
mod regions;

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use linux_perf_data::linux_perf_event_reader::constants::{
    PERF_CONTEXT_KERNEL, PERF_CONTEXT_MAX, PERF_CONTEXT_USER, PERF_REG_X86_BP, PERF_REG_X86_IP,
    PERF_REG_X86_SP, PERF_SAMPLE_REGS_ABI_32, PERF_SAMPLE_REGS_ABI_64,
};
use linux_perf_data::linux_perf_event_reader::{
    AttrFlags, ClockId, ContextSwitchRecord, CpuMode, Endianness, EventRecord, Mmap2FileId,
    PerfClock, PerfEventAttr, PerfEventType, RawEventRecord, SampleFormat, SampleRecord,
    SamplingPolicy, SoftwareCounterType, TaskWasPreempted,
};
use linux_perf_data::{
    AttributeDescription, PerfFile, PerfFileReader, PerfFileRecord, PerfRecordIter,
};
use tracing::warn;

use self::ebpf_samples::{EbpfReader, ebpf_coverage, interrupt_entry};
use self::off_cpu::OffCPU;
use self::regions::Regions;
use super::unwind::{Unwinding as UserUnwinding, UserCopy, UserStack};
use super::{Error, Result, io_error};
use crate::interpreters::Interpreters;
use crate::kallsyms::{self, Kallsyms};
use crate::memory::Naming;
use uhr_core::recording::{
    Collector, Exit, FaultSample, FaultSampling, Frame, Interner, KERNEL, KernelSymbols, Manifest,
    Mapping, MissingSignal, Mode, Origin, Platform, Recording, Sample, Sampling, Signal,
    StackCoverage, Stream, StreamCoverage, Target, Thread, ThreadName, Unwinding,
};
use uhr_core::runtimes::stacks;

pub(super) struct Input<'a> {
    pub perf_data: &'a Path,
    pub command: &'a [String],
    /// The process uhr started and held until perf sampled it. Until its
    /// first exec it still runs uhr's code, so that is left out.
    pub launched_pid: Option<u32>,
    pub runtime_support: Option<Vec<String>>,
    pub exit: Option<Exit>,
    /// When uhr stopped the capture before the target exited, at an
    /// interrupt or the end of a duration, on CLOCK_MONOTONIC.
    pub stopped_ns: Option<u64>,
    /// When perf started sampling a process uhr attached to, on
    /// CLOCK_MONOTONIC.
    pub attached_ns: Option<u64>,
    /// When the first and last memory readings were taken, on
    /// CLOCK_MONOTONIC.
    pub memory_span: Option<(u64, u64)>,
    /// What the processes named of their memory, by reading, sorted by time.
    pub naming: &'a [Naming],
    pub perf_version: String,
    pub requested_frequency_hz: u64,
    pub max_stack_depth: u32,
    pub kallsyms: Result<&'a Kallsyms, &'a kallsyms::Error>,
    /// The samples of uhr's eBPF programs, if they sampled instead of perf.
    pub ebpf_samples: Option<EbpfSamples<'a>>,
}

#[derive(Clone, Copy)]
pub(super) struct EbpfSamples<'a> {
    pub path: &'a Path,
    pub period_ns: u64,
    /// The bytes of user stack copied with each sample, `None` where they
    /// walked user stacks with frame pointers.
    pub stack_bytes: Option<u32>,
    /// The interpreters whose frames they walked.
    pub interpreters: &'a Interpreters,
    /// Whether they sampled page faults too.
    pub page_faults: bool,
    /// Whether they saw the target's threads woken.
    pub wakeups: bool,
}

pub(super) const TIMER_BIAS: &str = "cpu-clock samples come from a timer interrupt, so code \
     that runs with interrupts disabled is under-sampled and samples can land a few instructions \
     late.";
pub(super) const FAULTS_BIAS: &str = "Page faults show where threads first touched memory, \
     not how much they use: one fault can map many pages, as a huge page or the pages of a file \
     around the one touched, memory touched before the capture faults no more, and freeing it is \
     not seen. One fault in every period is sampled, and stands for the period's faults, so code \
     that faults fewer times than that shows only by chance.";
const FRAME_POINTER_BIAS: &str = "Frame-pointer unwinding cuts stacks short in code \
     built without frame pointers, and misses the caller of a leaf function that has no frame \
     setup.";
const DWARF_BIAS: &str = "DWARF unwinding falls back to frame pointers in code without unwind \
     tables, such as JIT code, and stops at the end of each sample's stack copy.";
const OFF_CPU_BIAS: &str = "Off-CPU time comes from context switches, without wakeups, so the \
     time a woken thread waits for a CPU counts as blocked rather than runnable.";

/// What became of the samples of uhr's eBPF programs.
pub(super) struct EbpfStacks {
    pub coverage: StackCoverage,
    /// Samples of processes perf has no record of, which are left out.
    pub untracked: u64,
}

/// The recording, and what became of the samples of uhr's eBPF programs if
/// they sampled.
pub(super) fn convert(input: Input) -> Result<(Recording, Option<EbpfStacks>)> {
    let file = File::open(input.perf_data).map_err(io_error("opening", input.perf_data))?;
    let PerfFileReader {
        mut perf_file,
        record_iter,
    } = PerfFileReader::parse_file(BufReader::new(file)).map_err(Error::PerfData)?;
    // With uhr's eBPF programs sampling, perf only tracks the processes.
    let sampled = input.ebpf_samples.is_none();
    let events = Events::read(perf_file.event_attributes(), sampled)?;

    let mut state = State::new(input.max_stack_depth);
    if let Ok(kallsyms) = input.kallsyms {
        state.interrupt_entries = kallsyms.kernel_functions(interrupt_entry);
        state.wake_functions = kallsyms.kernel_functions(|name| name == "try_to_wake_up");
    }
    let ebpf_copies = input.ebpf_samples.and_then(|s| s.stack_bytes);
    if events.stack_copy_bytes.is_some() || ebpf_copies.is_some() {
        state.unwinding = Some(UserUnwinding::new());
    }
    replay(&mut perf_file, record_iter, &events, &input, &mut state)?;
    end_capture(&mut state, &input);

    let stream = perf_stream(&events, &state, &input);
    let ebpf_stacks = input.ebpf_samples.map(|samples| EbpfStacks {
        coverage: ebpf_coverage(&state, input.max_stack_depth, samples),
        untracked: state.ebpf_untracked,
    });

    let (kernel_symbols, saved) = match input.kallsyms {
        Ok(kallsyms) => (
            kallsyms.covering(&state.frames, &state.mappings),
            KernelSymbols::Saved,
        ),
        Err(error) => (
            Vec::new(),
            KernelSymbols::Unavailable {
                reason: error.to_string(),
            },
        ),
    };
    let platform = Platform {
        os: env::consts::OS.into(),
        arch: env::consts::ARCH.into(),
    };
    let target = Target {
        command: input.command.to_vec(),
        launched: input.launched_pid.is_some(),
        runtime_support: input.runtime_support,
        exit: input.exit,
    };
    let manifest = Manifest {
        start_ns: state.start_ns,
        end_ns: state.end_ns,
        streams: vec![stream],
        ..Manifest::new(platform, target, saved)
    };
    let recording = Recording {
        threads: state.take_threads(),
        thread_names: state.thread_names,
        mappings: state.mappings,
        frames: state.frames.into_rows(),
        stacks: state.stacks.into_rows(),
        samples: state.samples,
        page_faults: state.page_faults,
        off_cpu: state.off_cpu.into_intervals(),
        kernel_symbols,
        interpreted_code: state.interpreted.code,
        regions: state.regions.into_rows(),
        ..Recording::new(manifest)
    };
    Ok((recording, ebpf_stacks))
}

/// What perf recorded, by the events in its file, which are checked to be
/// those uhr asks perf for.
struct Events {
    /// Which of the file's events each is, if perf opened it.
    cpu_clock: Option<usize>,
    switches: Option<usize>,
    faults: Option<usize>,
    /// perf sampled CPU time, rather than uhr's eBPF programs.
    sampled: bool,
    frequency_hz: Option<u64>,
    /// perf left the kernel out of its CPU samples.
    kernel_excluded: bool,
    fault_period: Option<u64>,
    /// The bytes of user stack perf copied with each stack, if it copied
    /// any. It takes every stack the same way.
    stack_copy_bytes: Option<u32>,
    /// perf left the kernel out of the stacks of threads going off CPU,
    /// which is where they go off, so there are none.
    switch_stacks_excluded: bool,
    /// perf recorded the regions of memory that map no code too.
    regions_recorded: bool,
    /// The ids the kernel gave the file's events.
    ours: HashSet<u64>,
}

impl Events {
    /// `sampled` if perf was to sample CPU time.
    fn read(all: &[AttributeDescription], sampled: bool) -> Result<Self> {
        // Started with sampling off, perf adds a dummy event that tracks the
        // target meanwhile. It samples nothing.
        let attributes: Vec<_> = all
            .iter()
            .enumerate()
            .filter(|(_, a)| !is_dummy(a.attributes()))
            .collect();
        let index = |wanted: fn(&PerfEventType) -> bool| {
            attributes
                .iter()
                .find_map(|&(index, a)| wanted(&a.attributes().type_).then_some(index))
        };
        let cpu_clock =
            index(|t| matches!(t, PerfEventType::Software(SoftwareCounterType::CpuClock)));
        let switches = index(|t| {
            matches!(
                t,
                PerfEventType::Software(SoftwareCounterType::ContextSwitches)
            )
        });
        let faults =
            index(|t| matches!(t, PerfEventType::Software(SoftwareCounterType::PageFaults)));
        let expected =
            usize::from(sampled) + usize::from(switches.is_some()) + usize::from(faults.is_some());
        if cpu_clock.is_some() != sampled
            || (faults.is_some() && !sampled)
            || attributes.len() != expected
        {
            let types: Vec<_> = attributes
                .iter()
                .map(|(_, a)| a.attributes().type_)
                .collect();
            let wanted = if sampled {
                "a cpu-clock event, and maybe a context-switches and a page-faults event"
            } else {
                "at most a context-switches event"
            };
            return Err(unexpected(format!("expected {wanted}, found {types:?}")));
        }
        let mut frequency_hz = None;
        let mut kernel_excluded = false;
        if let Some(cpu_clock) = cpu_clock {
            let attr = all[cpu_clock].attributes();
            frequency_hz = Some(sampling_frequency(attr)?);
            kernel_excluded = attr.flags.contains(AttrFlags::EXCLUDE_KERNEL);
        }
        let fault_period = faults
            .map(|faults| fault_sampling_period(all[faults].attributes()))
            .transpose()?;
        let stack_copy_bytes = cpu_clock.or(switches).and_then(|index| {
            let attr = all[index].attributes();
            let copied = SampleFormat::REGS_USER | SampleFormat::STACK_USER;
            attr.sample_format
                .contains(copied)
                .then_some(attr.sample_stack_user)
        });
        let mut switch_stacks_excluded = false;
        if let Some(index) = switches {
            let attr = all[index].attributes();
            check_switches(attr, all)?;
            switch_stacks_excluded = attr.flags.contains(AttrFlags::EXCLUDE_KERNEL);
        }
        Ok(Self {
            cpu_clock,
            switches,
            faults,
            sampled,
            frequency_hz,
            kernel_excluded,
            fault_period,
            stack_copy_bytes,
            switch_stacks_excluded,
            regions_recorded: all
                .iter()
                .any(|a| a.attributes().flags.contains(AttrFlags::MMAP_DATA)),
            ours: all
                .iter()
                .flat_map(|a| a.event_ids.iter().copied())
                .collect(),
        })
    }

    /// perf takes no stacks when it only tracks the processes.
    fn stacks_taken(&self) -> bool {
        self.sampled || self.switches.is_some()
    }
}

/// Takes perf's records into `state` in the order of their times, and among
/// them the samples of uhr's eBPF programs and what the processes named of
/// their memory.
fn replay(
    perf_file: &mut PerfFile,
    mut records: PerfRecordIter<BufReader<File>>,
    events: &Events,
    input: &Input,
    state: &mut State,
) -> Result<()> {
    let mut ebpf = input.ebpf_samples.map(EbpfReader::open).transpose()?;
    let mut held = input.launched_pid;
    let mut foreign = 0;
    let mut naming = input.naming.iter().peekable();
    while let Some(record) = records.next_record(perf_file).map_err(Error::PerfData)? {
        let PerfFileRecord::EventRecord { attr_index, record } = record else {
            continue;
        };
        // Another perf that watches the same processes, as a uhr that uhr
        // records runs, can have its records land here, and the reader would
        // take them for the first event's. perf gives the records it
        // synthesizes the id 0, which the kernel gives no event.
        if record
            .id()
            .is_some_and(|id| id != 0 && !events.ours.contains(&id))
        {
            foreign += 1;
            continue;
        }
        let parsed = record
            .parse()
            .map_err(io_error("parsing a record in", input.perf_data))?;
        if let Some(pid) = held {
            match &parsed {
                EventRecord::Comm(c) if c.is_execve && id(c.pid)? == pid => held = None,
                _ if record_pid(&record, &parsed) == Some(pid) => continue,
                _ => {}
            }
        }
        // perf stamps the records it synthesizes at startup with 0.
        let time = record.timestamp().filter(|&t| t != 0);
        if let Some(time) = time {
            // So a sample sees the mappings and threads of its time.
            if let Some(ebpf) = ebpf.as_mut() {
                ebpf.add(state, Some(time))?;
            }
            // So a region mapped later is not named from a reading before.
            while let Some(reading) = naming.next_if(|n| n.time_ns <= time) {
                state.regions.name(reading);
            }
            state.seen_at(time);
        }
        let record = Record {
            attr_index,
            raw: &record,
            parsed,
            time,
        };
        state.record(events, record, input.perf_data)?;
    }
    if let Some(ebpf) = ebpf.as_mut() {
        ebpf.add(state, None)?;
    }
    naming.for_each(|reading| state.regions.name(reading));
    if foreign > 0 {
        warn!(
            records = foreign,
            "left out records of events perf did not open for this recording, which another perf that watches the same processes wrote"
        );
    }
    Ok(())
}

/// One of perf's records: which of the file's events it is of, as read and
/// as parsed, and its time, if it has one.
struct Record<'a> {
    attr_index: usize,
    raw: &'a RawEventRecord<'a>,
    parsed: EventRecord<'a>,
    time: Option<u64>,
}

/// Sets when the capture started and ended, which its events alone don't
/// say, and ends the times off CPU there.
fn end_capture(state: &mut State, input: &Input) {
    // Stopping perf ends the capture, which can be long after the last
    // event, and before the target's exit. Attached, it starts when perf
    // samples, which can be long before the first event.
    if let Some(stopped) = input.stopped_ns {
        state.end_ns = Some(state.end_ns.map_or(stopped, |end| end.max(stopped)));
    }
    if let Some(attached) = input.attached_ns {
        state.start_ns = Some(state.start_ns.map_or(attached, |start| start.min(attached)));
    }
    // Before the threads' times off CPU are closed at the end, so they
    // still add up to the threads' lives.
    if let Some((first, last)) = input.memory_span {
        state.start_ns = Some(state.start_ns.map_or(first, |start| start.min(first)));
        state.end_ns = Some(state.end_ns.map_or(last, |end| end.max(last)));
    }
    state.attached_ns = input.attached_ns;
    state.finish_off_cpu();
}

/// How user stacks were walked where `stack_copy_bytes` of each were copied,
/// if any were, and what that way of walking them leaves out.
pub(super) fn unwinding(stack_copy_bytes: Option<u32>) -> (Unwinding, &'static str) {
    match stack_copy_bytes {
        Some(_) => (Unwinding::Dwarf, DWARF_BIAS),
        None => (Unwinding::FramePointers, FRAME_POINTER_BIAS),
    }
}

/// The signals perf captured, and those it was asked for and left out.
fn perf_signals(events: &Events) -> (Vec<Signal>, Vec<MissingSignal>) {
    let mut signals = Vec::new();
    let mut missing_signals = Vec::new();
    if events.sampled {
        signals.extend([Signal::UserCPUSamples, Signal::UserStacks]);
        let kernel_signals = [Signal::KernelCPUSamples, Signal::KernelStacks];
        if events.kernel_excluded {
            missing_signals.extend(kernel_signals.map(|signal| {
                MissingSignal {
                    signal,
                    reason: "perf excluded the kernel, usually because perf_event_paranoid is 2 \
                         or higher. Run `uhr doctor`."
                        .into(),
                }
            }));
        } else {
            signals.extend(kernel_signals);
        }
    }
    if events.faults.is_some() {
        signals.push(Signal::PageFaults);
    }
    if events.regions_recorded {
        signals.push(Signal::MemoryRegions);
    }
    if events.switches.is_some() {
        signals.push(Signal::OffCPUTime);
        if events.switch_stacks_excluded {
            missing_signals.push(MissingSignal {
                signal: Signal::OffCPUStacks,
                reason: "perf excluded the kernel, where threads go off CPU, usually because \
                     perf_event_paranoid is 2 or higher. Run `uhr doctor`."
                    .into(),
            });
        } else {
            signals.push(Signal::OffCPUStacks);
        }
    }
    (signals, missing_signals)
}

/// What is known to skew what perf recorded.
fn perf_biases(events: &Events, input: &Input) -> Vec<&'static str> {
    let mut known_biases = Vec::new();
    if events.sampled {
        known_biases.push(TIMER_BIAS);
    }
    if events.regions_recorded {
        known_biases.push(
            "The regions of memory come from the kernel's reports of mapping it, which leave out \
             a region moved or grown with mremap, as realloc does with large blocks, so a page \
             fault there is in no region.",
        );
        if input.memory_span.is_some() {
            known_biases.push(
                "A region has the name its process gave it from the next reading of the \
                 process's smaps, so one gone by then, as when the process ended first, has \
                 none.",
            );
        }
    }
    if events.faults.is_some() {
        known_biases.push(FAULTS_BIAS);
        if events.kernel_excluded {
            known_biases.push(
                "Page faults taken in the kernel, as when a syscall copies to or from the \
                 process's memory, are not sampled: perf excluded the kernel.",
            );
        }
    }
    if events.stacks_taken() {
        let (_, bias) = unwinding(events.stack_copy_bytes);
        known_biases.push(bias);
    }
    if events.switches.is_some() && !input.ebpf_samples.is_some_and(|s| s.wakeups) {
        known_biases.push(OFF_CPU_BIAS);
    }
    known_biases
}

/// The stream of what perf recorded.
fn perf_stream(events: &Events, state: &State, input: &Input) -> Stream {
    let (signals, missing_signals) = perf_signals(events);
    let stack_copy_bytes = events.stack_copy_bytes;
    let (unwinding, _) = unwinding(stack_copy_bytes);
    Stream {
        id: "perf".into(),
        collector: Collector::Perf {
            version: input.perf_version.clone(),
            sampling: events.frequency_hz.map(|frequency_hz| Sampling {
                event: "cpu-clock".into(),
                frequency_hz,
                requested_frequency_hz: input.requested_frequency_hz,
            }),
            page_faults: events.fault_period.map(|period| FaultSampling {
                event: "page-faults".into(),
                period,
            }),
            context_switches: events.switches.is_some(),
        },
        signals,
        missing_signals,
        coverage: StreamCoverage {
            lost_events: state.lost_events,
            stacks: events.stacks_taken().then(|| StackCoverage {
                unwinding,
                stack_copy_bytes,
                samples: state.samples.len() as u64 - state.ebpf_samples,
                page_fault_samples: events.faults.map(|_| state.page_faults.len() as u64),
                off_cpu_intervals: events
                    .switches
                    .map(|_| state.off_cpu.intervals().len() as u64),
                throttle_events: Some(state.throttle_events),
                max_stack_depth: input.max_stack_depth,
                stacks_at_stack_limit: state.perf_stacks.at_limit,
                stacks_cut_at_stack_copy: stack_copy_bytes.map(|_| state.perf_stacks.cut_at_copy),
                stacks_not_unwound: stack_copy_bytes.map(|_| state.perf_stacks.not_unwound),
                interpreters: Vec::new(),
            }),
            overhead_ns: None,
            known_biases: perf_biases(events, input)
                .iter()
                .map(|b| b.to_string())
                .collect(),
        },
    }
}

pub(crate) fn is_dummy(attr: &PerfEventAttr) -> bool {
    matches!(
        attr.type_,
        PerfEventType::Software(SoftwareCounterType::Dummy)
    )
}

/// The process a record is about, if it names one.
fn record_pid(record: &RawEventRecord, parsed: &EventRecord) -> Option<u32> {
    let pid = match parsed {
        EventRecord::Comm(c) => c.pid,
        EventRecord::Mmap(m) => m.pid,
        EventRecord::Mmap2(m) => m.pid,
        EventRecord::Fork(f) => f.pid,
        EventRecord::Exit(e) => e.pid,
        _ => record.common_data().ok()?.pid?,
    };
    u32::try_from(pid).ok()
}

/// The frequency perf sampled CPU time at, with the event it did so with.
fn sampling_frequency(attr: &PerfEventAttr) -> Result<u64> {
    check_clock(attr)?;
    match attr.sampling_policy {
        SamplingPolicy::Frequency(frequency) => Ok(frequency),
        policy => Err(unexpected(format!(
            "expected sampling by frequency, found {policy:?}"
        ))),
    }
}

/// How many page faults each of perf's samples of them stands for, with the
/// event it sampled them with.
fn fault_sampling_period(attr: &PerfEventAttr) -> Result<u64> {
    check_clock(attr)?;
    match attr.sampling_policy {
        SamplingPolicy::Period(period) => Ok(period.get()),
        policy => Err(unexpected(format!(
            "expected page faults sampled by period, found {policy:?}"
        ))),
    }
}

/// Checks that perf, with the event `attr`, sampled every context switch,
/// and that one of its events recorded them.
fn check_switches(attr: &PerfEventAttr, all: &[AttributeDescription]) -> Result<()> {
    check_clock(attr)?;
    if !matches!(attr.sampling_policy, SamplingPolicy::Period(period) if period.get() == 1) {
        return Err(unexpected(format!(
            "expected a sample at every context switch, found {:?}",
            attr.sampling_policy
        )));
    }
    if !all
        .iter()
        .any(|a| a.attributes().flags.contains(AttrFlags::CONTEXT_SWITCH))
    {
        return Err(unexpected(
            "context-switches samples without switch records".into(),
        ));
    }
    Ok(())
}

fn check_clock(attr: &PerfEventAttr) -> Result<()> {
    if !matches!(attr.clock, PerfClock::ClockId(ClockId::Monotonic)) {
        return Err(unexpected(format!(
            "expected CLOCK_MONOTONIC timestamps, found {:?}",
            attr.clock
        )));
    }
    Ok(())
}

const PROT_EXEC: u32 = 0x4;

struct Mmap {
    pid: i32,
    start: u64,
    len: u64,
    file_offset: u64,
    kernel: bool,
    executable: bool,
    path: String,
    build_id: Option<String>,
    /// As `maps` lists them, as in `r-xp`, from an MMAP2 record.
    permissions: Option<String>,
    time: Option<u64>,
}

const PROT_READ: u32 = 0x1;
const PROT_WRITE: u32 = 0x2;
const MAP_SHARED: u32 = 0x1;

/// Permissions as `maps` lists them, as in `r-xp`.
fn permissions(protection: u32, flags: u32) -> String {
    let bit = |set: bool, c| if set { c } else { '-' };
    [
        bit(protection & PROT_READ != 0, 'r'),
        bit(protection & PROT_WRITE != 0, 'w'),
        bit(protection & PROT_EXEC != 0, 'x'),
        if flags & MAP_SHARED != 0 { 's' } else { 'p' },
    ]
    .into_iter()
    .collect()
}

/// The ids of a thread: its process's, and its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ThreadId {
    pid: u32,
    tid: u32,
}

#[cfg(test)]
fn ids(pid: u32, tid: u32) -> ThreadId {
    ThreadId { pid, tid }
}

#[derive(Clone, Copy)]
enum ChainContext {
    Kernel,
    User,
    /// Hypervisor and guest frames, which this collector does not resolve.
    Other,
}

#[derive(Default)]
struct State {
    max_stack_depth: u32,
    start_ns: Option<u64>,
    end_ns: Option<u64>,
    /// The current lifetime of each thread id. Earlier lifetimes of reused
    /// ids move to `ended`.
    threads: HashMap<ThreadId, Thread>,
    ended: Vec<Thread>,
    names: HashMap<ThreadId, String>,
    thread_names: Vec<ThreadName>,
    mappings: Vec<Mapping>,
    /// Mapping ids live in each process, oldest first. A later mapping
    /// shadows an earlier one at the same address.
    processes: HashMap<u32, Vec<u32>>,
    /// A process's own copy of a mapping it inherited, by the mapping and
    /// the process.
    own_mappings: HashMap<(u32, u32), u32>,
    kernel_mappings: Vec<u32>,
    frames: Interner<Frame>,
    stacks: Interner<Vec<u32>>,
    samples: Vec<Sample>,
    page_faults: Vec<FaultSample>,
    regions: Regions,
    /// Where the kernel's functions that enter interrupts are, sorted.
    interrupt_entries: Vec<(u64, u64)>,
    /// Where the kernel's function that reports wakeups is.
    wake_functions: Vec<(u64, u64)>,
    off_cpu: OffCPU,
    /// When perf started sampling a process uhr attached to.
    attached_ns: Option<u64>,
    lost_events: u64,
    throttle_events: u64,
    /// The stacks perf took, and those uhr's eBPF programs took.
    perf_stacks: StackCounts,
    ebpf_stacks: StackCounts,
    ebpf_samples: u64,
    ebpf_untracked: u64,
    /// Only for recordings with a stack copy in each sample.
    unwinding: Option<UserUnwinding>,
    /// The code interpreted frames ran, and how the walks went.
    interpreted: stacks::Interpreters,
}

struct Taken {
    time_ns: u64,
    pid: u32,
    tid: u32,
    mode: Mode,
    stack: u32,
    /// The time or the faults the sample stands for.
    period: u64,
}

/// How unwinding a stack's copy went.
#[derive(Clone, Copy)]
struct Unwound {
    /// It stopped at the end of the copy, so outer callers are missing.
    cut: bool,
    /// The stack is of 32-bit code, of which only the instruction it was
    /// taken at is kept.
    not_unwound: bool,
}

impl Unwound {
    fn of(user: &UserStack) -> Self {
        Self {
            cut: user.cut,
            not_unwound: user.not_unwound,
        }
    }
}

/// How the stacks one collector took came out.
#[derive(Default)]
struct StackCounts {
    /// Stacks as deep as the collector takes them, which it may have cut
    /// there.
    at_limit: u64,
    /// Of stacks with a copy to unwind.
    cut_at_copy: u64,
    not_unwound: u64,
}

impl StackCounts {
    /// Counts a stack of `depth` frames taken with room for `limit`, whose
    /// user frames came from unwinding a copy as `unwound` says. Returns
    /// whether the stack lost its outer end.
    fn add(&mut self, depth: usize, limit: usize, unwound: Option<Unwound>) -> bool {
        let cut = unwound.is_some_and(|unwound| unwound.cut);
        let at_limit = depth >= limit;
        self.at_limit += u64::from(at_limit);
        self.cut_at_copy += u64::from(cut);
        self.not_unwound += u64::from(unwound.is_some_and(|unwound| unwound.not_unwound));
        cut || at_limit
    }
}

impl State {
    fn new(max_stack_depth: u32) -> Self {
        Self {
            max_stack_depth,
            ..Self::default()
        }
    }

    /// Takes one of perf's records, of the file `perf_data`.
    fn record(&mut self, events: &Events, record: Record, perf_data: &Path) -> Result<()> {
        let Record {
            attr_index,
            raw,
            parsed,
            time,
        } = record;
        match parsed {
            EventRecord::Sample(sample) if Some(attr_index) == events.cpu_clock => {
                self.sample(raw, &sample)?
            }
            EventRecord::Sample(sample) if Some(attr_index) == events.switches => {
                self.switch_sample(raw, &sample)?
            }
            EventRecord::Sample(sample) if Some(attr_index) == events.faults => {
                self.fault_sample(raw, &sample, events.fault_period)?
            }
            EventRecord::Sample(_) => {
                return Err(unexpected(
                    "a sample of an event uhr did not ask for".into(),
                ));
            }
            EventRecord::ContextSwitch(switch) if events.switches.is_some() => {
                let common = raw
                    .common_data()
                    .map_err(io_error("parsing a record in", perf_data))?;
                let (Some(pid), Some(tid), Some(time)) = (common.pid, common.tid, common.timestamp)
                else {
                    return Err(unexpected("context switch without pid, tid or time".into()));
                };
                let thread = thread_id(pid, tid)?;
                match switch {
                    ContextSwitchRecord::Out { preempted, .. } => {
                        self.switch_out(thread, time, preempted)
                    }
                    ContextSwitchRecord::In { .. } => self.off_cpu.switch_in(thread, time),
                }
            }
            EventRecord::Mmap(m) => self.mmap(Mmap {
                pid: m.pid,
                start: m.address,
                len: m.length,
                file_offset: m.page_offset,
                kernel: is_kernel(m.pid, m.cpu_mode),
                executable: m.is_executable,
                path: lossy(&m.path.as_slice()),
                build_id: None,
                permissions: None,
                time,
            })?,
            EventRecord::Mmap2(m) => self.mmap(Mmap {
                pid: m.pid,
                start: m.address,
                len: m.length,
                file_offset: m.page_offset,
                kernel: is_kernel(m.pid, m.cpu_mode),
                executable: m.protection & PROT_EXEC != 0,
                path: lossy(&m.path.as_slice()),
                build_id: match m.file_id {
                    Mmap2FileId::BuildId(id) => Some(hex(&id)),
                    Mmap2FileId::InodeAndVersion(_) => None,
                },
                permissions: Some(permissions(m.protection, m.flags)),
                time,
            })?,
            EventRecord::Comm(c) => self.comm(
                thread_id(c.pid, c.tid)?,
                lossy(&c.name.as_slice()),
                c.is_execve,
                time,
            ),
            EventRecord::Fork(f) => {
                let parent = thread_id(f.ppid, f.ptid).ok();
                self.fork(thread_id(f.pid, f.tid)?, parent, time);
            }
            EventRecord::Exit(e) => self.exit(thread_id(e.pid, e.tid)?, time),
            EventRecord::Lost(l) => self.lost_events += l.count,
            EventRecord::Throttle(_) => self.throttle_events += 1,
            _ => {}
        }
        Ok(())
    }

    /// The capture runs from its first event to its last.
    fn seen_at(&mut self, time: u64) {
        self.start_ns = Some(self.start_ns.map_or(time, |t| t.min(time)));
        self.end_ns = Some(self.end_ns.map_or(time, |t| t.max(time)));
    }

    fn thread(&mut self, thread: ThreadId) -> &mut Thread {
        let ThreadId { pid, tid } = thread;
        self.threads.entry(thread).or_insert(Thread {
            pid,
            tid,
            parent_pid: None,
            parent_tid: None,
            start_ns: None,
            end_ns: None,
            main: pid == tid,
        })
    }

    fn comm(&mut self, thread: ThreadId, name: String, exec: bool, time: Option<u64>) {
        let ThreadId { pid, tid } = thread;
        if exec {
            self.processes.insert(pid, Vec::new());
            self.regions.exec(pid, time);
            // Another thread's exec takes the ids of the main thread, whose
            // exit came first, and goes on as a new one.
            let ended = self
                .threads
                .get(&thread)
                .is_some_and(|t| t.end_ns.is_some());
            if ended && let Some(earlier) = self.threads.remove(&thread) {
                self.ended.push(earlier);
                self.thread(thread).start_ns = time;
            }
        }
        self.thread(thread);
        self.names.insert(thread, name.clone());
        self.thread_names.push(ThreadName {
            pid,
            tid,
            time_ns: time,
            name,
        });
    }

    fn fork(&mut self, thread: ThreadId, parent: Option<ThreadId>, time: Option<u64>) {
        let ThreadId { pid, tid } = thread;
        if let Some(parent) = parent.filter(|parent| parent.pid != pid) {
            let inherited = self.processes.get(&parent.pid).cloned();
            self.processes.insert(pid, inherited.unwrap_or_default());
            self.regions.fork(pid, parent.pid, time);
        }
        // A thread id seen before means the kernel reused it.
        if let Some(earlier) = self.threads.remove(&thread) {
            self.ended.push(earlier);
        }
        self.off_cpu.started(thread);
        self.threads.insert(
            thread,
            Thread {
                pid,
                tid,
                parent_pid: parent.map(|parent| parent.pid),
                parent_tid: parent.map(|parent| parent.tid),
                start_ns: time,
                end_ns: None,
                main: pid == tid,
            },
        );
        // The kernel sends no COMM event for the name a child inherits.
        self.names.remove(&thread);
        if let Some(name) = parent.and_then(|p| self.names.get(&p)).cloned() {
            self.comm(thread, name, false, time);
        }
    }

    fn take_threads(&mut self) -> Vec<Thread> {
        let mut threads = std::mem::take(&mut self.ended);
        threads.extend(self.threads.drain().map(|(_, thread)| thread));
        threads.sort_by_key(|t| (t.pid, t.tid, t.start_ns));
        threads
    }

    fn mmap(&mut self, m: Mmap) -> Result<()> {
        if m.len == 0 {
            return Ok(());
        }
        if !m.kernel
            && let Some(permissions) = &m.permissions
        {
            self.regions.map(id(m.pid)?, &m, permissions);
        }
        // perf's own records for the kernel and its modules carry no
        // protection bits.
        if !(m.kernel || m.executable) {
            return Ok(());
        }
        let pid = if m.kernel { None } else { Some(id(m.pid)?) };
        let path = if m.kernel {
            kernel_mapping_path(m.path)
        } else {
            m.path
        };
        let start = m.start;
        let mut end = m.start.saturating_add(m.len);
        if m.kernel {
            // perf gives a module the start of its code and its total size,
            // but its data can lie elsewhere, so ranges overlap. A module's
            // code ends before the next one's starts.
            for &id in &self.kernel_mappings {
                let other = &mut self.mappings[id as usize];
                if other.start < start && start < other.end {
                    other.end = start;
                }
                if start < other.start && other.start < end {
                    end = other.start;
                }
            }
        }
        let mapping_id = self.mappings.len() as u32;
        self.mappings.push(Mapping {
            pid,
            start,
            end,
            file_offset: m.file_offset,
            path,
            build_id: m.build_id,
            time_ns: m.time,
        });
        match pid {
            None => self.kernel_mappings.push(mapping_id),
            Some(pid) => self.processes.entry(pid).or_default().push(mapping_id),
        }
        Ok(())
    }

    fn sample(&mut self, record: &RawEventRecord, sample: &SampleRecord) -> Result<()> {
        let taken = self.taken(record, sample, None)?;
        self.samples.push(Sample {
            time_ns: taken.time_ns,
            pid: taken.pid,
            tid: taken.tid,
            cpu: sample.cpu,
            mode: taken.mode,
            stack: Some(taken.stack),
            cpu_ns: taken.period,
        });
        Ok(())
    }

    /// A sample of page faults, one in every `period`, which perf then
    /// leaves out of each.
    fn fault_sample(
        &mut self,
        record: &RawEventRecord,
        sample: &SampleRecord,
        period: Option<u64>,
    ) -> Result<()> {
        let Some(address) = sample.addr else {
            return Err(unexpected("page-fault sample without its address".into()));
        };
        let taken = self.taken(record, sample, period)?;
        self.page_faults.push(FaultSample {
            time_ns: taken.time_ns,
            pid: taken.pid,
            tid: taken.tid,
            cpu: sample.cpu,
            mode: taken.mode,
            stack: taken.stack,
            faults: taken.period,
            address,
        });
        Ok(())
    }

    /// What perf took of a thread on CPU, at a timer's tick or a fault,
    /// with the event's period where the sample has none.
    fn taken(
        &mut self,
        record: &RawEventRecord,
        sample: &SampleRecord,
        period: Option<u64>,
    ) -> Result<Taken> {
        let (Some(pid), Some(tid), Some(time_ns), Some(period)) = (
            sample.pid,
            sample.tid,
            sample.timestamp,
            sample.period.or(period),
        ) else {
            return Err(unexpected("sample without pid, tid, time or period".into()));
        };
        let thread = thread_id(pid, tid)?;
        let ThreadId { pid, tid } = thread;
        self.thread(thread);
        self.off_cpu.seen_on_cpu(thread, time_ns);
        Ok(Taken {
            time_ns,
            pid,
            tid,
            mode: match sample.cpu_mode {
                CpuMode::User => Mode::User,
                CpuMode::Kernel => Mode::Kernel,
                _ => Mode::Unknown,
            },
            stack: self.stack(pid, time_ns, record, sample)?,
            period,
        })
    }

    /// perf samples a thread right before it goes off CPU, and the switch
    /// record follows.
    fn switch_sample(&mut self, record: &RawEventRecord, sample: &SampleRecord) -> Result<()> {
        let (Some(pid), Some(tid), Some(time_ns)) = (sample.pid, sample.tid, sample.timestamp)
        else {
            return Err(unexpected(
                "context-switches sample without pid, tid or time".into(),
            ));
        };
        let thread = thread_id(pid, tid)?;
        let stack = self.stack(thread.pid, time_ns, record, sample)?;
        self.off_cpu.switch_stack(thread, time_ns, stack);
        Ok(())
    }

    fn switch_out(&mut self, thread: ThreadId, time_ns: u64, preempted: TaskWasPreempted) {
        self.thread(thread);
        self.off_cpu.switch_out(thread, time_ns, preempted);
    }

    fn exit(&mut self, thread: ThreadId, time: Option<u64>) {
        self.thread(thread).end_ns = time;
        self.off_cpu.exited(thread);
    }

    /// Ends the times off CPU where the capture does.
    fn finish_off_cpu(&mut self) {
        let threads = self.threads.values().chain(&self.ended);
        let attached_from = self.attached_ns.and(self.start_ns);
        self.off_cpu.finish(threads, attached_from, self.end_ns);
    }

    fn stack(
        &mut self,
        pid: u32,
        time_ns: u64,
        record: &RawEventRecord,
        sample: &SampleRecord,
    ) -> Result<u32> {
        let mut stack = Vec::new();
        if let Some(callchain) = &sample.callchain {
            let mut context = ChainContext::Other;
            let mut first_in_context = true;
            for address in (0..callchain.len()).filter_map(|i| callchain.get(i)) {
                if address >= PERF_CONTEXT_MAX {
                    context = match address {
                        PERF_CONTEXT_KERNEL => ChainContext::Kernel,
                        PERF_CONTEXT_USER => ChainContext::User,
                        _ => ChainContext::Other,
                    };
                    first_in_context = true;
                    continue;
                }
                stack.push(self.frame(pid, context, address, !first_in_context));
                first_in_context = false;
            }
        }
        // With a stack copy, perf leaves user frames out of the chain.
        let user = match self.unwinding.as_mut() {
            Some(unwinding) => {
                let abi = user_regs_abi(record, sample)?;
                let bytes = sample.user_stack.as_ref().map(|(bytes, valid)| {
                    let bytes = bytes.as_slice();
                    let valid = (*valid as usize).min(bytes.len());
                    (bytes, valid)
                });
                let copy = bytes.as_ref().and_then(|(bytes, valid)| {
                    user_copy(sample, abi, &bytes[..*valid], *valid == bytes.len())
                });
                copy.map(|copy| {
                    let ids = self.processes.get(&pid).map_or(&[][..], Vec::as_slice);
                    let room = (self.max_stack_depth as usize).saturating_sub(stack.len());
                    unwinding.unwind(&copy, pid, ids, &self.mappings, room)
                })
            }
            None => None,
        };
        let unwound = user.as_ref().map(Unwound::of);
        if let Some(user) = user {
            for frame in user.frames {
                stack.push(self.frame(
                    pid,
                    ChainContext::User,
                    frame.address,
                    frame.return_address,
                ));
            }
        }
        if stack.is_empty()
            && let Some(ip) = sample.ip
        {
            let context = match sample.cpu_mode {
                CpuMode::Kernel => ChainContext::Kernel,
                CpuMode::User => ChainContext::User,
                _ => ChainContext::Other,
            };
            stack.push(self.frame(pid, context, ip, false));
        }
        if stack.is_empty() {
            return Err(unexpected(format!("sample at {time_ns} has no address")));
        }
        let limit = self.max_stack_depth as usize;
        self.perf_stacks.add(stack.len(), limit, unwound);
        Ok(self.stacks.intern(stack))
    }

    fn frame(
        &mut self,
        pid: u32,
        context: ChainContext,
        address: u64,
        return_address: bool,
    ) -> u32 {
        // A return address can be one past the end of the mapping that holds
        // the call, so find the mapping from the call instead.
        let lookup = address.saturating_sub(u64::from(return_address));
        let frame = match context {
            ChainContext::Kernel => Frame {
                origin: Origin::Kernel,
                address,
                mapping: self.find_mapping(&self.kernel_mappings, lookup),
                file_offset: None,
                return_address,
                interpreted: None,
            },
            ChainContext::User => {
                let mapping = self
                    .processes
                    .get(&pid)
                    .and_then(|ids| self.find_mapping(ids, lookup));
                match mapping.map(|id| &self.mappings[id as usize]) {
                    Some(m) if is_code_file(&m.path) => Frame {
                        origin: Origin::Binary,
                        address,
                        mapping,
                        file_offset: Some(address - m.start + m.file_offset),
                        return_address,
                        interpreted: None,
                    },
                    _ => Frame {
                        origin: Origin::Unresolved,
                        address,
                        mapping: mapping.map(|id| self.own_mapping(id, pid)),
                        file_offset: None,
                        return_address,
                        interpreted: None,
                    },
                }
            }
            ChainContext::Other => Frame {
                origin: Origin::Unresolved,
                address,
                mapping: None,
                file_offset: None,
                return_address,
                interpreted: None,
            },
        };
        self.frames.intern(frame)
    }

    /// The mapping `id` as the process `pid`'s own. A child shares the files
    /// it inherited, but fills memory that is not a file, such as a JIT's,
    /// in its own way, so its frames there are its own.
    fn own_mapping(&mut self, id: u32, pid: u32) -> u32 {
        let mapping = &self.mappings[id as usize];
        if mapping.pid == Some(pid) {
            return id;
        }
        if let Some(&copy) = self.own_mappings.get(&(id, pid)) {
            return copy;
        }
        let copy = Mapping {
            pid: Some(pid),
            ..mapping.clone()
        };
        self.mappings.push(copy);
        let copy = self.mappings.len() as u32 - 1;
        self.own_mappings.insert((id, pid), copy);
        copy
    }

    fn find_mapping(&self, ids: &[u32], address: u64) -> Option<u32> {
        ids.iter().rev().copied().find(|&id| {
            let m = &self.mappings[id as usize];
            m.start <= address && address < m.end
        })
    }
}

/// The user registers and stack copy perf took with a sample, in `abi`.
/// `None` without them, as for a kernel thread.
fn user_copy<'a>(
    sample: &SampleRecord,
    abi: u64,
    stack: &'a [u8],
    full: bool,
) -> Option<UserCopy<'a>> {
    let regs = sample.user_regs.as_ref()?;
    Some(UserCopy {
        ip: regs.get(PERF_REG_X86_IP)?,
        sp: regs.get(PERF_REG_X86_SP)?,
        bp: regs.get(PERF_REG_X86_BP)?,
        compat: abi == PERF_SAMPLE_REGS_ABI_32,
        stack,
        full,
    })
}

/// The ABI perf recorded the sample's user registers in, which tells 32-bit
/// code apart. linux-perf-event-reader reads it but does not keep it, so this
/// finds it in the record and checks the registers after it against the
/// parsed ones.
fn user_regs_abi(record: &RawEventRecord, sample: &SampleRecord) -> Result<u64> {
    let info = &record.parse_info;
    let format = info.sample_format;
    // They come before the registers and vary in size, and recordings uhr
    // makes have none of them.
    let unsupported = SampleFormat::READ | SampleFormat::RAW | SampleFormat::BRANCH_STACK;
    if format.intersects(unsupported) {
        return Err(unexpected(format!(
            "unexpected sample fields {:?} with a stack copy",
            format & unsupported
        )));
    }
    let data = record.data.as_slice();
    let word = |index: usize| {
        let bytes = data.get(index * 8..index * 8 + 8)?.try_into().ok()?;
        Some(match info.endian {
            Endianness::LittleEndian => u64::from_le_bytes(bytes),
            Endianness::BigEndian => u64::from_be_bytes(bytes),
        })
    };
    let one_word = [
        SampleFormat::IDENTIFIER,
        SampleFormat::IP,
        SampleFormat::TID,
        SampleFormat::TIME,
        SampleFormat::ADDR,
        SampleFormat::ID,
        SampleFormat::STREAM_ID,
        SampleFormat::CPU,
        SampleFormat::PERIOD,
    ];
    let at = one_word.iter().filter(|&&f| format.contains(f)).count()
        + sample.callchain.as_ref().map_or(0, |chain| 1 + chain.len());
    let abi = word(at);
    let found = match (abi, &sample.user_regs) {
        (Some(0), None) => true,
        (Some(PERF_SAMPLE_REGS_ABI_32 | PERF_SAMPLE_REGS_ABI_64), Some(regs)) => (0..64)
            .filter(|bit| info.sample_regs_user >> bit & 1 == 1)
            .enumerate()
            .all(|(i, register)| word(at + 1 + i) == regs.get(register)),
        _ => false,
    };
    match abi {
        Some(abi) if found => Ok(abi),
        _ => Err(unexpected(
            "the user registers of a sample are not where expected".into(),
        )),
    }
}

/// `[kernel]` for the kernel, and the module's name in brackets for a
/// module. perf names the kernel after the file it reads its symbols from,
/// and a module `[name]` or, when it finds one, after the module's file,
/// whose name the kernel turns into the module's by changing `-` to `_`.
fn kernel_mapping_path(path: String) -> String {
    if path.starts_with("[kernel.kallsyms]") {
        return KERNEL.to_owned();
    }
    let file = path.rsplit('/').next().unwrap_or_default();
    let module = [".ko", ".ko.gz", ".ko.xz", ".ko.zst"]
        .iter()
        .find_map(|suffix| file.strip_suffix(suffix))
        .filter(|_| path.starts_with('/'));
    match module {
        Some(name) => format!("[{}]", name.replace('-', "_")),
        None => path,
    }
}

/// Anonymous executable memory is usually JIT code and has no file to read
/// symbols from. Some of its names look like absolute paths. `[vdso]` is an
/// ELF image the kernel maps into every process.
fn is_code_file(path: &str) -> bool {
    const NOT_FILES: [&str; 5] = ["//anon", "/memfd:", "/dev/zero", "/SYSV", "/anon_hugepage"];
    if NOT_FILES.iter().any(|prefix| path.starts_with(prefix)) {
        return false;
    }
    path.starts_with('/') || path == "[vdso]"
}

fn is_kernel(pid: i32, mode: CpuMode) -> bool {
    pid == -1 || matches!(mode, CpuMode::Kernel)
}

fn unexpected(what: String) -> Error {
    Error::UnexpectedData(what)
}

fn id(value: i32) -> Result<u32> {
    u32::try_from(value).map_err(|_| unexpected(format!("unexpected negative pid or tid {value}")))
}

fn thread_id(pid: i32, tid: i32) -> Result<ThreadId> {
    Ok(ThreadId {
        pid: id(pid)?,
        tid: id(tid)?,
    })
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use linux_perf_data::linux_perf_event_reader::constants::PERF_RECORD_MISC_USER;
    use linux_perf_data::linux_perf_event_reader::{
        BranchSampleFormat, RawData, ReadFormat, RecordIdParseInfo, RecordParseInfo, RecordType,
    };

    use super::*;

    fn mmap(pid: i32, start: u64, path: &str, kernel: bool, executable: bool) -> Mmap {
        Mmap {
            pid,
            start,
            len: 0x1000,
            file_offset: 0x100,
            kernel,
            executable,
            path: path.into(),
            build_id: None,
            permissions: None,
            time: None,
        }
    }

    #[test]
    fn writes_permissions_as_maps_lists_them() {
        assert_eq!(permissions(PROT_READ | PROT_EXEC, 0x2), "r-xp");
        assert_eq!(permissions(PROT_READ | PROT_WRITE, MAP_SHARED), "rw-s");
    }

    #[test]
    fn gives_a_child_its_own_copy_of_memory_that_is_not_a_file() {
        let mut state = State::new(127);
        state.mmap(mmap(1, 0x1000, "/app", false, true)).unwrap();
        state.mmap(mmap(1, 0x8000, "//anon", false, true)).unwrap();
        state.fork(ids(2, 2), Some(ids(1, 1)), Some(10));
        let frames = |state: &mut State, pid| {
            [0x1010, 0x8010].map(|address| state.frame(pid, ChainContext::User, address, false))
        };
        let parent = frames(&mut state, 1);
        let child = frames(&mut state, 2);
        assert_eq!(parent[0], child[0]);
        assert_ne!(parent[1], child[1]);
        let pid = |frame: u32| {
            let mapping = state.frames[frame as usize].mapping.unwrap();
            state.mappings[mapping as usize].pid
        };
        assert_eq!(pid(child[0]), Some(1));
        assert_eq!(pid(child[1]), Some(2));
        assert_eq!(frames(&mut state, 2), child);
        assert_eq!(state.mappings.len(), 3);
    }

    #[test]
    fn keeps_kernel_mappings_without_protection_bits() {
        let mut state = State::new(127);
        state
            .mmap(mmap(-1, 0xffff_0000, "[kernel.kallsyms]_text", true, false))
            .unwrap();
        state.mmap(mmap(7, 0x1000, "/data", false, false)).unwrap();
        assert_eq!(state.mappings.len(), 1);
        assert_eq!(state.mappings[0].path, KERNEL);
        let frame = state.frame(7, ChainContext::Kernel, 0xffff_0010, false);
        assert_eq!(state.frames[frame as usize].mapping, Some(0));
    }

    #[test]
    fn ends_kernel_modules_where_the_next_one_starts() {
        let module = |start, len, path: &str| Mmap {
            pid: -1,
            start,
            len,
            file_offset: 0,
            kernel: true,
            executable: false,
            path: path.into(),
            build_id: None,
            permissions: None,
            time: None,
        };
        let mut state = State::new(127);
        // As this host's /proc/modules gives them, and in either order.
        for m in [
            module(0xffffffffc051c000, 0x57000, "[aesni_intel]"),
            module(0xffffffffc0572000, 0x5000, "[xhci_pci_renesas]"),
            module(0xffffffffc05a0000, 0x2000, "[libahci]"),
            module(0xffffffffc059e000, 0x5000, "[raid0]"),
        ] {
            state.mmap(m).unwrap();
        }
        let ranges: Vec<_> = state
            .mappings
            .iter()
            .map(|m| (m.path.as_str(), m.start, m.end))
            .collect();
        assert_eq!(
            ranges,
            [
                ("[aesni_intel]", 0xffffffffc051c000, 0xffffffffc0572000),
                ("[xhci_pci_renesas]", 0xffffffffc0572000, 0xffffffffc0577000),
                ("[libahci]", 0xffffffffc05a0000, 0xffffffffc05a2000),
                ("[raid0]", 0xffffffffc059e000, 0xffffffffc05a0000),
            ]
        );
        let frame = state.frame(7, ChainContext::Kernel, 0xffffffffc0572010, false);
        assert_eq!(state.frames[frame as usize].mapping, Some(1));
    }

    #[test]
    fn names_kernel_modules_as_the_kernel_does() {
        let crypto = "/lib/modules/6.8.0-139-generic/kernel/arch/x86/crypto";
        for (path, name) in [
            ("[kernel.kallsyms]_text", "[kernel]"),
            ("[ghash_clmulni_intel]", "[ghash_clmulni_intel]"),
            (
                &format!("{crypto}/ghash-clmulni-intel.ko.zst"),
                "[ghash_clmulni_intel]",
            ),
            ("/lib/modules/6.8.0/kernel/fs/ext4/ext4.ko", "[ext4]"),
            ("/lib/modules/6.8.0/kernel/fs/xfs/xfs.ko.xz", "[xfs]"),
        ] {
            assert_eq!(kernel_mapping_path(path.into()), name, "{path}");
        }
    }

    #[test]
    fn anonymous_code_is_unresolved() {
        for path in ["//anon", "/memfd:jit (deleted)", "/dev/zero (deleted)"] {
            assert!(!is_code_file(path), "{path}");
        }
        for path in ["/usr/lib/libc.so.6", "/tmp/app (deleted)", "[vdso]"] {
            assert!(is_code_file(path), "{path}");
        }
        let mut state = State::new(127);
        state.mmap(mmap(7, 0x1000, "//anon", false, true)).unwrap();
        let frame = state.frame(7, ChainContext::User, 0x1010, false);
        let frame = &state.frames[frame as usize];
        assert_eq!(frame.origin, Origin::Unresolved);
        assert_eq!((frame.mapping, frame.file_offset), (Some(0), None));
    }

    #[test]
    fn finds_the_mapping_of_a_return_address_at_its_end() {
        let mut state = State::new(127);
        state
            .mmap(mmap(7, 0x1000, "/bin/app", false, true))
            .unwrap();
        let ret = state.frame(7, ChainContext::User, 0x2000, true);
        let ret = &state.frames[ret as usize];
        assert_eq!(ret.origin, Origin::Binary);
        assert_eq!((ret.mapping, ret.file_offset), (Some(0), Some(0x1100)));

        let leaf = state.frame(7, ChainContext::User, 0x2000, false);
        assert_eq!(state.frames[leaf as usize].mapping, None);
    }

    #[test]
    fn keeps_every_lifetime_of_a_reused_thread_id() {
        let mut state = State::new(127);
        state.fork(ids(5, 5), Some(ids(1, 1)), Some(10));
        state.thread(ids(5, 5)).end_ns = Some(20);
        state.fork(ids(5, 5), Some(ids(1, 1)), Some(30));
        let threads = state.take_threads();
        let lifetimes: Vec<_> = threads.iter().map(|t| (t.start_ns, t.end_ns)).collect();
        assert_eq!(lifetimes, [(Some(10), Some(20)), (Some(30), None)]);
    }

    #[test]
    fn forked_children_inherit_the_parent_name() {
        let mut state = State::new(127);
        state.comm(ids(1, 1), "server".into(), true, Some(5));
        state.fork(ids(2, 2), Some(ids(1, 1)), Some(10));
        state.fork(ids(2, 3), Some(ids(2, 2)), Some(11));
        state.comm(ids(2, 3), "worker".into(), false, Some(12));

        let names: Vec<_> = state
            .thread_names
            .iter()
            .map(|n| (n.tid, n.time_ns, n.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                (1, Some(5), "server"),
                (2, Some(10), "server"),
                (3, Some(11), "server"),
                (3, Some(12), "worker"),
            ]
        );
        let child = &state.threads[&ids(2, 3)];
        assert_eq!((child.parent_pid, child.parent_tid), (Some(2), Some(2)));
    }

    /// The ABI perf records for a sample of a recording with a stack copy,
    /// and the registers BP, SP and IP after it unless the ABI is none.
    fn user_regs_abi_of(abi: u64) -> Result<u64> {
        let pid_and_tid = 7 << 32 | 7;
        let mut words = vec![0x1010, pid_and_tid, 100, 0, 1_000_000];
        words.extend([2, PERF_CONTEXT_USER, 0x1010]);
        words.push(abi);
        if abi != 0 {
            words.extend([0x7ff0, 0x7fe0, 0x1010]);
        }
        words.push(0);
        let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let info = RecordParseInfo {
            endian: Endianness::LittleEndian,
            sample_format: SampleFormat::IP
                | SampleFormat::TID
                | SampleFormat::TIME
                | SampleFormat::CPU
                | SampleFormat::PERIOD
                | SampleFormat::CALLCHAIN
                | SampleFormat::REGS_USER
                | SampleFormat::STACK_USER,
            branch_sample_format: BranchSampleFormat::empty(),
            read_format: ReadFormat::empty(),
            common_data_offset_from_end: None,
            sample_regs_user: 1 << PERF_REG_X86_BP | 1 << PERF_REG_X86_SP | 1 << PERF_REG_X86_IP,
            user_regs_count: 3,
            sample_regs_intr: 0,
            intr_regs_count: 0,
            id_parse_info: RecordIdParseInfo {
                nonsample_record_id_offset_from_end: None,
                sample_record_id_offset_from_start: None,
            },
            nonsample_record_time_offset_from_end: None,
            sample_record_time_offset_from_start: Some(16),
        };
        let record = RawEventRecord::new(
            RecordType::SAMPLE,
            PERF_RECORD_MISC_USER,
            RawData::Single(&data),
            info,
        );
        let EventRecord::Sample(sample) = record.parse().unwrap() else {
            panic!("not a sample");
        };
        user_regs_abi(&record, &sample)
    }

    #[test]
    fn reads_the_abi_of_user_registers() {
        for abi in [0, PERF_SAMPLE_REGS_ABI_32, PERF_SAMPLE_REGS_ABI_64] {
            assert_eq!(user_regs_abi_of(abi).unwrap(), abi);
        }
        assert!(user_regs_abi_of(3).is_err());
    }
}
