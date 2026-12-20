use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::Path;

use serde::Serialize;

use crate::coverage::Coverage;
use crate::filter::{self, Cut, Filter, Selection};
use crate::functions::Functions;
use crate::metric::ratio;
use crate::recording::{
    self, Collector, Exit, Manifest, MemoryReading, Mode, Recording, RegionKind, Sample, Signal,
    Thread, ThreadState,
};
use crate::symbols::Symbols;
use crate::threads::{Lifetimes, ThreadNames};
use crate::wall_clock;

/// Time level 0: how much CPU time each process and thread used, in which
/// mode, and how long it waited off CPU, against how long it was alive. It
/// tells computing from waiting. And memory level 0: how much memory each
/// process had.
#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub command: Vec<String>,
    /// `None` if the target was still running when the recording stopped.
    pub exit: Option<Exit>,
    pub filter: Filter,
    /// On the recording's clock. Every other time is an offset from it.
    /// `None` if nothing was recorded.
    pub recording_start_ns: Option<u64>,
    pub recording_duration_ns: u64,
    /// The part of the recording covered: all of it, or what the time
    /// filter selects.
    pub window: Window,
    /// The recording's start and the window as times of day. `None` if they
    /// are not known, for the reason in `times_of_day_unknown`.
    pub times_of_day: Option<TimesOfDay>,
    pub times_of_day_unknown: Option<String>,
    #[serde(flatten)]
    pub cpu: CPUTime,
    /// CPU time over the window's wall time: 2.0 means two CPUs busy on
    /// average. `None` for an empty window.
    pub cpu_utilization: Option<f64>,
    /// Summed over threads. `None` if context switches were not recorded.
    pub off_cpu: Option<OffCPUTime>,
    /// Sorted by CPU time.
    pub processes: Vec<ProcessRow>,
    /// Rows cut by `top`.
    pub processes_omitted: usize,
    /// One row per thread lifetime, sorted by CPU time.
    pub threads: Vec<ThreadRow>,
    /// Rows cut by `top`.
    pub threads_omitted: usize,
    /// `None` if memory was not read, or for a filter it can't take: it is
    /// read per process, so only filters by process and time apply.
    pub memory: Option<Memory>,
    pub coverage: Coverage,
}

/// How much memory each process had, from its readings in the window.
#[derive(Debug, Clone, Serialize)]
pub struct Memory {
    /// How often it was read.
    pub interval_ns: u64,
    /// Sorted by resident memory at the last reading.
    pub processes: Vec<MemoryRow>,
    /// Rows cut by `top`.
    pub processes_omitted: usize,
}

/// The readings of one process lifetime in the window.
#[derive(Debug, Clone, Serialize)]
pub struct MemoryRow {
    pub pid: u32,
    /// Its main thread's name at the last reading.
    pub name: Option<String>,
    pub readings: u64,
    pub first: MemoryUsage,
    pub last: MemoryUsage,
    /// The reading with the most resident.
    pub max: MemoryUsage,
    /// The last reading in the window of how much was resident in each
    /// kind of region, which is read less often. `None` without one.
    pub regions: Option<RegionsUsage>,
}

/// How much of a process's memory was in each kind of region, and under
/// each name it gave its memory, when read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegionsUsage {
    pub time_ns: u64,
    /// Sorted by resident memory.
    pub kinds: Vec<KindUsage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KindUsage {
    pub kind: RegionKind,
    /// As `[anon:name]`. `None` for memory the process gave no name.
    pub name: Option<String>,
    pub rss_bytes: u64,
    pub swap_bytes: u64,
}

/// One reading of a process's memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryUsage {
    pub time_ns: u64,
    /// Resident in RAM, made of the next three: memory of the process's
    /// own, such as its heap and stacks, pages of files it mapped, and
    /// shared memory.
    pub rss_bytes: u64,
    pub rss_anon_bytes: u64,
    pub rss_file_bytes: u64,
    pub rss_shmem_bytes: u64,
    /// Its own memory the kernel moved out to swap.
    pub swap_bytes: u64,
    /// The most it had resident since it started, or last exec'd, as the
    /// kernel tracked it: between readings too, and before the capture.
    pub peak_rss_bytes: u64,
    /// What macOS counts against the process: its own memory that is not a
    /// clean page of a file, resident or compressed. `None` where it is not
    /// counted, as on Linux.
    pub footprint_bytes: Option<u64>,
}

/// The end is exclusive when the time filter sets it, like the filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Window {
    pub start_ns: u64,
    pub end_ns: u64,
}

/// In UTC, as RFC 3339, to the microsecond.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TimesOfDay {
    pub recording_start: String,
    pub window_start: String,
    pub window_end: String,
}

impl TimesOfDay {
    fn of(manifest: &Manifest, window: &Window) -> Result<Self, wall_clock::Error> {
        let utc = |offset| wall_clock::utc_of(manifest, offset).map(wall_clock::format);
        Ok(Self {
            recording_start: utc(0)?,
            window_start: utc(window.start_ns)?,
            window_end: utc(window.end_ns)?,
        })
    }
}

/// Sampled CPU time, by mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CPUTime {
    pub samples: u64,
    pub cpu_ns: u64,
    pub user_cpu_ns: u64,
    /// `None` if the kernel was not sampled. `cpu_ns` then leaves it out.
    pub kernel_cpu_ns: Option<u64>,
    /// Hypervisor, guest, or a mode the sampler did not report.
    pub unknown_mode_cpu_ns: u64,
}

/// Time a thread spent switched out, from the off-CPU intervals that passed,
/// cut to the window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OffCPUTime {
    pub intervals: u64,
    /// Waiting for a CPU: preempted, or woken but not yet running.
    pub runnable_ns: u64,
    /// Of `runnable_ns`, the time from threads' wakeups until they ran:
    /// their wakeup latency. `None` without wakeups.
    pub wakeup_latency_ns: Option<u64>,
    /// Waiting for something else: a lock, I/O, a timer or another thread,
    /// until woken. A wait whose wakeup is not known, as without wakeups,
    /// counts here whole, with the wait for a CPU after it.
    pub blocked_ns: u64,
    /// Off CPU already when an attached capture started, runnable or
    /// blocked.
    pub unknown_state_ns: u64,
}

/// One process lifetime: a reused pid gets a row per lifetime. Its name,
/// times and thread count describe the process, whatever the filter. Its
/// CPU and off-CPU time is that of the samples and intervals that passed.
#[derive(Debug, Clone, Serialize)]
pub struct ProcessRow {
    pub pid: u32,
    /// The last name of its main thread in the window, or of its first
    /// thread if the main thread was not seen.
    pub name: Option<String>,
    /// When its first thread started. `None` if before the recording.
    pub start_ns: Option<u64>,
    /// When its last thread ended. `None` if a thread outlived the
    /// recording, or its exit was not seen.
    pub end_ns: Option<u64>,
    /// Thread lifetimes in the window.
    pub threads: usize,
    /// From its first thread start to its last thread end, in the window.
    pub alive_ns: u64,
    #[serde(flatten)]
    pub cpu: CPUTime,
    /// CPU time over `alive_ns`: 2.0 means two CPUs busy on average.
    pub cpu_utilization: Option<f64>,
    /// Summed over its threads. `None` if context switches were not
    /// recorded.
    pub off_cpu: Option<OffCPUTime>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadRow {
    pub pid: u32,
    pub tid: u32,
    /// The names it had in the window, oldest first.
    pub names: Vec<String>,
    /// `None` if it started before the recording.
    pub start_ns: Option<u64>,
    /// `None` if it outlived the recording, or its exit was not seen.
    pub end_ns: Option<u64>,
    /// Time alive in the window.
    pub alive_ns: u64,
    #[serde(flatten)]
    pub cpu: CPUTime,
    /// Share of `alive_ns` spent on a CPU. The rest it was blocked,
    /// sleeping, waiting to run, or in a mode that was not sampled.
    /// Sampling error can put it slightly above 1. `None` if it was not
    /// alive in the window.
    pub on_cpu_share: Option<f64>,
    /// `None` if context switches were not recorded.
    pub off_cpu: Option<OffCPUTime>,
    /// Shares of `alive_ns` spent off CPU, runnable, blocked, and in a state
    /// unknown because it began before an attached capture. Together with
    /// `on_cpu_share` they come close to 1, short of the time perf itself
    /// took at each switch. `None` if context switches were not recorded, or
    /// it was not alive in the window.
    pub runnable_share: Option<f64>,
    pub blocked_share: Option<f64>,
    pub unknown_state_share: Option<f64>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Recording(#[from] recording::Error),
    #[error(transparent)]
    Filter(#[from] filter::Error),
}

pub fn overview(dir: &Path, filter: &Filter, top: usize) -> Result<Overview, Error> {
    let recording = Recording::read(dir)?;
    let symbols = Symbols::read(dir, &recording)?;
    run(&recording, symbols.as_ref(), filter, top)
}

/// `symbols` are only needed to pick out the functions of `filter.under`
/// and the syscalls of `filter.syscalls`.
pub fn run(
    recording: &Recording,
    symbols: Option<&Symbols>,
    filter: &Filter,
    top: usize,
) -> Result<Overview, Error> {
    // It shows no page faults.
    filter.without_regions()?;
    let manifest = &recording.manifest;
    let start = manifest.start_ns;
    let duration = start
        .zip(manifest.end_ns)
        .map_or(0, |(start, end)| end.saturating_sub(start));
    let window = Window::of(filter, duration);
    let bounds = Bounds::of(start.unwrap_or(0), filter, &window, duration);

    let lifetimes = Lifetimes::new(threads_seen(recording));
    let names = ThreadNames::new(recording);
    let lives = lives(&lifetimes, &names, &bounds);
    let functions = Functions::new(recording, symbols);
    let selected = filter.resolve(recording, &functions)?;
    let none = Times::none(recording);
    let (total, by_thread) = times(&selected, filter, &lifetimes, &lives, &none);

    let mut processes = processes(&lifetimes, &lives, &by_thread, &none, bounds.base);
    processes.sort_by(|a, b| {
        b.cpu
            .cpu_ns
            .cmp(&a.cpu.cpu_ns)
            .then((a.pid, a.start_ns).cmp(&(b.pid, b.start_ns)))
    });
    let processes_omitted = processes.len().saturating_sub(top);
    processes.truncate(top);
    let mut threads: Vec<ThreadRow> = by_thread
        .into_iter()
        .map(|(id, times)| thread_row(&lifetimes.threads[id], &lives[id], times, bounds.base))
        .collect();
    threads.sort_by(|a, b| {
        b.cpu
            .cpu_ns
            .cmp(&a.cpu.cpu_ns)
            .then(b.alive_ns.cmp(&a.alive_ns))
            .then((a.pid, a.tid, a.start_ns).cmp(&(b.pid, b.tid, b.start_ns)))
    });
    let threads_omitted = threads.len().saturating_sub(top);
    threads.truncate(top);

    let memory = memory(recording, &selected, &lifetimes, &names, bounds.base, top);
    let coverage = coverage(recording, &memory);
    let (times_of_day, times_of_day_unknown) = match TimesOfDay::of(manifest, &window) {
        Ok(times) => (Some(times), None),
        Err(unknown) => (None, Some(unknown.to_string())),
    };
    Ok(Overview {
        command: manifest.target.command.clone(),
        exit: manifest.target.exit.clone(),
        filter: filter.clone(),
        recording_start_ns: start,
        recording_duration_ns: duration,
        window,
        times_of_day,
        times_of_day_unknown,
        cpu_utilization: ratio(total.cpu.cpu_ns, window.end_ns - window.start_ns),
        cpu: total.cpu,
        off_cpu: total.off_cpu,
        processes,
        processes_omitted,
        threads,
        threads_omitted,
        memory: memory.ok(),
        coverage,
    })
}

/// The CPU time and the time off CPU of what passed a filter.
#[derive(Clone)]
struct Times {
    cpu: CPUTime,
    /// `None` if context switches were not recorded.
    off_cpu: Option<OffCPUTime>,
}

impl Times {
    /// No time, with the parts the recording's signals let it have.
    fn none(recording: &Recording) -> Self {
        let manifest = &recording.manifest;
        let kernel_sampled = manifest.recorded(Signal::KernelCPUSamples)
            || recording.samples.iter().any(|s| s.mode == Mode::Kernel);
        let off_cpu = manifest.recorded(Signal::OffCPUTime).then(|| OffCPUTime {
            wakeup_latency_ns: manifest.recorded(Signal::Wakeups).then_some(0),
            ..OffCPUTime::default()
        });
        Self {
            cpu: CPUTime::new(kernel_sampled),
            off_cpu,
        }
    }
}

/// What the window holds of each thread lifetime.
fn lives<'a>(lifetimes: &Lifetimes, names: &ThreadNames<'a>, bounds: &Bounds) -> Vec<Life<'a>> {
    let life = |thread: &Thread| {
        let present = bounds.presence(thread);
        Life {
            names: names.during_lifetime(
                thread.pid,
                thread.tid,
                thread.start_ns,
                present.start,
                present.end,
            ),
            present: !present.is_empty(),
            alive: bounds.clip(thread),
            process: ProcessKey {
                pid: thread.pid,
                main: main_at(lifetimes, thread.pid, thread.start_ns),
            },
        }
    };
    lifetimes.threads.iter().map(life).collect()
}

/// The times of all that passed, and of each thread lifetime: of those in
/// the window that the filter can match, which may have none, and of those
/// the samples and intervals that passed count for.
fn times(
    selected: &Selection,
    filter: &Filter,
    lifetimes: &Lifetimes,
    lives: &[Life],
    none: &Times,
) -> (Times, HashMap<usize, Times>) {
    let mut by_thread: HashMap<usize, Times> = HashMap::new();
    for (id, (thread, life)) in lifetimes.threads.iter().zip(lives).enumerate() {
        if life.present && filter.matches_thread(thread.pid, thread.tid, life.names.iter().copied())
        {
            by_thread.insert(id, none.clone());
        }
    }
    let mut total = none.clone();
    for sample in selected.samples() {
        total.cpu.add(sample);
        let id = lifetime_of(lifetimes, sample.pid, sample.tid, sample.time_ns);
        let times = by_thread.entry(id).or_insert_with(|| none.clone());
        times.cpu.add(sample);
    }
    for cut in selected.off_cpu() {
        if let Some(total) = total.off_cpu.as_mut() {
            total.add(&cut);
        }
        let interval = cut.interval;
        let id = lifetime_of(lifetimes, interval.pid, interval.tid, interval.start_ns);
        let times = by_thread.entry(id).or_insert_with(|| none.clone());
        if let Some(time) = times.off_cpu.as_mut() {
            time.add(&cut);
        }
    }
    (total, by_thread)
}

fn thread_row(thread: &Thread, life: &Life, times: Times, base: u64) -> ThreadRow {
    let alive_ns = life.alive.end.saturating_sub(life.alive.start);
    let off_cpu_share = |ns: fn(&OffCPUTime) -> u64| {
        let time = times.off_cpu.as_ref()?;
        ratio(ns(time), alive_ns)
    };
    ThreadRow {
        pid: thread.pid,
        tid: thread.tid,
        names: life.names.iter().map(|n| n.to_string()).collect(),
        start_ns: thread.start_ns.map(|t| t.saturating_sub(base)),
        end_ns: thread.end_ns.map(|t| t.saturating_sub(base)),
        alive_ns,
        on_cpu_share: ratio(times.cpu.cpu_ns, alive_ns),
        runnable_share: off_cpu_share(|time| time.runnable_ns),
        blocked_share: off_cpu_share(|time| time.blocked_ns),
        unknown_state_share: off_cpu_share(|time| time.unknown_state_ns),
        cpu: times.cpu,
        off_cpu: times.off_cpu,
    }
}

/// What the recording leaves an overview unable to say.
fn coverage(recording: &Recording, memory: &Result<Memory, NoMemory>) -> Coverage {
    let manifest = &recording.manifest;
    let mut coverage = Coverage::of(recording);
    if !manifest.recorded(Signal::OffCPUTime) {
        coverage.unknown.push(
            "why threads were off CPU (blocked, sleeping or waiting to run): context switches \
             were not recorded"
                .into(),
        );
    }
    coverage.unknown.push(
        match memory {
            Ok(_) if manifest.recorded(Signal::PageFaults) => {
                "which code holds the memory: page faults show the code that first touched it, \
                 but no allocations were recorded"
            }
            Ok(_) => "which code uses the memory: no allocations or page faults were recorded",
            Err(NoMemory::NotRead) => "memory use: it was not read",
            Err(NoMemory::Filtered) => {
                "memory use: it is read per process, so a filter by thread, mode, stack or syscall \
             leaves it out"
            }
        }
        .into(),
    );
    for stream in &manifest.streams {
        let Some(sampling) = stream.collector.sampling().filter(|s| s.frequency_hz > 0) else {
            continue;
        };
        coverage.unknown.push(format!(
            "CPU time per thread more precise than one sample period ({:.1} ms at {} Hz in \
             stream {})",
            1e3 / sampling.frequency_hz as f64,
            sampling.frequency_hz,
            stream.id
        ));
    }
    coverage
}

/// Why an overview has no memory.
enum NoMemory {
    NotRead,
    /// Memory is read per process, so only filters by process and time
    /// apply to it.
    Filtered,
}

/// The memory of each process lifetime, from the readings that passed.
fn memory(
    recording: &Recording,
    selected: &Selection,
    lifetimes: &Lifetimes,
    names: &ThreadNames,
    base: u64,
    top: usize,
) -> Result<Memory, NoMemory> {
    let streams = recording.manifest.streams.iter();
    let interval_ns = streams
        .filter(|s| s.signals.contains(&Signal::ResidentMemory))
        .find_map(|s| match s.collector {
            Collector::Procfs { interval_ns } | Collector::TaskInfo { interval_ns } => {
                Some(interval_ns)
            }
            _ => None,
        })
        .ok_or(NoMemory::NotRead)?;
    let process = |pid: u32, time_ns: u64| ProcessKey {
        pid,
        main: main_at(lifetimes, pid, Some(time_ns)),
    };
    let mut lives: HashMap<ProcessKey, Vec<&MemoryReading>> = HashMap::new();
    for reading in selected.memory().ok_or(NoMemory::Filtered)? {
        let process = process(reading.pid, reading.time_ns);
        lives.entry(process).or_default().push(reading);
    }
    // The last reading by kind of region of each process lifetime.
    let mut regions: HashMap<ProcessKey, RegionsUsage> = HashMap::new();
    for reading in selected.region_memory().ok_or(NoMemory::Filtered)? {
        let process = process(reading.pid, reading.time_ns);
        let time_ns = reading.time_ns.saturating_sub(base);
        let usage = regions.entry(process).or_insert(RegionsUsage {
            time_ns,
            kinds: Vec::new(),
        });
        if usage.time_ns != time_ns {
            *usage = RegionsUsage {
                time_ns,
                kinds: Vec::new(),
            };
        }
        usage.kinds.push(KindUsage {
            kind: reading.kind,
            name: reading.name.clone(),
            rss_bytes: reading.rss_bytes,
            swap_bytes: reading.swap_bytes,
        });
    }
    for usage in regions.values_mut() {
        usage.kinds.sort_by(|a, b| {
            b.rss_bytes
                .cmp(&a.rss_bytes)
                .then(a.kind.cmp(&b.kind))
                .then_with(|| a.name.cmp(&b.name))
        });
    }
    let usage = |reading: &MemoryReading| MemoryUsage {
        time_ns: reading.time_ns.saturating_sub(base),
        rss_bytes: reading.rss_bytes(),
        rss_anon_bytes: reading.rss_anon_bytes,
        rss_file_bytes: reading.rss_file_bytes,
        rss_shmem_bytes: reading.rss_shmem_bytes,
        swap_bytes: reading.swap_bytes,
        peak_rss_bytes: reading.peak_rss_bytes,
        footprint_bytes: reading.footprint_bytes,
    };
    let mut processes: Vec<MemoryRow> = lives
        .into_iter()
        .map(|(process, readings)| {
            // In time order, as the recording keeps them.
            let (first, last) = (readings[0], readings[readings.len() - 1]);
            let max = readings
                .iter()
                .copied()
                .rev()
                .max_by_key(|r| r.rss_bytes())
                .unwrap_or(last);
            let ProcessKey { pid, main } = process;
            MemoryRow {
                pid,
                name: main
                    .and_then(|main| {
                        let thread = &lifetimes.threads[main];
                        names.at_since(pid, thread.tid, thread.start_ns, last.time_ns)
                    })
                    .map(str::to_owned),
                readings: readings.len() as u64,
                first: usage(first),
                last: usage(last),
                max: usage(max),
                regions: regions.remove(&process),
            }
        })
        .collect();
    processes.sort_by(|a, b| {
        b.last
            .rss_bytes
            .cmp(&a.last.rss_bytes)
            .then((a.pid, a.first.time_ns).cmp(&(b.pid, b.first.time_ns)))
    });
    let processes_omitted = processes.len().saturating_sub(top);
    processes.truncate(top);
    Ok(Memory {
        interval_ns,
        processes,
        processes_omitted,
    })
}

impl OffCPUTime {
    fn add(&mut self, cut: &Cut) {
        self.intervals += 1;
        match cut.interval.state {
            ThreadState::Runnable => self.runnable_ns += cut.ns(),
            ThreadState::Blocked => {
                // Without a wakeup, it counts as blocked to its end.
                let woken = cut.woken_ns().unwrap_or(cut.end_ns);
                self.blocked_ns += woken - cut.start_ns;
                self.runnable_ns += cut.end_ns - woken;
                if let Some(ns) = self.wakeup_latency_ns.as_mut() {
                    *ns += cut.end_ns - woken;
                }
            }
            ThreadState::Unknown => self.unknown_state_ns += cut.ns(),
        }
    }

    fn merge(&mut self, other: &OffCPUTime) {
        self.intervals += other.intervals;
        self.runnable_ns += other.runnable_ns;
        if let (Some(ns), Some(other)) = (self.wakeup_latency_ns.as_mut(), other.wakeup_latency_ns)
        {
            *ns += other;
        }
        self.blocked_ns += other.blocked_ns;
        self.unknown_state_ns += other.unknown_state_ns;
    }
}

impl CPUTime {
    fn new(kernel_sampled: bool) -> Self {
        Self {
            samples: 0,
            cpu_ns: 0,
            user_cpu_ns: 0,
            kernel_cpu_ns: kernel_sampled.then_some(0),
            unknown_mode_cpu_ns: 0,
        }
    }

    fn add(&mut self, sample: &Sample) {
        self.samples += 1;
        self.cpu_ns += sample.cpu_ns;
        match sample.mode {
            Mode::User => self.user_cpu_ns += sample.cpu_ns,
            Mode::Kernel => *self.kernel_cpu_ns.get_or_insert(0) += sample.cpu_ns,
            Mode::Unknown => self.unknown_mode_cpu_ns += sample.cpu_ns,
        }
    }

    fn merge(&mut self, other: &CPUTime) {
        self.samples += other.samples;
        self.cpu_ns += other.cpu_ns;
        self.user_cpu_ns += other.user_cpu_ns;
        if let Some(kernel) = other.kernel_cpu_ns {
            *self.kernel_cpu_ns.get_or_insert(0) += kernel;
        }
        self.unknown_mode_cpu_ns += other.unknown_mode_cpu_ns;
    }
}

/// The recording's thread lifetimes, and one for each id that only appears
/// in samples or off-CPU intervals.
fn threads_seen(recording: &Recording) -> Vec<Thread> {
    let mut threads = recording.threads.clone();
    let mut known: HashSet<(u32, u32)> = threads.iter().map(|t| (t.pid, t.tid)).collect();
    let seen = recording
        .samples
        .iter()
        .map(|s| (s.pid, s.tid))
        .chain(recording.off_cpu.iter().map(|i| (i.pid, i.tid)));
    for (pid, tid) in seen {
        if known.insert((pid, tid)) {
            threads.push(Thread {
                pid,
                tid,
                parent_pid: None,
                parent_tid: None,
                start_ns: None,
                end_ns: None,
                // Of a thread the recording has no row for, only Linux
                // tells, by its id.
                main: pid == tid,
            });
        }
    }
    threads
}

/// The lifetime of a thread id a sample at `time_ns` counts for: the last
/// that started by then, whether or not it had ended, and the first for a
/// sample from before every one, so that each sample counts for a thread.
fn lifetime_of(lifetimes: &Lifetimes, pid: u32, tid: u32, time_ns: u64) -> usize {
    let rows = lifetimes.of(pid, tid);
    let started = lifetimes.started(rows, Some(time_ns));
    *rows
        .get(started.saturating_sub(1))
        .expect("every thread id seen has a lifetime")
}

/// The lifetime of the main thread of the process that had `pid` at `time`,
/// where `None` is before the recording: the last that started by then.
fn main_at(lifetimes: &Lifetimes, pid: u32, time: Option<u64>) -> Option<usize> {
    let rows = lifetimes.mains(pid);
    lifetimes
        .started(rows, time)
        .checked_sub(1)
        .map(|i| rows[i])
}

impl Window {
    fn of(filter: &Filter, duration: u64) -> Self {
        let from = filter.from_ns.unwrap_or(0).min(duration);
        Self {
            start_ns: from,
            end_ns: filter.to_ns.unwrap_or(duration).clamp(from, duration),
        }
    }
}

/// The window in absolute times, for comparing with the tables.
struct Bounds {
    /// What the times of a result are offsets from: the recording's start.
    base: u64,
    from: u64,
    /// Where the time alive ends.
    to: u64,
    /// Where presence ends, exclusive.
    limit: u64,
}

impl Bounds {
    /// Presence in the window is half-open up to `limit`, like the time
    /// filter, but without one the window keeps the end of the capture.
    fn of(base: u64, filter: &Filter, window: &Window, duration: u64) -> Self {
        let end_limit = duration.saturating_add(1);
        Self {
            base,
            from: base.saturating_add(filter.from_ns.unwrap_or(0)),
            to: base.saturating_add(window.end_ns),
            limit: base.saturating_add(filter.to_ns.unwrap_or(end_limit).min(end_limit)),
        }
    }

    /// When the thread was in the window. It counts as alive at the moment
    /// it exits.
    fn presence(&self, thread: &Thread) -> Range<u64> {
        let from = thread
            .start_ns
            .map_or(self.from, |start| start.max(self.from));
        let to = thread
            .end_ns
            .map_or(self.limit, |end| end.saturating_add(1).min(self.limit));
        from..to
    }

    /// The part of a lifetime inside the window, empty when the start comes
    /// after the end.
    fn clip(&self, thread: &Thread) -> Range<u64> {
        let from = thread
            .start_ns
            .map_or(self.from, |start| start.max(self.from));
        from..thread.end_ns.map_or(self.to, |end| end.min(self.to))
    }
}

/// What the window holds of one thread lifetime.
struct Life<'a> {
    /// The names it had while in the window.
    names: Vec<&'a str>,
    present: bool,
    /// Absolute times it was alive in the window.
    alive: Range<u64>,
    process: ProcessKey,
}

/// One process lifetime: a pid, and the lifetime of the main thread it had
/// then, if seen.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ProcessKey {
    pid: u32,
    main: Option<usize>,
}

/// One row per process lifetime that has a thread row.
fn processes(
    lifetimes: &Lifetimes,
    lives: &[Life],
    by_thread: &HashMap<usize, Times>,
    none: &Times,
    base: u64,
) -> Vec<ProcessRow> {
    let mut members: HashMap<ProcessKey, Vec<usize>> = HashMap::new();
    for (id, life) in lives.iter().enumerate() {
        if life.present || by_thread.contains_key(&id) {
            members.entry(life.process).or_default().push(id);
        }
    }
    let mut times: HashMap<ProcessKey, Times> = HashMap::new();
    for (&id, of_thread) in by_thread {
        let of_process = times
            .entry(lives[id].process)
            .or_insert_with(|| none.clone());
        of_process.cpu.merge(&of_thread.cpu);
        if let (Some(total), Some(time)) = (of_process.off_cpu.as_mut(), &of_thread.off_cpu) {
            total.merge(time);
        }
    }
    times
        .into_iter()
        .map(|(process, Times { cpu, off_cpu })| {
            let ProcessKey { pid, main } = process;
            let ids = &members[&process];
            let alive: Vec<_> = ids
                .iter()
                .map(|&id| &lives[id].alive)
                .filter(|range| !range.is_empty())
                .collect();
            let first = alive.iter().map(|range| range.start).min().unwrap_or(0);
            let last = alive.iter().map(|range| range.end).max().unwrap_or(0);
            let alive_ns = last.saturating_sub(first);
            let starts = ids.iter().map(|&id| lifetimes.threads[id].start_ns);
            let ends = ids.iter().map(|&id| lifetimes.threads[id].end_ns);
            let last_name = |id: usize| lives[id].names.last().map(|n| n.to_string());
            let name = main.and_then(last_name).or_else(|| {
                let first = ids
                    .iter()
                    .copied()
                    .min_by_key(|&id| lives[id].alive.start)?;
                last_name(first)
            });
            ProcessRow {
                pid,
                name,
                start_ns: starts
                    .collect::<Option<Vec<u64>>>()
                    .and_then(|s| s.into_iter().min())
                    .map(|t| t.saturating_sub(base)),
                end_ns: ends
                    .collect::<Option<Vec<u64>>>()
                    .and_then(|e| e.into_iter().max())
                    .map(|t| t.saturating_sub(base)),
                threads: ids.len(),
                alive_ns,
                cpu_utilization: ratio(cpu.cpu_ns, alive_ns),
                cpu,
                off_cpu,
            }
        })
        .collect()
}
