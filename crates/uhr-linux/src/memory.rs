//! Reads how much memory the target's processes have from `/proc`, at
//! intervals while the capture runs.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::time::ClockId;

use uhr_core::error::with_causes;
use uhr_core::recording::{
    Collector, MemoryReading, MissingSignal, Recording, RegionKind, RegionMemory, Signal, Stream,
    StreamCoverage,
};

use crate::clock::{self, monotonic_ns};
use crate::outcome::Outcome;
use crate::procfs;

/// Often enough to show how memory grows, and cheap: the kernel keeps the
/// counts read, so reading them walks no page tables.
pub(crate) const INTERVAL: Duration = Duration::from_millis(100);

/// The most of its time uhr spends reading each process's `smaps`, which
/// walks its page tables, and so costs by how much memory it has: after a
/// read that took this much, uhr waits at least this many times as long.
const SMAPS_BACKOFF: u64 = 100;

/// The most pids probed for new processes at one reading. Past that,
/// listing `/proc` costs less.
const MAX_PROBES: u32 = 128;

/// The tunable that has glibc 2.39 and later name the memory it maps: what
/// malloc maps, threads' stacks and what its loader allocates.
const DECORATE_MAPS: &str = "glibc.mem.decorate_maps";

const LOADAVG: &str = "/proc/loadavg";
const PID_MAX: &str = "/proc/sys/kernel/pid_max";

/// What to set `GLIBC_TUNABLES`, read with `get`, to in a target's
/// environment, so that glibc names the memory it maps, which `smaps` then
/// says. `None` if it says whether to already.
pub(crate) fn glibc_names(
    get: impl Fn(&str) -> Option<OsString>,
) -> Option<(&'static str, OsString)> {
    let mut tunables = get("GLIBC_TUNABLES").unwrap_or_default();
    let set = tunables
        .to_string_lossy()
        .split(':')
        .any(|tunable| tunable.split('=').next() == Some(DECORATE_MAPS));
    if set {
        return None;
    }
    if !tunables.is_empty() {
        tunables.push(":");
    }
    tunables.push(format!("{DECORATE_MAPS}=1"));
    Some(("GLIBC_TUNABLES", tunables))
}

/// Why the target's memory could not be read.
#[derive(Debug, thiserror::Error)]
#[error("reading {path}")]
pub(crate) struct Error {
    path: String,
    source: io::Error,
}

/// What the reader found.
pub(crate) struct Read {
    pub(crate) readings: Vec<MemoryReading>,
    /// Sorted by time.
    pub(crate) region_memory: Vec<RegionMemory>,
    /// Sorted by time.
    pub(crate) naming: Vec<Naming>,
    /// uhr's own CPU time reading `/proc`.
    pub(crate) cpu_ns: u64,
    /// The target's processes that could not be read, by why.
    pub(crate) unreadable: BTreeMap<String, u64>,
    /// The target's processes whose `smaps` could not be read, by why.
    pub(crate) no_regions: BTreeMap<String, u64>,
    /// New processes on the host that could not be checked for being the
    /// target's, by why.
    pub(crate) unchecked: BTreeMap<String, u64>,
}

/// The regions of its memory a process had named when its `smaps` was read,
/// by what changed since the reading before. One for the first reading of
/// each process, and for each later one of a process that had any named
/// then, or at the reading before.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Naming {
    pub(crate) time_ns: u64,
    pub(crate) pid: u32,
    /// Each named since.
    pub(crate) named: Vec<NamedRegion>,
    /// The starts of those no longer named so.
    pub(crate) gone: Vec<u64>,
    /// The start and end of each region with no name where one was named
    /// at the reading before. At the first, of each, as a forked process
    /// can take away names it had from its parent.
    pub(crate) unnamed: Vec<(u64, u64)>,
}

/// A region of its memory that a process gave a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedRegion {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) name: String,
}

/// Reads the memory of a process and the processes it starts, from `begin`
/// until ended.
pub(crate) struct Reader {
    /// Until it begins.
    processes: Option<Processes>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<Read>>,
}

impl Reader {
    /// Follows `pid` and the processes it starts from now on. Fails if
    /// `pid` can't be read.
    pub(crate) fn start(pid: u32) -> Result<Self, Error> {
        let error = |path: &str| {
            let path = path.to_owned();
            move |source| Error { path, source }
        };
        let mut bytes = Vec::new();
        let status = format!("/proc/{pid}/status");
        procfs::read(&status, &mut bytes).map_err(error(&status))?;
        counts(&bytes).map_err(error(&status))?;
        let start = start_of(pid, &mut bytes).map_err(error(&main_thread_stat(pid)))?;
        let processes = Processes {
            tracked: BTreeMap::from([(pid, Tracked::new(start))]),
            region_memory: Vec::new(),
            naming: Vec::new(),
            last_pid: last_pid().map_err(error(LOADAVG))?,
            pid_max: fs::read_to_string(PID_MAX)
                .and_then(|max| max.trim().parse().map_err(io::Error::other))
                .map_err(error(PID_MAX))?,
            started: boot_ticks(),
            retry: Vec::new(),
            relist: false,
            bytes,
            unreadable: BTreeMap::new(),
            no_regions: BTreeMap::new(),
            unchecked: BTreeMap::new(),
        };
        Ok(Self {
            processes: Some(processes),
            stop: None,
            thread: None,
        })
    }

    /// Reads now, and every interval until ended.
    pub(crate) fn begin(&mut self) {
        let Some(mut processes) = self.processes.take() else {
            return;
        };
        let (stop, stopped) = mpsc::channel();
        self.stop = Some(stop);
        self.thread = Some(thread::spawn(move || {
            let mut readings = Vec::new();
            let start = Instant::now();
            let mut ticks = 0;
            loop {
                processes.read(&mut readings);
                // A read that took longer than an interval skips the ticks it
                // covered.
                ticks = ticks.max(start.elapsed().as_nanos() / INTERVAL.as_nanos()) + 1;
                let next = start + INTERVAL * ticks as u32;
                match stopped.recv_timeout(next.saturating_duration_since(Instant::now())) {
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => break,
                }
            }
            // So the last reading is from when the capture ended.
            processes.read(&mut readings);
            Read {
                readings,
                region_memory: processes.region_memory,
                naming: processes.naming,
                cpu_ns: clock::read_ns(ClockId::ThreadCPUTime),
                unreadable: processes.unreadable,
                no_regions: processes.no_regions,
                unchecked: processes.unchecked,
            }
        }));
    }

    /// Takes a last reading and stops.
    pub(crate) fn end(&mut self) {
        self.stop.take();
    }

    pub(crate) fn finish(mut self) -> Read {
        self.end();
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            None => Read {
                readings: Vec::new(),
                region_memory: Vec::new(),
                naming: Vec::new(),
                cpu_ns: 0,
                unreadable: BTreeMap::new(),
                no_regions: BTreeMap::new(),
                unchecked: BTreeMap::new(),
            },
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.end();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Adds what the reader read to `recording` as a stream of its own, or says
/// why there is none. `glibc_names` if uhr had glibc name the memory it
/// maps.
pub(crate) fn add_stream(recording: &mut Recording, read: Outcome<Read, Error>, glibc_names: bool) {
    let read = match read {
        Outcome::NotAsked => return,
        Outcome::Failed(error) => {
            recording.manifest.missing_signals.push(MissingSignal {
                signal: Signal::ResidentMemory,
                reason: with_causes(&error),
            });
            return;
        }
        Outcome::Ran(read) => read,
    };
    let interval_ms = INTERVAL.as_millis();
    let mut known_biases = vec![
        format!(
            "Memory is read every {interval_ms} ms, so what comes and goes between readings is \
             missed, except in the peak each reading has."
        ),
        "A process's resident memory counts the pages it shares with others, as processes \
         forked from one another and those mapping one library do, so summing it over \
         processes counts those pages more than once."
            .to_owned(),
        "The kernel's counts are approximate: it keeps them per CPU, or per thread before Linux \
         6.2, and adds them up lazily."
            .to_owned(),
        format!(
            "uhr finds the processes the target starts at each reading, by their parent, so one \
             that ends within {interval_ms} ms of starting, or whose parent ends first, can be \
             left out, as can one that the kernel takes longer than that to list after giving \
             it its pid."
        ),
    ];
    known_biases.push(format!(
        "How much of each kind of region is resident is read from smaps, which walks a \
         process's page tables, at most every {interval_ms} ms, and after a read that took a \
         while, a hundred times as long later: a large process's is read less often."
    ));
    if glibc_names {
        known_biases.push(
            "uhr set glibc.mem.decorate_maps=1 in the target's GLIBC_TUNABLES, so that glibc \
             2.39 and later name the memory malloc maps and threads' stacks. The kernel merges \
             no memory named apart with its neighbors, so the target can have more regions \
             than it would."
                .to_owned(),
        );
    }
    known_biases.extend(read.unreadable.iter().map(|(reason, processes)| {
        format!("{processes} of the target's processes could not be read: {reason}.")
    }));
    known_biases.extend(read.no_regions.iter().map(|(reason, processes)| {
        format!(
            "{processes} of the target's processes had smaps uhr could not read, so for them how \
             much of each kind of region is resident is missing from then on: {reason}."
        )
    }));
    known_biases.extend(read.unchecked.iter().map(|(reason, processes)| {
        format!(
            "{processes} processes started on the host could not be checked for being the \
             target's, so any that were are left out: {reason}."
        )
    }));
    known_biases.push(
        "The overhead is uhr's own CPU time reading /proc, which the kernel spends on the \
         target's memory counts but not in the target."
            .to_owned(),
    );
    let manifest = &mut recording.manifest;
    manifest.streams.push(Stream {
        id: "procfs".into(),
        collector: Collector::Procfs {
            interval_ns: INTERVAL.as_nanos() as u64,
        },
        signals: vec![Signal::ResidentMemory, Signal::RegionMemory],
        missing_signals: Vec::new(),
        coverage: StreamCoverage {
            lost_events: 0,
            stacks: None,
            overhead_ns: Some(read.cpu_ns),
            known_biases,
        },
    });
    recording.memory = read.readings;
    recording.region_memory = read.region_memory;
}

struct Processes {
    /// By pid. A process's pid and start tell it from a later process given
    /// its pid, and it holds nothing open, so the processes on the host
    /// can't use up uhr's files.
    tracked: BTreeMap<u32, Tracked>,
    region_memory: Vec<RegionMemory>,
    naming: Vec<Naming>,
    /// The pid the kernel last gave out when new processes were looked for.
    last_pid: u32,
    /// Pids are below it.
    pid_max: u32,
    /// When the target was first followed, in clock ticks since boot.
    started: u64,
    /// Pids given out that had no process in `/proc` when probed, which a
    /// process can still be getting as it forks. Each is probed once more.
    retry: Vec<u32>,
    /// Whether to list `/proc` again, as a listing misses those processes
    /// too, and can't tell which they are.
    relist: bool,
    /// For the files read, so each read needs no new buffer.
    bytes: Vec<u8>,
    unreadable: BTreeMap<String, u64>,
    no_regions: BTreeMap<String, u64>,
    unchecked: BTreeMap<String, u64>,
}

impl Processes {
    fn read(&mut self, readings: &mut Vec<MemoryReading>) {
        if let Ok(last) = last_pid() {
            self.find_new(last);
        }
        for (pid, mut tracked) in std::mem::take(&mut self.tracked) {
            match self.counts_of(pid, tracked.start) {
                Ok(counts) => {
                    if let Some((counts, dir)) = counts {
                        let now = monotonic_ns();
                        readings.push(counts.at(now, pid));
                        self.read_regions(pid, &mut tracked, &dir, now);
                    }
                    self.tracked.insert(pid, tracked);
                }
                Err(error) if gone(&error) => {}
                Err(error) => *self.unreadable.entry(error.to_string()).or_default() += 1,
            }
        }
    }

    /// Reads how much of each kind of region of the process `pid` is
    /// resident, at `now`, from the `smaps` in its directory `dir`, if due.
    fn read_regions(&mut self, pid: u32, tracked: &mut Tracked, dir: &Path, now: u64) {
        if now < tracked.smaps_due_ns {
            return;
        }
        match self.read_smaps(pid, dir, now, &mut tracked.names) {
            Ok(due) => tracked.smaps_due_ns = due,
            // It, or the thread whose directory it was, ended since: the
            // next reading drops it or reads another thread's.
            Err(error) if gone(&error) => {}
            // As for a process that can't be dumped, which only root may
            // read: trying again each interval would cost and fail the same.
            Err(error) => {
                *self.no_regions.entry(error.to_string()).or_default() += 1;
                tracked.smaps_due_ns = u64::MAX;
            }
        }
    }

    /// Reads the `smaps` in `dir`, of the process `pid`, at `now`, and
    /// returns when to read it next. `names` holds the regions it had named
    /// at the reading before, by start, if there was one, and then those it
    /// has named now.
    fn read_smaps(
        &mut self,
        pid: u32,
        dir: &Path,
        now: u64,
        names: &mut Option<Names>,
    ) -> io::Result<u64> {
        let interval = INTERVAL.as_nanos() as u64;
        procfs::read(dir.join("smaps"), &mut self.bytes)?;
        let first = names.is_none();
        let before = names.take().unwrap_or_default();
        let had_name = |start, end| {
            let last = before.range(..end).next_back();
            last.is_some_and(|(_, &(to, _))| to > start)
        };
        let mut kinds: BTreeMap<(RegionKind, Option<String>), (u64, u64)> = BTreeMap::new();
        let mut named = Names::new();
        let mut unnamed = Vec::new();
        for region in procfs::smaps(&self.bytes) {
            let line = &region.line;
            let path = line.path.as_deref();
            let kind = procfs::region_kind(&line.permissions, path);
            let name = procfs::memory_name(path);
            if let Some(name) = &name {
                named.insert(line.start, (line.end, name.clone()));
            } else if path.is_none() && (first || had_name(line.start, line.end)) {
                unnamed.push((line.start, line.end));
            }
            let (rss, swap) = kinds.entry((kind, name)).or_default();
            *rss += region.rss;
            *swap += region.swap;
        }
        let gone: Vec<u64> = before
            .iter()
            .filter(|&(start, was)| named.get(start) != Some(was))
            .map(|(&start, _)| start)
            .collect();
        // Memory named at the reading before and none now is in `gone`.
        if first || !named.is_empty() || !gone.is_empty() {
            self.naming.push(Naming {
                time_ns: now,
                pid,
                named: named
                    .iter()
                    .filter(|&(start, is)| before.get(start) != Some(is))
                    .map(|(&start, (end, name))| NamedRegion {
                        start,
                        end: *end,
                        name: name.clone(),
                    })
                    .collect(),
                gone,
                unnamed,
            });
        }
        *names = Some(named);
        self.region_memory.extend(
            kinds
                .into_iter()
                .filter(|&(_, (rss, swap))| rss > 0 || swap > 0)
                .map(|((kind, name), (rss_bytes, swap_bytes))| RegionMemory {
                    time_ns: now,
                    pid,
                    kind,
                    name,
                    rss_bytes,
                    swap_bytes,
                }),
        );
        let took = monotonic_ns().saturating_sub(now);
        Ok(now + interval.max(took * SMAPS_BACKOFF))
    }

    /// The counts of the process with the pid `pid` that started at
    /// `start`, and the directory in `/proc` they were read from. `None`
    /// while it has no memory of its own: a zombie, until it is reaped.
    /// Fails as gone once the pid is another process's.
    fn counts_of(&mut self, pid: u32, start: u64) -> io::Result<Option<(Counts, PathBuf)>> {
        let dir = PathBuf::from(format!("/proc/{pid}"));
        procfs::read(dir.join("status"), &mut self.bytes)?;
        let mut found = counts(&self.bytes)?.map(|counts| (counts, dir));
        if found.is_none() {
            found = self.thread_counts(pid);
        }
        // Read after the counts, the start says they were of this process,
        // not of a later one given its pid.
        if start_of(pid, &mut self.bytes)? != start {
            return Err(Errno::SRCH.into());
        }
        Ok(found)
    }

    /// The counts of a process whose main thread has exited, from one of its
    /// threads that still runs, which share them, and that thread's
    /// directory: the process's own describes the main thread. `None` if
    /// none runs.
    fn thread_counts(&mut self, pid: u32) -> Option<(Counts, PathBuf)> {
        for task in fs::read_dir(format!("/proc/{pid}/task")).ok()? {
            let dir = task.ok()?.path();
            if procfs::read(dir.join("status"), &mut self.bytes).is_ok()
                && let Ok(Some(counts)) = counts(&self.bytes)
            {
                return Some((counts, dir));
            }
        }
        None
    }

    /// Tracks the processes started since it last looked whose parent is
    /// tracked, now that `last` is the pid the kernel gave out last. It
    /// gives out pids in turn, so they are among those given out since:
    /// probing those costs by the processes and threads the host started,
    /// where listing `/proc` costs by those it runs, and reading the
    /// children of each of the target's threads costs by its threads, which
    /// can be thousands.
    fn find_new(&mut self, last: u32) {
        let given = given_since(self.last_pid, last, self.pid_max);
        self.last_pid = last;
        let retry = std::mem::take(&mut self.retry);
        // With each pid, whether to probe it again if it has no process yet.
        let candidates: Vec<(u32, bool)> = match &given {
            Some(given) if !self.relist => given
                .iter()
                .map(|&pid| (pid, true))
                .chain(retry.into_iter().map(|pid| (pid, false)))
                .collect(),
            _ => {
                let Ok(listed) = list() else {
                    self.relist = true;
                    return;
                };
                if let Some(given) = &given {
                    self.retry = given
                        .iter()
                        .filter(|pid| !listed.contains(pid))
                        .copied()
                        .collect();
                }
                listed.into_iter().map(|pid| (pid, false)).collect()
            }
        };
        self.relist = given.is_none();
        let mut new = Vec::new();
        for (pid, again) in candidates {
            match procfs::read(main_thread_stat(pid), &mut self.bytes) {
                Ok(()) => {}
                Err(error) if gone(&error) => {
                    if again {
                        self.retry.push(pid);
                    }
                    continue;
                }
                Err(error) => {
                    *self.unchecked.entry(error.to_string()).or_default() += 1;
                    continue;
                }
            }
            let Some(stat) = procfs::stat(&self.bytes) else {
                continue;
            };
            // Pids still in use are skipped as they are given out, so once
            // they wrap around, those given since can be of processes from
            // before the target was followed, as a listing has. perf and
            // uhr's eBPF programs don't follow those either.
            let tracked = self.tracked.get(&pid).map(|t| t.start) == Some(stat.start_ticks);
            if !tracked && stat.start_ticks >= self.started {
                new.push((pid, stat));
            }
        }
        // A new process's parent can be new too.
        loop {
            let (adopted, rest): (Vec<_>, Vec<_>) = new
                .into_iter()
                .partition(|(_, stat)| self.tracked.contains_key(&stat.parent));
            new = rest;
            if adopted.is_empty() {
                break;
            }
            for (pid, stat) in adopted {
                // A probed pid can be a thread's, whose parent is its
                // process's.
                let process = procfs::read(format!("/proc/{pid}/status"), &mut self.bytes).is_ok()
                    && procfs::status_field(&self.bytes, "Tgid").and_then(|t| t.parse().ok())
                        == Some(pid);
                if process {
                    // In place of a process reaped since that had its pid.
                    self.tracked.insert(pid, Tracked::new(stat.start_ticks));
                }
            }
        }
    }
}

/// The pids the kernel gave out after `since`, up to `last`, if there are
/// no more than `MAX_PROBES`. It gives them in turn, below `pid_max`, and
/// then from the low ones again.
fn given_since(since: u32, last: u32, pid_max: u32) -> Option<Vec<u32>> {
    let wrapped = last < since;
    let count = match wrapped {
        false => last - since,
        true => pid_max.saturating_sub(since + 1) + last,
    };
    if count > MAX_PROBES {
        return None;
    }
    Some(match wrapped {
        false => (since + 1..=last).collect(),
        true => (since + 1..pid_max).chain(1..=last).collect(),
    })
}

/// The pid the kernel gave out last, from `/proc/loadavg`.
fn last_pid() -> io::Result<u32> {
    let loadavg = fs::read_to_string(LOADAVG)?;
    loadavg
        .split_ascii_whitespace()
        .last()
        .and_then(|pid| pid.parse().ok())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "unreadable /proc/loadavg"))
}

/// Now, in the clock ticks since boot that `/proc/<pid>/stat` gives start
/// times in.
fn boot_ticks() -> u64 {
    let ns = clock::read_ns(ClockId::Boottime);
    ns / (1_000_000_000 / rustix::param::clock_ticks_per_second())
}

/// When the process with the pid `pid` started, in clock ticks since boot.
fn start_of(pid: u32, bytes: &mut Vec<u8>) -> io::Result<u64> {
    procfs::read(main_thread_stat(pid), bytes)?;
    procfs::stat(bytes)
        .map(|stat| stat.start_ticks)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "unreadable /proc/<pid>/stat"))
}

/// The `stat` of the thread with the id `tid` alone, which costs the same
/// whatever its process's threads, where the process's own sums over them.
/// A main thread's start is its process's, which an exec from another
/// thread keeps.
fn main_thread_stat(tid: u32) -> String {
    format!("/proc/{tid}/task/{tid}/stat")
}

/// What uhr knows of a process it follows.
struct Tracked {
    /// When it started, in clock ticks since boot.
    start: u64,
    /// When its `smaps` is next to be read.
    smaps_due_ns: u64,
    /// The regions it had named when its `smaps` was last read, if it was.
    names: Option<Names>,
}

impl Tracked {
    fn new(start: u64) -> Self {
        Self {
            start,
            smaps_due_ns: 0,
            names: None,
        }
    }
}

/// The end and name of each region a process named, by start.
type Names = BTreeMap<u64, (u64, String)>;

/// Counts of a process's memory, in bytes.
#[derive(Debug, PartialEq, Eq)]
struct Counts {
    rss_anon: u64,
    rss_file: u64,
    rss_shmem: u64,
    swap: u64,
    peak_rss: u64,
}

impl Counts {
    fn at(&self, time_ns: u64, pid: u32) -> MemoryReading {
        MemoryReading {
            time_ns,
            pid,
            rss_anon_bytes: self.rss_anon,
            rss_file_bytes: self.rss_file,
            rss_shmem_bytes: self.rss_shmem,
            swap_bytes: self.swap,
            peak_rss_bytes: self.peak_rss,
            footprint_bytes: None,
        }
    }
}

/// The counts in a process's `/proc/<pid>/status`. `None` for a process
/// without memory of its own: a zombie, a kernel thread, or one whose main
/// thread has exited, which its file describes.
fn counts(status: &[u8]) -> io::Result<Option<Counts>> {
    let field = |name| {
        let kb = procfs::status_field(status, name)?.strip_suffix(" kB")?;
        kb.trim().parse::<u64>().ok()
    };
    if field("VmRSS").is_none() {
        return Ok(None);
    }
    let fields = ["RssAnon", "RssFile", "RssShmem", "VmSwap", "VmHWM"].map(field);
    let [
        Some(rss_anon),
        Some(rss_file),
        Some(rss_shmem),
        Some(swap),
        Some(peak_rss),
    ] = fields
    else {
        // The kernel has listed them all since Linux 4.5.
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "it lists no RssAnon, RssFile, RssShmem, VmSwap or VmHWM, as kernels before 4.5 don't",
        ));
    };
    Ok(Some(Counts {
        rss_anon: rss_anon * 1024,
        rss_file: rss_file * 1024,
        rss_shmem: rss_shmem * 1024,
        swap: swap * 1024,
        peak_rss: peak_rss * 1024,
    }))
}

/// The processes in `/proc`, by pid.
fn list() -> io::Result<HashSet<u32>> {
    let mut pids = HashSet::new();
    for entry in fs::read_dir("/proc")? {
        if let Some(pid) = entry?.file_name().to_str().and_then(|n| n.parse().ok()) {
            pids.insert(pid);
        }
    }
    Ok(pids)
}

/// Whether a read failed because the process or thread has exited, or has
/// no entry in `/proc` yet.
fn gone(error: &io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(Errno::NOENT | Errno::SRCH)
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::process::{Child, Command};

    use super::*;

    const STATUS: &[u8] = b"Name:\tzz\xc3\xa9\xc3\nState:\tS (sleeping)\nVmPeak:\t  10000 kB\nVmHWM:\t    5120 kB\nVmRSS:\t    4096 kB\nRssAnon:\t    3072 kB\nRssFile:\t    1000 kB\nRssShmem:\t      24 kB\nVmSwap:\t       8 kB\nThreads:\t1\n";

    #[test]
    fn reads_the_counts_in_bytes_whatever_the_name() {
        assert_eq!(
            counts(STATUS).unwrap(),
            Some(Counts {
                rss_anon: 3072 * 1024,
                rss_file: 1000 * 1024,
                rss_shmem: 24 * 1024,
                swap: 8 * 1024,
                peak_rss: 5120 * 1024,
            })
        );
    }

    #[test]
    fn a_process_without_memory_has_no_counts() {
        let zombie = b"Name:\tapp\nState:\tZ (zombie)\nThreads:\t1\n";
        assert_eq!(counts(zombie).unwrap(), None);
    }

    #[test]
    fn needs_the_counts_split_by_kind() {
        let old = b"Name:\tapp\nVmHWM:\t5120 kB\nVmRSS:\t4096 kB\nVmSwap:\t0 kB\n";
        assert!(counts(old).is_err());
    }

    #[test]
    fn has_glibc_name_its_memory_unless_told_whether_to() {
        let set = |tunables: Option<&str>| {
            glibc_names(|name| {
                assert_eq!(name, "GLIBC_TUNABLES");
                tunables.map(OsString::from)
            })
            .map(|(_, value)| value.into_string().unwrap())
        };
        assert_eq!(set(None).as_deref(), Some("glibc.mem.decorate_maps=1"));
        assert_eq!(
            set(Some("glibc.malloc.arena_max=2")).as_deref(),
            Some("glibc.malloc.arena_max=2:glibc.mem.decorate_maps=1")
        );
        assert_eq!(set(Some("glibc.mem.decorate_maps=0")), None);
        assert_eq!(set(Some("a=1:glibc.mem.decorate_maps=1")), None);
    }

    #[test]
    fn probes_the_pids_given_since_up_to_a_limit() {
        assert_eq!(given_since(10, 10, 100), Some(vec![]));
        assert_eq!(given_since(10, 13, 100), Some(vec![11, 12, 13]));
        assert_eq!(given_since(97, 2, 100), Some(vec![98, 99, 1, 2]));
        assert_eq!(given_since(10, 10 + MAX_PROBES + 1, 1000), None);
    }

    fn sleep() -> Child {
        Command::new("sleep").arg("10").spawn().unwrap()
    }

    fn end(mut child: Child) {
        child.kill().unwrap();
        child.wait().unwrap();
    }

    fn this_process() -> (Reader, u32) {
        let reader = Reader::start(std::process::id()).unwrap();
        let pid_max = reader.processes.as_ref().unwrap().pid_max;
        (reader, pid_max)
    }

    #[test]
    fn reads_this_process_and_the_ones_it_starts_from_the_start() {
        let before = sleep();
        let mut reader = Reader::start(std::process::id()).unwrap();
        let after = sleep();
        reader.begin();
        thread::sleep(INTERVAL * 2);
        let read = reader.finish();
        let (before_pid, after_pid) = (before.id(), after.id());
        end(before);
        end(after);
        let pids: BTreeSet<u32> = read.readings.iter().map(|r| r.pid).collect();
        assert!(pids.contains(&std::process::id()), "{pids:?}");
        assert!(pids.contains(&after_pid), "{pids:?}");
        assert!(!pids.contains(&before_pid), "{pids:?}");
        assert!(
            read.readings
                .windows(2)
                .all(|w| w[0].time_ns <= w[1].time_ns)
        );
        assert!(read.readings.iter().all(|r| r.rss_bytes() > 0));
    }

    #[test]
    fn leaves_out_a_process_from_before_it_followed_the_target() {
        let (mut reader, _) = this_process();
        let child = sleep();
        let processes = reader.processes.as_mut().unwrap();
        // As if the child had started before, and its pid been given out
        // again since, as once pids wrap around.
        processes.started = u64::MAX;
        processes.find_new(last_pid().unwrap());
        let followed = processes.tracked.contains_key(&child.id());
        end(child);
        assert!(!followed);
    }

    #[test]
    fn a_new_process_can_take_the_pid_of_one_reaped_since_it_was_read() {
        let (mut reader, _) = this_process();
        let child = sleep();
        let processes = reader.processes.as_mut().unwrap();
        let start = start_of(child.id(), &mut processes.bytes).unwrap();
        // As if a process that started before had had the child's pid.
        processes
            .tracked
            .insert(child.id(), Tracked::new(start - 1));
        processes.find_new(last_pid().unwrap());
        let followed = processes.tracked.get(&child.id()).map(|t| t.start);
        end(child);
        assert_eq!(followed, Some(start));
    }

    #[test]
    fn probes_a_pid_with_no_process_yet_once_more() {
        let (mut reader, pid_max) = this_process();
        let processes = reader.processes.as_mut().unwrap();
        // The highest pid is all but never in use.
        processes.last_pid = pid_max - 2;
        processes.find_new(pid_max - 1);
        assert_eq!(processes.retry, [pid_max - 1]);
        processes.find_new(pid_max - 1);
        assert!(processes.retry.is_empty());

        // A process it found only on probing again.
        let child = sleep();
        processes.retry = vec![child.id()];
        processes.find_new(pid_max - 1);
        let followed = processes.tracked.contains_key(&child.id());
        end(child);
        assert!(followed);
    }

    #[test]
    fn lists_proc_again_after_listing_it() {
        let (mut reader, pid_max) = this_process();
        let processes = reader.processes.as_mut().unwrap();
        processes.last_pid = pid_max - MAX_PROBES - 10;
        processes.find_new(pid_max - 1);
        assert!(processes.relist);
        processes.find_new(pid_max - 1);
        assert!(!processes.relist);
    }

    #[test]
    fn reads_how_much_of_each_kind_of_region_is_resident() {
        let pid = std::process::id();
        let mut reader = Reader::start(pid).unwrap();
        let processes = reader.processes.as_mut().unwrap();
        // Far past the size malloc maps on its own, and touched.
        let mapped = vec![1u8; 64 << 20];
        let now = monotonic_ns();
        let due = processes
            .read_smaps(pid, Path::new(&format!("/proc/{pid}")), now, &mut None)
            .unwrap();
        drop(mapped);
        assert!(due >= now + INTERVAL.as_nanos() as u64);
        let read = &processes.region_memory;
        let anonymous = read
            .iter()
            .find(|r| r.kind == RegionKind::Anonymous)
            .map(|r| r.rss_bytes);
        assert!(anonymous >= Some(64 << 20), "{read:?}");
        assert!(read.iter().any(|r| r.kind == RegionKind::Code), "{read:?}");
        assert!(read.iter().all(|r| (r.pid, r.time_ns) == (pid, now)));
    }

    #[test]
    fn reads_how_much_is_resident_under_each_name_a_process_gave_its_memory() {
        let dir = tempfile::tempdir().unwrap();
        let region = |range: &str, path: &str, kb: u64| {
            format!("{range} rw-p 00000000 00:00 0  {path}\nRss:  {kb} kB\n")
        };
        let smaps = [
            region("1000-2000", "", 4),
            region("3000-4000", "[anon: glibc: pthread stack: 41]", 8),
            region("5000-6000", "[anon: glibc: pthread stack: 42]", 16),
            region("7000-8000", "[anon: glibc: malloc]", 32),
            region("9000-a000", "[heap]", 64),
        ]
        .concat();
        fs::write(dir.path().join("smaps"), smaps).unwrap();
        let mut reader = Reader::start(std::process::id()).unwrap();
        let processes = reader.processes.as_mut().unwrap();
        processes
            .read_smaps(7, dir.path(), 1_000, &mut None)
            .unwrap();
        let read: Vec<_> = processes
            .region_memory
            .iter()
            .map(|r| (r.kind, r.name.as_deref(), r.rss_bytes >> 10))
            .collect();
        assert_eq!(
            read,
            [
                (RegionKind::Heap, None, 64),
                (RegionKind::Anonymous, None, 4),
                (RegionKind::Anonymous, Some("[anon: glibc: malloc]"), 32),
                (
                    RegionKind::Anonymous,
                    Some("[anon: glibc: pthread stack]"),
                    24
                ),
            ]
        );
    }

    #[test]
    fn says_what_a_process_named_of_its_memory_since_the_reading_before() {
        let dir = tempfile::tempdir().unwrap();
        let mut reader = Reader::start(std::process::id()).unwrap();
        let processes = reader.processes.as_mut().unwrap();
        let mut names = None;
        let mut read = |time_ns, regions: &[(&str, &str)]| {
            let smaps: String = regions
                .iter()
                .map(|(range, path)| format!("{range} rw-p 00000000 00:00 0  {path}\n"))
                .collect();
            fs::write(dir.path().join("smaps"), smaps).unwrap();
            processes
                .read_smaps(7, dir.path(), time_ns, &mut names)
                .unwrap();
        };
        read(1, &[("1000-2000", ""), ("3000-4000", "")]);
        read(2, &[("1000-2000", "[anon:a]"), ("3000-4000", "[anon:b]")]);
        read(3, &[("1000-2000", "[anon:a]"), ("3000-4000", "[anon:b]")]);
        // Renamed in part, its name taken from the rest, and the other
        // unmapped.
        read(4, &[("1000-1800", "[anon:c]"), ("1800-2000", "")]);
        read(5, &[("5000-6000", "")]);
        read(6, &[("5000-6000", "")]);
        let naming =
            |time_ns, named: &[(u64, u64, &str)], gone: &[u64], unnamed: &[(u64, u64)]| Naming {
                time_ns,
                pid: 7,
                named: named
                    .iter()
                    .map(|&(start, end, name)| NamedRegion {
                        start,
                        end,
                        name: name.to_owned(),
                    })
                    .collect(),
                gone: gone.to_vec(),
                unnamed: unnamed.to_vec(),
            };
        assert_eq!(
            processes.naming,
            [
                naming(1, &[], &[], &[(0x1000, 0x2000), (0x3000, 0x4000)]),
                naming(
                    2,
                    &[(0x1000, 0x2000, "[anon:a]"), (0x3000, 0x4000, "[anon:b]")],
                    &[],
                    &[]
                ),
                naming(3, &[], &[], &[]),
                naming(
                    4,
                    &[(0x1000, 0x1800, "[anon:c]")],
                    &[0x1000, 0x3000],
                    &[(0x1800, 0x2000)]
                ),
                naming(5, &[], &[0x1000], &[]),
            ]
        );
    }

    #[test]
    fn stops_reading_the_regions_of_a_process_it_can_not_read() {
        let pid = std::process::id();
        let mut reader = Reader::start(pid).unwrap();
        let processes = reader.processes.as_mut().unwrap();
        let mut tracked = Tracked::new(0);
        // A directory with no entry for its smaps, as of a process gone.
        processes.read_regions(pid, &mut tracked, Path::new("/proc/0"), monotonic_ns());
        assert_eq!(tracked.smaps_due_ns, 0);
        // One that can't hold any.
        let file = Path::new("/proc/self/status");
        for _ in 0..2 {
            processes.read_regions(pid, &mut tracked, file, monotonic_ns());
        }
        assert_eq!(tracked.smaps_due_ns, u64::MAX);
        assert_eq!(processes.no_regions.values().sum::<u64>(), 1);
    }
}
