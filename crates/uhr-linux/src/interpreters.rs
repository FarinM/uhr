//! Finds the interpreters of the target's processes while recording, tells
//! uhr's eBPF programs how to walk their frames, and reads the code those
//! frames run while the processes still have it.

use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::ops::Range;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};

use aya::maps::{Array as BpfArray, HashMap as BpfHashMap, MapData, MapError};
use rustix::io::Errno;
use tracing::{debug, warn};
use uhr_core::error::with_causes;
use uhr_core::recording::Mapping;
use uhr_core::runtimes::stacks::{Program, ReadCode, code_addresses};
use uhr_core::runtimes::{
    self, Child, Code, Frames, Interpreter, Memory, Probe, ProbeCommand, Prober, Process, Records,
    Retry, States, Step, Thread,
};
use uhr_ebpf::{
    MAX_FRAME_CHECKS, MAX_NEXT, MAX_PATH, MAX_READS, MAX_WALKED_BYTES, NO_BASE_FRAME, ONE_LIST,
    walk,
};

use crate::clock::monotonic_ns;
use crate::procfs;

/// Why uhr reads the frames of no runtime a program runs. Each is written
/// with its causes, as what the recording says of those programs.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unsupported {
    #[error(transparent)]
    Runtime(#[from] runtimes::Error),
    #[error(
        "uhr reads the frames {runtime} keeps on the native stack from the frame pointers its \
         eBPF programs walk, which they do only on x86-64 and not with --unwind dwarf"
    )]
    NativeFrames { runtime: &'static str },
    #[error("the frames of {runtime} {version} take more steps to walk than uhr's programs take")]
    Steps {
        runtime: &'static str,
        version: String,
    },
    #[error("uhr's eBPF programs could not take its walk: {0}")]
    Walk(MapError),
}

/// What a sample says of its process and interpreter frames.
pub(crate) struct Walked {
    pub(crate) pid: u32,
    /// How many times the process had exec'd, 0 where unknown.
    pub(crate) exec: u32,
    /// How many times it had mapped a file's code.
    pub(crate) mapped: u32,
    pub(crate) time_ns: u64,
    /// Of `uhr_ebpf::walk`.
    pub(crate) status: u32,
    /// Its interpreter frames, a record each, of `record_bytes`.
    pub(crate) records: Vec<u8>,
    pub(crate) record_bytes: usize,
    /// How many of the frames, the last, are of functions that waited.
    pub(crate) awaited: u32,
}

impl Walked {
    fn records(&self) -> Records<'_> {
        Records::new(&self.records, self.record_bytes, self.awaited as usize)
    }
}

/// The interpreters found, and the code their frames ran.
#[derive(Default)]
pub(crate) struct Interpreters {
    /// By program, each with when uhr told its eBPF programs to walk its
    /// frames. Where uhr can't tell how many times a process exec'd, the
    /// programs it ran share an entry, and the latest interpreter found
    /// holds.
    by_program: ByProgram,
    /// By program and address: a runtime frees code and puts other code
    /// at its address.
    code: HashMap<(Program, u64), ReadAt>,
    /// Programs that run a runtime uhr cannot read the frames of, and why.
    pub(crate) unsupported: HashMap<Program, Unsupported>,
}

type ByProgram = HashMap<Program, Vec<(u64, Box<dyn Interpreter>)>>;

/// What uhr read of the code at one address of a program.
#[derive(Default)]
struct ReadAt {
    /// When uhr last read there, on the samples' clock.
    read_ns: u64,
    /// Each code it read there, with the time from which samples ran it,
    /// in order.
    codes: Vec<(u64, ReadCode)>,
}

impl ReadAt {
    /// Keeps `code`, which uhr read there at `now_ns`, as other than the
    /// last. uhr reads a while after the sample, and the runtime put the
    /// code there at some time since uhr last read there.
    fn add(&mut self, code: ReadCode, now_ns: u64) {
        let since = match (&code.code, self.codes.last()) {
            (_, None) => 0,
            // What a sample ran was code when it ran it, so one before
            // code that is gone by now ran what uhr read before.
            (None, Some(_)) => now_ns,
            // Half that time ago is as likely as not: long ago for code
            // not sampled for long, and between this sample and the one
            // before for code that runs.
            (Some(_), Some((last, _))) => self.read_ns.midpoint(now_ns).max(*last),
        };
        self.codes.push((since, code));
    }
}

impl Interpreters {
    /// The interpreter of `program` that walked the frames of a sample of it
    /// at `time_ns`, and if none had yet, the first found.
    pub(crate) fn of(
        &self,
        program: Program,
        time_ns: u64,
    ) -> (Option<&dyn Interpreter>, Option<&dyn Interpreter>) {
        interpreter_of(&self.by_program, program, time_ns)
    }

    /// The code at `address` in `program` that a sample at `time_ns` ran,
    /// `None` where it could not be read.
    pub(crate) fn code(&self, program: Program, address: u64, time_ns: u64) -> Option<&Code> {
        let codes = &self.code.get(&(program, address))?.codes;
        let by_then = codes.partition_point(|(since, _)| *since <= time_ns);
        codes[by_then.checked_sub(1)?].1.code.as_ref()
    }
}

fn interpreter_of(
    by_program: &ByProgram,
    program: Program,
    time_ns: u64,
) -> (Option<&dyn Interpreter>, Option<&dyn Interpreter>) {
    let Some(found) = by_program.get(&program) else {
        return (None, None);
    };
    let index = found.partition_point(|(since, _)| *since <= time_ns);
    let walked = index.checked_sub(1).map(|i| &*found[i].1);
    (walked, found.first().map(|(_, first)| &**first))
}

/// Runs while the programs sample, on a thread of its own, as finding a
/// runtime reads its files.
pub(crate) struct Finder {
    sender: Option<Sender<Walked>>,
    thread: Option<JoinHandle<Interpreters>>,
}

/// uhr's programs' maps of how to walk each process's frames, and of the
/// state each thread runs in.
pub(crate) struct Maps {
    pub(crate) walks: BpfHashMap<MapData, u32, uhr_ebpf::Walk>,
    pub(crate) has_walks: BpfArray<MapData, u32>,
    pub(crate) awaits: BpfHashMap<MapData, u32, uhr_ebpf::Awaits>,
    pub(crate) threads: BpfHashMap<MapData, u32, u64>,
}

impl Finder {
    /// `frame_pointers` if the programs walk user stacks by their frame
    /// pointers, rather than copy them.
    pub(crate) fn start(maps: Maps, frame_pointers: bool) -> Self {
        let (sender, receiver) = mpsc::channel();
        let thread = thread::spawn(move || find(receiver, maps, frame_pointers));
        Self {
            sender: Some(sender),
            thread: Some(thread),
        }
    }

    pub(crate) fn sender(&self) -> Sender<Walked> {
        self.sender.as_ref().expect("sender before finish").clone()
    }

    /// Once every sender is gone.
    pub(crate) fn finish(mut self) -> Interpreters {
        self.sender.take();
        self.thread
            .take()
            .expect("thread before finish")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }
}

impl Drop for Finder {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// How far uhr is with the program a process runs.
enum State {
    Looking(Looking),
    Walking(Walking),
    /// A runtime uhr cannot read.
    Done,
}

/// A program whose runtime is not found yet: looked for again once the
/// process maps more code than it had at the last look, `mapped`, as a
/// runtime's library can be mapped after the exec. And from `next_ns`, a
/// while after each look, for code mapped where the programs don't see it.
struct Looking {
    mapped: Option<u32>,
    next_ns: u64,
    wait_ns: u64,
}

/// A program whose frames uhr's eBPF programs walk, since `since_ns`.
struct Walking {
    since_ns: u64,
    /// When uhr last told the programs where threads' states are.
    threads_ns: Option<u64>,
}

/// The memory of each program whose frames are walked, by pid. Each is a
/// file held open, and a target can start more processes than uhr may hold
/// files, so those of programs that ended are closed.
#[derive(Default)]
struct Memories {
    open: HashMap<u32, FileMemory>,
    /// How many to hold before looking for those to close: twice what the
    /// last look left, so that looking costs little for each one held.
    reclaim_at: usize,
}

/// The fewest memories held before uhr looks for those to close.
const RECLAIM_AT: usize = 64;

impl Memories {
    fn hold(&mut self, pid: u32, memory: FileMemory) {
        if self.open.len() >= self.reclaim_at.max(RECLAIM_AT) {
            self.reclaim();
        }
        self.open.insert(pid, memory);
    }

    /// Closes the memory of each program that ended.
    fn reclaim(&mut self) {
        self.open.retain(|_, memory| !memory.ended());
        self.reclaim_at = 2 * self.open.len();
    }
}

const LOOKING: State = State::Looking(Looking {
    mapped: None,
    next_ns: 0,
    wait_ns: 100_000_000,
});

/// The longest to wait before looking for a process's runtime again.
const MAX_WAIT_NS: u64 = 5_000_000_000;

/// How long to wait before looking again while uhr learns where a runtime
/// keeps its frames.
const LEARNING_NS: u64 = 100_000_000;

/// The least time between telling the programs where a process's threads'
/// states are.
const THREADS_EVERY_NS: u64 = 200_000_000;

/// The most thread states uhr reads of a process.
const MAX_STATES: usize = 1 << 16;

fn start_ticks(pid: u32) -> Option<u64> {
    let mut bytes = Vec::new();
    procfs::read(format!("/proc/{pid}/stat"), &mut bytes).ok()?;
    procfs::stat(&bytes).map(|stat| stat.start_ticks)
}

struct PidState {
    exec: u32,
    start_ticks: Option<u64>,
    state: State,
}

fn find(receiver: Receiver<Walked>, mut maps: Maps, frame_pointers: bool) -> Interpreters {
    let mut found = Interpreters::default();
    // By pid: the program it runs, and how far uhr is with it.
    let mut states: HashMap<u32, PidState> = HashMap::new();
    let mut memories = Memories::default();
    for walked in receiver {
        let pid = walked.pid;
        let entry = states.entry(pid).or_insert_with(|| PidState {
            exec: walked.exec,
            start_ticks: start_ticks(pid),
            state: LOOKING,
        });
        if walked.exec < entry.exec {
            // A lower exec count is either a late sample from before an exec
            // (same start_ticks) or a new process reusing this pid.
            let current = start_ticks(pid);
            if current.is_some() && current != entry.start_ticks {
                entry.exec = walked.exec;
                entry.start_ticks = current;
                entry.state = LOOKING;
                memories.open.remove(&pid);
            } else {
                continue;
            }
        }
        let exec = &mut entry.exec;
        let state = &mut entry.state;
        let execed = match state {
            // Where uhr can't tell how many times it exec'd, the programs
            // forget a process's walk when it execs.
            State::Walking(Walking { since_ns, .. }) if walked.exec == 0 => {
                walked.status == walk::NONE && walked.time_ns > *since_ns
            }
            _ => walked.exec > *exec,
        };
        if execed {
            *exec = walked.exec;
            *state = LOOKING;
            memories.open.remove(&pid);
        }
        let program = Program { pid, exec: *exec };
        match state {
            State::Looking(looking) => {
                let next = looking.again(
                    program,
                    &walked,
                    &mut maps,
                    &mut found,
                    &mut memories,
                    frame_pointers,
                );
                if let Some(next) = next {
                    *state = next;
                }
            }
            // Samples can come after the program ended and its memory was
            // closed.
            State::Walking(walking) => {
                if let Some(memory) = memories.open.get(&pid) {
                    walking.read(program, &walked, memory, &mut maps, &mut found);
                }
            }
            State::Done => {}
        }
    }
    found
}

impl Looking {
    /// Looks for the runtime of `program` again if it is time to, and
    /// returns the state it is in then, if another.
    fn again(
        &mut self,
        program: Program,
        walked: &Walked,
        maps: &mut Maps,
        found: &mut Interpreters,
        memories: &mut Memories,
        frame_pointers: bool,
    ) -> Option<State> {
        let mapped_more = self.mapped.is_none_or(|had| walked.mapped > had);
        if !mapped_more && monotonic_ns() < self.next_ns {
            return None;
        }
        match look(program, maps, found, memories, frame_pointers) {
            Ok(Looked::Found(walking)) => {
                found.unsupported.remove(&program);
                return Some(State::Walking(walking));
            }
            Ok(Looked::Missing(reason)) => {
                debug!(
                    pid = program.pid,
                    reason = with_causes(&reason),
                    "not reading the frames of its runtime unless it maps more code"
                );
                found.unsupported.insert(program, reason);
                // Only more code brings what is missing, which the programs
                // don't always see mapped, so time is the last resort.
                self.mapped = self.mapped.max(Some(walked.mapped));
                self.wait_ns = MAX_WAIT_NS;
                self.next_ns = monotonic_ns() + self.wait_ns;
            }
            Ok(Looked::Later(unread)) => {
                // One that stays unread at the longest wait is not about to
                // be read, so the recording says why for as long as it is.
                if let Some(reason) = unread
                    && self.wait_ns >= MAX_WAIT_NS
                {
                    found.unsupported.insert(program, reason);
                }
                self.mapped = self.mapped.max(Some(walked.mapped));
                self.next_ns = monotonic_ns() + self.wait_ns;
                self.wait_ns = (self.wait_ns * 2).min(MAX_WAIT_NS);
            }
            Ok(Looked::Soon) => {
                self.mapped = self.mapped.max(Some(walked.mapped));
                self.next_ns = monotonic_ns() + LEARNING_NS;
            }
            Err(reason) => {
                debug!(
                    pid = program.pid,
                    reason = with_causes(&reason),
                    "not reading the frames of its runtime"
                );
                found.unsupported.insert(program, reason);
                return Some(State::Done);
            }
        }
        None
    }
}

impl Walking {
    /// Reads the code the frames of a sample ran, while the process still
    /// has it, and tells the programs where its threads' states are when
    /// they did not find the sample's.
    fn read(
        &mut self,
        program: Program,
        walked: &Walked,
        memory: &FileMemory,
        maps: &mut Maps,
        found: &mut Interpreters,
    ) {
        let pid = program.pid;
        let (Some(interpreter), _) = interpreter_of(&found.by_program, program, walked.time_ns)
        else {
            return;
        };
        if walked.status == walk::UNSEARCHED
            && (self.threads_ns).is_none_or(|ns| monotonic_ns() >= ns + THREADS_EVERY_NS)
            && let Frames::Memory {
                thread: Thread::States(states),
                ..
            } = &interpreter.walk().frames
        {
            self.threads_ns = Some(monotonic_ns());
            if let Err(error) = tell_threads(pid, states, memory, &mut maps.threads) {
                debug!(pid, %error, "telling uhr's eBPF programs where its threads' states are");
            }
        }
        let codes = code_addresses(interpreter, walked.records());
        for address in codes {
            let at = found.code.entry((program, address)).or_default();
            let before = at.codes.last().map(|(_, code)| code);
            let again = ReadCode::again(interpreter, memory, pid, address, before);
            let now_ns = monotonic_ns();
            if let Some(code) = again {
                at.add(code, now_ns);
            }
            at.read_ns = now_ns;
        }
    }
}

/// Tells uhr's programs the state each thread of `pid` runs in, which their
/// search can't reach in a process with many.
fn tell_threads(
    pid: u32,
    states: &States,
    memory: &FileMemory,
    threads: &mut BpfHashMap<MapData, u32, u64>,
) -> Result<(), runtimes::Error> {
    let states = states.search(memory, MAX_STATES)?;
    let hosts = host_thread_ids(pid);
    let mut best: HashMap<u64, runtimes::ThreadState> = HashMap::new();
    for state in states {
        // As the programs choose: the one marked, or else the first with
        // frames.
        let better = |old: &runtimes::ThreadState| !old.active && (state.active || !old.has_frames);
        if best.get(&state.thread_id).is_none_or(better) {
            best.insert(state.thread_id, state);
        }
    }
    for (id, state) in best {
        let host = hosts
            .as_ref()
            .map_or(Some(id as u32), |hosts| hosts.get(&id).copied());
        if let Some(host) = host {
            let _ = threads.insert(host, state.address, 0);
        }
    }
    Ok(())
}

/// The ids of the threads of `pid` by their ids in its own PID namespace,
/// `None` if that is uhr's, where they are the same.
fn host_thread_ids(pid: u32) -> Option<HashMap<u64, u32>> {
    if pid_namespace(pid) == pid_namespace_of("self") {
        return None;
    }
    let tasks = fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    let mut ids = HashMap::new();
    let mut status = Vec::new();
    for task in tasks.flatten() {
        if procfs::read(task.path().join("status"), &mut status).is_err() {
            continue;
        }
        // The thread's id in each namespace it is in, the first one first.
        let nested: Vec<u64> = procfs::status_field(&status, "NSpid")
            .map(|ids| {
                ids.split_whitespace()
                    .filter_map(|id| id.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        if let (Some(&host), Some(&own)) = (nested.first(), nested.last()) {
            ids.insert(own, host as u32);
        }
    }
    Some(ids)
}

/// A process's PID namespace, by the device and inode of its file.
fn pid_namespace(pid: u32) -> Option<(u64, u64)> {
    pid_namespace_of(&pid.to_string())
}

fn pid_namespace_of(process: &str) -> Option<(u64, u64)> {
    let file = fs::metadata(format!("/proc/{process}/ns/pid")).ok()?;
    Some((file.dev(), file.ino()))
}

/// What a look for a process's runtime found.
enum Looked {
    Found(Walking),
    /// None that uhr knows yet, or one it could not read this time, and why.
    Later(Option<Unsupported>),
    /// One whose frames uhr learns where it keeps.
    Soon,
    /// One whose files so far lack what uhr finds its frames by.
    Missing(Unsupported),
}

/// Why a look found no interpreter in a process.
#[derive(Debug, thiserror::Error)]
enum NotOpened {
    #[error("opening the process")]
    Process(#[source] io::Error),
    #[error(transparent)]
    Runtime(runtimes::Error),
}

/// A process and the interpreter it runs.
struct Opened {
    process: LiveProcess,
    interpreter: Box<dyn Interpreter>,
}

/// Opens the process `pid` and finds the interpreter it runs, if any, which
/// reads the files it maps.
fn open(pid: u32) -> Result<Option<Opened>, NotOpened> {
    let process = LiveProcess::open(pid).map_err(NotOpened::Process)?;
    let interpreter = runtimes::interpreter(&process).map_err(NotOpened::Runtime)?;
    Ok(interpreter.map(|interpreter| Opened {
        process,
        interpreter,
    }))
}

/// Whether an error, or one that caused it, is the host letting uhr open no
/// more files.
fn out_of_files(error: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        let refused = error
            .downcast_ref::<io::Error>()
            .and_then(Errno::from_io_error);
        if matches!(refused, Some(Errno::MFILE | Errno::NFILE)) {
            return true;
        }
        cause = error.source();
    }
    false
}

/// Looks for the runtime of `program`, and tells uhr's programs how to walk
/// its frames. An error for one it cannot read.
fn look(
    program: Program,
    maps: &mut Maps,
    found: &mut Interpreters,
    memories: &mut Memories,
    frame_pointers: bool,
) -> Result<Looked, Unsupported> {
    let pid = program.pid;
    let mut opened = open(pid);
    if opened.as_ref().is_err_and(|error| out_of_files(error)) {
        // Programs that ended may hold some of the files uhr may open.
        memories.reclaim();
        opened = open(pid);
    }
    let Opened {
        process,
        interpreter,
    } = match opened {
        Ok(Some(opened)) => opened,
        Ok(None) => return Ok(Looked::Later(None)),
        Err(NotOpened::Process(error)) => {
            // Gone, or not started yet, needs no word.
            let gone = Errno::from_io_error(&error);
            if !matches!(gone, Some(Errno::NOENT | Errno::SRCH)) {
                debug!(pid, %error, "opening the process to look for its runtime");
            }
            return Ok(Looked::Later(None));
        }
        Err(NotOpened::Runtime(error)) => {
            // Files to open come back as the programs that hold them end.
            let retry = match out_of_files(&error) {
                true => Retry::Later,
                false => error.retry(),
            };
            match retry {
                Retry::Soon => return Ok(Looked::Soon),
                Retry::Later => {
                    debug!(pid, %error, "looking for its runtime again later");
                    return Ok(Looked::Later(Some(error.into())));
                }
                Retry::OnceItMapsMore => return Ok(Looked::Missing(error.into())),
                Retry::Never => return Err(error.into()),
            }
        }
    };
    // The programs walk the frame pointers themselves only on x86-64.
    if interpreter.walk().frames == Frames::Native
        && !(frame_pointers && cfg!(target_arch = "x86_64"))
    {
        return Err(Unsupported::NativeFrames {
            runtime: interpreter.runtime(),
        });
    }
    // Thread ids in states are in the process's PID namespace, which only
    // need translating where it is not uhr's.
    let namespace = pid_namespace(pid)
        .filter(|namespace| Some(*namespace) != pid_namespace_of("self"))
        .map_or([0, 0], |(dev, ino)| [dev, ino]);
    let walk = ebpf_walk(interpreter.walk(), namespace).ok_or_else(|| Unsupported::Steps {
        runtime: interpreter.runtime(),
        version: interpreter.version().to_owned(),
    })?;
    // Before the walk, which says to look for them.
    let awaits = tell_awaits(pid, interpreter.walk(), &mut maps.awaits);
    let walk = uhr_ebpf::Walk {
        awaits: u32::from(awaits),
        ..walk
    };
    let since_ns = monotonic_ns();
    if let Err(error) = maps.walks.insert(pid, walk, 0) {
        warn!(pid, %error, "telling uhr's eBPF programs how to walk its frames");
        return Err(Unsupported::Walk(error));
    }
    let _ = maps.has_walks.set(0, 1, 0);
    debug!(
        pid,
        runtime = interpreter.runtime(),
        version = interpreter.version(),
        "walking the frames of its runtime"
    );
    found
        .by_program
        .entry(program)
        .or_default()
        .push((since_ns, interpreter));
    memories.hold(pid, process.memory);
    Ok(Looked::Found(Walking {
        since_ns,
        threads_ns: None,
    }))
}

/// Tells uhr's programs how to find the functions of the process `pid` that
/// wait, if its runtime says how, and returns whether they know now.
fn tell_awaits(
    pid: u32,
    walk: &runtimes::Walk,
    map: &mut BpfHashMap<MapData, u32, uhr_ebpf::Awaits>,
) -> bool {
    let Some(awaits) = &walk.awaits else {
        return false;
    };
    let Some(awaits) = ebpf_awaits(walk, awaits) else {
        debug!(
            pid,
            "the functions that wait take more steps to find than uhr's eBPF programs take"
        );
        return false;
    };
    match map.insert(pid, awaits, 0) {
        Ok(()) => true,
        Err(error) => {
            debug!(pid, %error, "telling uhr's eBPF programs how to find the functions that wait");
            false
        }
    }
}

/// The walk as uhr's programs take it, with the PID namespace of the
/// process, `None` if it has more steps than they follow.
fn ebpf_walk(walk: &runtimes::Walk, pid_namespace: [u64; 2]) -> Option<uhr_ebpf::Walk> {
    fn path(offsets: &[i32]) -> Option<([i32; MAX_PATH], u32)> {
        let mut path = [0; MAX_PATH];
        path.get_mut(..offsets.len())?.copy_from_slice(offsets);
        Some((path, offsets.len() as u32))
    }
    // The programs read each offset of a path as signed.
    let signed = |offsets: &[u32]| -> Vec<i32> { offsets.iter().map(|&o| o as i32).collect() };
    let copy = &walk.copy;
    let mut reads = [uhr_ebpf::Read::default(); MAX_READS];
    for (read, wanted) in reads.iter_mut().zip(&copy.reads) {
        if wanted.word + 8 > copy.bytes {
            return None;
        }
        *read = uhr_ebpf::Read {
            word: wanted.word,
            offset: wanted.offset,
        };
    }
    // Each frame takes its address too.
    let each = 8 + copy.bytes as usize + 8 * copy.reads.len();
    if each > MAX_WALKED_BYTES || copy.reads.len() > MAX_READS {
        return None;
    }
    let mut taken = uhr_ebpf::Walk {
        frame_pointers: u32::from(walk.frame_pointers),
        pid_namespace,
        copy_from: copy.from,
        frame_bytes: copy.bytes,
        reads,
        reads_len: copy.reads.len() as u32,
        ..uhr_ebpf::Walk::default()
    };
    match &walk.frames {
        Frames::Memory { thread, step } => {
            match *step {
                Step::Pointer(next) if next + 8 <= copy.bytes => {
                    taken.step = uhr_ebpf::step::POINTER;
                    taken.next_frame = next;
                }
                Step::Stride { bytes, end } => {
                    taken.step = uhr_ebpf::step::STRIDE;
                    taken.next_frame = bytes as u32;
                    taken.end_start = end.start;
                    taken.end_count = end.count;
                    taken.end_scale = end.scale;
                }
                Step::Pointer(_) => return None,
            }
            if copy.from != 0 {
                return None;
            }
            match thread {
                Thread::States(states) => {
                    let (lists, lists_len) = path(&signed(&states.lists))?;
                    let (frame, frame_len) = path(&signed(&states.frame))?;
                    let (active, active_mask) = states.active.unwrap_or((0, 0));
                    taken = uhr_ebpf::Walk {
                        frames: uhr_ebpf::frames::STATES,
                        base: states.base,
                        lists,
                        lists_len,
                        next_list: states.next_list.unwrap_or(ONE_LIST),
                        first_state: states.first_state,
                        next_state: states.next_state,
                        thread_id: states.thread_id,
                        active,
                        active_mask,
                        frame,
                        frame_len,
                        base_frame: states.base_frame.unwrap_or(NO_BASE_FRAME),
                        ..taken
                    };
                }
                Thread::Global { state, frame } => {
                    (taken.frame, taken.frame_len) = path(&signed(frame))?;
                    taken.base = *state;
                    taken.frames = uhr_ebpf::frames::GLOBAL;
                }
                Thread::ThreadPointer { state, frame } => {
                    (taken.state, taken.state_len) = path(state)?;
                    (taken.frame, taken.frame_len) = path(&signed(frame))?;
                    taken.frames = uhr_ebpf::frames::THREAD_POINTER;
                }
            }
        }
        Frames::Native => {
            taken.frames = uhr_ebpf::frames::NATIVE;
            taken.frame_pointers = 1;
        }
    }
    Some(taken)
}

/// `awaits` as uhr's programs take it, `None` if it has more steps, paths
/// or checks than they follow, or says of a frame what they don't copy.
fn ebpf_awaits(walk: &runtimes::Walk, awaits: &runtimes::Awaits) -> Option<uhr_ebpf::Awaits> {
    let path = |steps: &[runtimes::PathStep]| {
        let mut path = uhr_ebpf::Path {
            len: steps.len() as u32,
            ..uhr_ebpf::Path::default()
        };
        for (step, wanted) in path.steps.get_mut(..steps.len())?.iter_mut().zip(steps) {
            let (mask, value) = wanted.check.unwrap_or((0, 0));
            let via = u32::from(wanted.via.is_some()) * uhr_ebpf::path_step::VIA;
            let at_least = u32::from(wanted.at_least) * uhr_ebpf::path_step::AT_LEAST;
            *step = uhr_ebpf::PathStep {
                offset: wanted.offset,
                via: wanted.via.unwrap_or(0),
                flags: via | at_least,
                pad: 0,
                mask,
                value,
                pointer: wanted.follow.unwrap_or(0),
            };
        }
        Some(path)
    };
    let copied = walk.copy.bytes + 8 * walk.copy.reads.len() as u32;
    if awaits.copy_code + 8 > walk.copy.bytes || walk.copy.reads.is_empty() {
        return None;
    }
    let mut frame = [uhr_ebpf::FrameCheck::default(); MAX_FRAME_CHECKS];
    for (check, &(word, mask, value)) in frame
        .get_mut(..awaits.frame.len())?
        .iter_mut()
        .zip(&awaits.frame)
    {
        if word + 8 > copied {
            return None;
        }
        *check = uhr_ebpf::FrameCheck {
            word,
            pad: 0,
            mask,
            value,
        };
    }
    let mut next = [uhr_ebpf::Path::default(); MAX_NEXT];
    for (to, steps) in next
        .get_mut(..awaits.next.len())?
        .iter_mut()
        .zip(&awaits.next)
    {
        // One that takes no step would wait for itself.
        if !steps.iter().any(|step| step.follow.is_some()) {
            return None;
        }
        *to = path(steps)?;
    }
    Some(uhr_ebpf::Awaits {
        frame,
        frame_len: awaits.frame.len() as u32,
        copy_code: awaits.copy_code,
        start: path(&awaits.start)?,
        state: path(&awaits.state)?,
        code: path(&awaits.code)?,
        next,
        next_len: awaits.next.len() as u32,
        pad: 0,
    })
}

/// A running process, read through `/proc`.
struct LiveProcess {
    pid: u32,
    mappings: Vec<Mapping>,
    memory: FileMemory,
}

/// A process's `/proc/<pid>/mem`, which reads the memory of the program it
/// ran when opened.
struct FileMemory(File);

impl Memory for FileMemory {
    fn read(&self, address: u64, into: &mut [u8]) -> io::Result<()> {
        self.0.read_exact_at(into, address)
    }
}

impl FileMemory {
    /// Whether the program is gone: its process exited, or runs another.
    fn ended(&self) -> bool {
        // The kernel reads nothing of memory no process has any more, and
        // fails to read an address that one has not mapped.
        matches!(self.0.read_at(&mut [0], 0), Ok(0))
    }
}

impl LiveProcess {
    fn open(pid: u32) -> io::Result<Self> {
        let maps = fs::read(format!("/proc/{pid}/maps"))?;
        let memory = FileMemory(File::open(format!("/proc/{pid}/mem"))?);
        Ok(Self {
            pid,
            mappings: mappings(pid, &maps),
            memory,
        })
    }
}

impl Process for LiveProcess {
    fn mappings(&self) -> &[Mapping] {
        &self.mappings
    }

    fn file(&self, mapping: &Mapping) -> io::Result<Vec<u8>> {
        // The file mapped, even if its path now holds another.
        let mapped = format!(
            "/proc/{}/map_files/{:x}-{:x}",
            self.pid, mapping.start, mapping.end
        );
        fs::read(mapped).or_else(|_| fs::read(&mapping.path))
    }

    /// Where distributions put it, by the build id's first byte and the
    /// rest, in hex.
    fn debug_file(&self, build_id: &[u8]) -> Option<Vec<u8>> {
        let (first, rest) = build_id.split_first()?;
        let rest: String = rest.iter().map(|b| format!("{b:02x}")).collect();
        fs::read(format!("/usr/lib/debug/.build-id/{first:02x}/{rest}.debug")).ok()
    }

    fn memory(&self) -> &dyn Memory {
        &self.memory
    }

    fn prober(&self) -> Option<&'static dyn Prober> {
        Some(&Probing)
    }

    /// By its effective ids, which uhr switches to only as root, for one
    /// that runs as another user.
    fn probe_user(&self) -> Option<(u32, u32)> {
        let own = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        if own.0 != 0 {
            return None;
        }
        let status = fs::read(format!("/proc/{}/status", self.pid)).ok()?;
        let effective = |field| {
            procfs::status_field(&status, field)?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        };
        let theirs = (effective("Uid")?, effective("Gid")?);
        (theirs != own).then_some(theirs)
    }

    /// Its `exe`, which runs the file even from another mount namespace,
    /// as a container's.
    fn executable(&self) -> Option<String> {
        Some(format!("/proc/{}/exe", self.pid))
    }
}

/// Runs probes, read through `/proc`, as uhr may read a process it started.
pub(crate) struct Probing;

impl Prober for Probing {
    fn probe(&self, command: &ProbeCommand) -> io::Result<Box<dyn Probe>> {
        let mut child = Child::spawn(command, &[])?;
        let said = child.line()?;
        let process = LiveProcess::open(child.id())?;
        Ok(Box::new(Probed {
            child,
            said,
            process,
        }))
    }
}

/// A probe uhr runs.
struct Probed {
    child: Child,
    said: String,
    process: LiveProcess,
}

impl Process for Probed {
    fn mappings(&self) -> &[Mapping] {
        self.process.mappings()
    }

    fn file(&self, mapping: &Mapping) -> io::Result<Vec<u8>> {
        self.process.file(mapping)
    }

    fn debug_file(&self, build_id: &[u8]) -> Option<Vec<u8>> {
        self.process.debug_file(build_id)
    }

    fn memory(&self) -> &dyn Memory {
        self.process.memory()
    }
}

impl Probe for Probed {
    fn said(&self) -> &str {
        &self.said
    }

    fn resume(&mut self) -> io::Result<()> {
        self.child.resume()?;
        self.said = self.child.line()?;
        Ok(())
    }

    /// The main thread's, which runs JavaScript.
    fn stack(&self) -> io::Result<Range<u64>> {
        let maps = fs::read(format!("/proc/{}/maps", self.process.pid))?;
        procfs::maps(&maps)
            .find(|line| line.path.as_deref() == Some("[stack]"))
            .map(|line| line.start..line.end)
            .ok_or_else(|| io::Error::other("it maps no stack"))
    }
}

/// The files a process's `/proc/<pid>/maps` says it maps. A path that is
/// not UTF-8 keeps a replacement for what is not, so its file is read
/// through `map_files`, as it is anyway.
fn mappings(pid: u32, maps: &[u8]) -> Vec<Mapping> {
    procfs::maps(maps)
        .filter_map(|line| {
            let path = line.path.filter(|path| path.starts_with('/'))?;
            Some(Mapping {
                pid: Some(pid),
                start: line.start,
                end: line.end,
                file_offset: line.file_offset,
                path,
                build_id: None,
                time_ns: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// The memory of a process, which it has exited by the time it is
    /// returned if `ended`, with the process if it still runs.
    fn memory_of_a_process(ended: bool) -> (FileMemory, Option<std::process::Child>) {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let memory = FileMemory(File::open(format!("/proc/{}/mem", child.id())).unwrap());
        if !ended {
            return (memory, Some(child));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        (memory, None)
    }

    #[test]
    fn closes_the_memory_of_programs_that_ended_as_it_holds_more() {
        let mut memories = Memories::default();
        let (memory, mut running) = memory_of_a_process(false);
        memories.hold(1, memory);
        for pid in 2..=RECLAIM_AT as u32 {
            memories.hold(pid, memory_of_a_process(true).0);
        }
        assert_eq!(memories.open.len(), RECLAIM_AT);
        // One more than it holds without a look for those that ended.
        memories.hold(0, memory_of_a_process(true).0);
        let held: Vec<&u32> = memories.open.keys().collect();
        assert_eq!(held.len(), 2, "{held:?}");
        assert!(memories.open.contains_key(&1));

        memories.reclaim();
        assert_eq!(memories.open.len(), 1);
        running.as_mut().unwrap().kill().unwrap();
        running.unwrap().wait().unwrap();
        memories.reclaim();
        assert!(memories.open.is_empty());
    }

    #[test]
    fn tells_when_the_program_whose_memory_it_holds_ended() {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let memory = FileMemory(File::open(format!("/proc/{}/mem", child.id())).unwrap());
        assert!(!memory.ended());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(memory.ended());
    }

    #[test]
    fn reads_the_files_a_process_maps() {
        let maps = b"7f1c2a000000-7f1c2a1c3000 r-xp 00028000 08:01 393 /usr/lib/libc.so.6\n\
                     7ffd1000-7ffd2000 rw-p 00000000 00:00 0 [stack]\n\
                     7ffd3000-7ffd4000 rw-p 00000000 00:00 0\n";
        let mapped = mappings(7, maps);
        assert_eq!(mapped.len(), 1);
        let libc = &mapped[0];
        assert_eq!(
            (libc.start, libc.end, libc.file_offset),
            (0x7f1c2a000000, 0x7f1c2a1c3000, 0x28000)
        );
        assert_eq!(libc.path, "/usr/lib/libc.so.6");
    }

    #[test]
    fn reads_every_file_a_process_maps_whatever_their_paths() {
        let maps = b"1000-2000 r-xp 00000000 08:01 7 /opt/caf\xc3/lib.so\n\
                     3000-4000 r-xp 00000000 08:01 8 /usr/lib/libc.so.6\n";
        let paths: Vec<String> = mappings(7, maps).into_iter().map(|m| m.path).collect();
        assert_eq!(paths, ["/opt/caf\u{fffd}/lib.so", "/usr/lib/libc.so.6"]);
    }
}
