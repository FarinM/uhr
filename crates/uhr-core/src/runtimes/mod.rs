//! What uhr knows of each runtime it supports, a module each: the files it
//! runs from, how it names the code it compiles, and how to read its
//! interpreter's frames.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};

pub use probe::{Child, Probe, ProbeCommand, Prober};
pub use process::{Memory, Process};
pub use records::{Record, Records};

mod bun;
mod jvm;
mod lua;
mod node;
mod php;
mod probe;
mod process;
mod python;
mod records;
mod ruby;
pub mod stacks;
mod text;
pub mod walker;

/// A runtime uhr supports.
pub trait Runtime: Sync {
    /// Its name in recordings and results, as in `python`.
    fn name(&self) -> &'static str;
    /// Whether a binary is the runtime's, by its file name: its program, or
    /// a library that embeds it in another.
    fn is_binary(&self, file: &str) -> bool;
    /// How it names the code it compiles in perf maps, if it does.
    fn perf_maps(&self) -> Option<&PerfMaps> {
        None
    }
    /// The runtime's interpreter in a process, whose frames uhr can read.
    /// `None` if the process maps no file of the runtime's. An error for
    /// one it does run and uhr can't read, which says when to look again.
    fn interpreter(&self, _process: &dyn Process) -> Result<Option<Box<dyn Interpreter>>, Error> {
        Ok(None)
    }
    /// Learns what it can of the runtime's binary `program` before a
    /// process runs it, so that uhr reads the frames of that process from
    /// its start.
    fn prepare(&self, _program: &Path, _prober: &dyn Prober) {}
}

/// A runtime's interpreter found in one process: how uhr's sampler walks
/// its frames, and how to name them.
pub trait Interpreter: Send {
    fn found(&self) -> &Found;
    fn runtime(&self) -> &'static str {
        self.found().runtime
    }
    fn version(&self) -> &str {
        &self.found().version
    }
    fn walk(&self) -> &Walk {
        &self.found().walk
    }
    fn eval_loop(&self) -> &[Range<u64>] {
        &self.found().eval_loop
    }
    /// What the sampler's record of a frame on a stack says it is.
    fn frame(&self, record: &Record) -> WalkedFrame;
    /// The code of a function that waited, from what the sampler writes
    /// for one: a frame's copy with only its code, then its reads.
    fn waiting(&self, record: &Record) -> Option<u64> {
        match self.frame(record) {
            WalkedFrame::Code { code, .. } => Some(code),
            _ => None,
        }
    }
    /// Whether the runtime keeps the instruction its innermost frame runs
    /// in a register, and saves it to the frame only when that frame calls
    /// out, so that the frame holds where it last called, not where it is.
    fn saves_instruction_on_calls(&self) -> bool {
        false
    }
    /// The code at `address`, read from the process's memory.
    fn code(&self, memory: &dyn Memory, address: u64) -> Result<Code, Error>;
    /// What tells the code at `address` from other code the runtime keeps
    /// there once it freed this, in few reads, as uhr reads it at each
    /// sample of a frame that runs the code. `None` for a runtime uhr
    /// can't tell that of, whose code at an address keeps what uhr read of
    /// it first.
    fn identity(&self, _memory: &dyn Memory, _address: u64) -> Result<Option<u64>, Error> {
        Ok(None)
    }
}

/// What uhr found of an interpreter in a process, whatever its runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// As `Runtime::name` of its runtime.
    pub runtime: &'static str,
    pub version: String,
    /// Where the sampled thread's frames are, in numbers.
    pub walk: Walk,
    /// The native code that runs the program's frames, sorted. For frames
    /// in the runtime's memory, a stack holds one run of it each time
    /// native code called into the interpreter, and the frames that call
    /// ran go just above the run. For frames on the native stack, a frame
    /// of the program takes the place of the native frame it is, if that
    /// runs this code or code the runtime compiled, which no file holds.
    pub eval_loop: Vec<Range<u64>>,
}

/// How uhr's sampler finds and copies an interpreter's frames, in numbers:
/// where they are, and what to copy of each. The sampler knows no runtime,
/// only these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Walk {
    pub frames: Frames,
    pub copy: Copy,
    /// Whether the sampler should keep where each native frame is on the
    /// stack, for an interpreter that keeps its entry frames there. Frames
    /// on the native stack need it anyway.
    pub frame_pointers: bool,
    /// For frames on the native stack: how to find the functions that
    /// wait for the outermost one, if the runtime has such.
    pub awaits: Option<Awaits>,
}

/// How to find the functions that wait for the result of the outermost one
/// a thread runs, as async functions wait for one they called, which are on
/// no stack, in a runtime that keeps a state for each in its memory. The
/// sampler follows these paths: from the frame the runtime resumed a
/// function in to that function's state, and from each state to that of
/// the function that waits for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Awaits {
    /// A frame is one of the program's where each of these words of what
    /// the sampler has of it, its copy and then its reads, is the value
    /// under the mask: where the word is, the mask and the value.
    pub frame: Vec<(u32, u64, u64)>,
    /// Where a frame's copy holds the code it runs.
    pub copy_code: u32,
    /// From the address of the outermost of the program's frames to the
    /// state of the function resumed in it.
    pub start: Vec<PathStep>,
    /// Ends unless it starts at a state.
    pub state: Vec<PathStep>,
    /// From a state to the code a frame of its function runs.
    pub code: Vec<PathStep>,
    /// From a state to that of the function that waits for it: the first
    /// of these that does not end.
    pub next: Vec<Vec<PathStep>>,
}

/// A step of a path through a process's memory, which reads the word at
/// `offset` from the address the path is at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathStep {
    pub offset: i32,
    /// The path ends unless the word, under the mask, is the value.
    pub check: Option<(u64, u64)>,
    /// The check is of the word at this offset from the word read.
    pub via: Option<i32>,
    /// The check holds for the value or more.
    pub at_least: bool,
    /// The path goes on from the word under this mask, or else from where
    /// it is.
    pub follow: Option<u64>,
}

impl PathStep {
    /// Goes on from the pointer at `offset`.
    pub fn to(offset: i32) -> Self {
        PathStep {
            offset,
            check: None,
            via: None,
            at_least: false,
            follow: Some(u64::MAX),
        }
    }

    /// Stays, if the word at `offset` under `mask` is `value`.
    pub fn check(offset: i32, mask: u64, value: u64) -> Self {
        PathStep {
            offset,
            check: Some((mask, value)),
            via: None,
            at_least: false,
            follow: None,
        }
    }
}

/// Where a runtime's frames are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frames {
    /// In its memory, from the sampled thread's innermost frame outward.
    Memory { thread: Thread, step: Step },
    /// On the native stack, as V8 keeps them: each frame the sampler's
    /// walk of the frame pointers finds, at its frame pointer. Where a
    /// function sets up no frame, so that the walk loses it, the next
    /// frame's pointer is that of its caller.
    Native,
}

/// Where the sampled thread's innermost frame is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Thread {
    /// In the thread's state, which the runtime keeps in lists.
    States(States),
    /// In the thread's state, at the end of the pointers `state` follows
    /// from its thread pointer, each at a signed offset from the one before,
    /// as for a runtime that keeps the state in a thread-local. A null one
    /// says the runtime does not run on the thread. Its innermost frame is
    /// at the end of the pointers `frame` follows from the state.
    ThreadPointer { state: Vec<i32>, frame: Vec<u32> },
    /// In a state at a fixed address, for a runtime that runs on one
    /// thread, at the end of the pointers `frame` follows from it. Its frames
    /// are those of every thread of the process.
    Global { state: u64, frame: Vec<u32> },
}

/// How to get from a frame to the next one outward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Follow the pointer the frame holds at this offset. A null one ends
    /// the walk.
    Pointer(u32),
    /// The next frame is `bytes` on, as in an array of frames, until
    /// `end`.
    Stride { bytes: i32, end: ArrayEnd },
}

/// Where an array of frames ends, as the thread's state says: at the
/// pointer it holds at `start`, plus `scale` times the number it holds at
/// `count`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrayEnd {
    pub start: u32,
    pub count: u32,
    pub scale: u32,
}

/// What the sampler copies of each frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    /// Where the copy starts, from the frame's address, and how many bytes.
    pub from: i32,
    pub bytes: u32,
    /// Words read for each frame at the time of the sample, after its
    /// copy, for objects a garbage collector can move before uhr reads
    /// them.
    pub reads: Vec<Read>,
}

/// A word read at an offset from a pointer a frame's copy holds. It reads
/// as 0 where the pointer is null or the word can't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// Where the copy holds the pointer.
    pub word: u32,
    pub offset: i32,
}

/// Thread states in lists, one for each entry of an outer list, as CPython
/// keeps one for each interpreter: the first entry is at the pointer
/// `lists[0]` past `base`, then at the pointer each next offset past the one
/// before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct States {
    pub base: u64,
    pub lists: Vec<u32>,
    /// Where an entry holds the next one, `None` for a single list.
    pub next_list: Option<u32>,
    /// Where an entry holds its first thread state, and a state the next
    /// one.
    pub first_state: u32,
    pub next_state: u32,
    /// Where a state holds its thread's id, as a 64-bit number.
    pub thread_id: u32,
    /// Where a state holds a 32-bit word with a bit of the mask set while
    /// its thread runs in it, for a runtime that marks it so. A thread can
    /// have a state in several lists. Without a mark, the one with frames
    /// is it.
    pub active: Option<(u32, u32)>,
    /// The pointers to follow from a thread's state to its innermost frame,
    /// as for `lists`.
    pub frame: Vec<u32>,
    /// Where a state holds the frame its frames end at, for a runtime that
    /// keeps one there that runs no code: a state whose innermost frame it is
    /// has none. Without one, a state with none has a null innermost frame.
    pub base_frame: Option<u32>,
}

/// A thread's state, as `States::search` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadState {
    pub address: u64,
    /// In the process's PID namespace.
    pub thread_id: u64,
    pub active: bool,
    pub has_frames: bool,
}

impl States {
    /// The first `limit` thread states, read from the process's memory, as
    /// the sampler searches them but further.
    pub fn search(&self, memory: &dyn Memory, limit: usize) -> Result<Vec<ThreadState>, Error> {
        let word = |address: u64| process::u64_at(memory, "a thread state", address);
        let follow = |mut address: u64, path: &[u32]| {
            for &offset in path {
                if address == 0 {
                    break;
                }
                address = word(address.wrapping_add(u64::from(offset)))?;
            }
            Ok::<_, Error>(address)
        };
        let mut found = Vec::new();
        let mut list = follow(self.base, &self.lists)?;
        // Bounded, as memory that changes as it is read can loop.
        for _ in 0..limit {
            if list == 0 || found.len() >= limit {
                break;
            }
            let mut state = word(list.wrapping_add(u64::from(self.first_state)))?;
            while state != 0 && found.len() < limit {
                let active = match self.active {
                    Some((at, mask)) => {
                        let at = state.wrapping_add(u64::from(at));
                        let status = process::u32_at(memory, "a thread's status", at)?;
                        status & mask != 0
                    }
                    None => false,
                };
                let frame = follow(state, &self.frame)?;
                let base = match self.base_frame {
                    Some(at) => word(state.wrapping_add(u64::from(at)))?,
                    None => 0,
                };
                found.push(ThreadState {
                    address: state,
                    thread_id: word(state.wrapping_add(u64::from(self.thread_id)))?,
                    active,
                    has_frames: frame != 0 && frame != base,
                });
                state = word(state.wrapping_add(u64::from(self.next_state)))?;
            }
            let Some(next) = self.next_list else {
                break;
            };
            list = word(list.wrapping_add(u64::from(next)))?;
        }
        Ok(found)
    }
}

/// A frame the sampler walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkedFrame {
    /// A frame of the program's code: the code it ran and where in it.
    /// `entered` if native code called into it, so that it is the
    /// outermost frame of that call.
    Code {
        code: u64,
        instruction: u64,
        entered: bool,
    },
    /// A frame the runtime puts where native code calls into it, which
    /// ends the frames of that call. It is in the native frame of that call,
    /// so that where it is says which one.
    Entry,
    /// A frame of native code: on a native stack the runtime keeps its
    /// frames on, one of other code, which stays as it is, and in the
    /// runtime's memory, a call to native code it made.
    Native,
}

/// A piece of the program's code, as its interpreter keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    pub name: String,
    pub file: String,
    pub first_line: u32,
    /// The column it starts at, where the runtime says.
    pub first_column: Option<u32>,
    /// The line of each range of instructions, by address, sorted.
    pub lines: Vec<(Range<u64>, u32)>,
}

impl Code {
    pub fn line(&self, instruction: u64) -> Option<u32> {
        let after = self
            .lines
            .partition_point(|(range, _)| range.start <= instruction);
        let (range, line) = self.lines.get(after.checked_sub(1)?)?;
        range.contains(&instruction).then_some(*line)
    }
}

/// Why a runtime's interpreter or code could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading {what} at {address:#x}")]
    Read {
        what: &'static str,
        address: u64,
        #[source]
        source: io::Error,
    },
    #[error("reading {path}")]
    File {
        path: String,
        #[source]
        source: io::Error,
    },
    /// `build` is the runtime's version, or what else of how it was built
    /// uhr does not read, as `3.13 without the GIL`.
    #[error("{runtime} {build} is not a version uhr can read the frames of")]
    Unsupported {
        runtime: &'static str,
        build: String,
    },
    /// uhr is learning where the runtime keeps what it reads, which it
    /// does while the process runs: look again soon.
    #[error("still learning where {runtime} keeps its frames")]
    Learning { runtime: &'static str },
    /// The runtime has not written what uhr finds its frames by yet.
    #[error("{runtime} has not set its {what} yet")]
    NotReady {
        runtime: &'static str,
        what: &'static str,
    },
    /// A file of the runtime is mapped, but none names what uhr finds its
    /// frames by. One the process maps later may.
    #[error("{path} names no {symbol}, by which uhr finds the frames of {runtime}")]
    Missing {
        runtime: &'static str,
        path: String,
        symbol: &'static str,
    },
    #[error("learning where {runtime} keeps its frames, by running {program}: {reason}")]
    Probe {
        runtime: &'static str,
        program: String,
        reason: String,
    },
    /// Why uhr reads no frames of the runtime as the process runs it.
    #[error("{0}")]
    Unreadable(String),
    /// What uhr read is not what it looked for there: the runtime freed or
    /// changed it meanwhile, or keeps it as uhr does not read it. Another
    /// read can find it whole.
    #[error("{0}")]
    Torn(String),
}

/// When to look for a process's interpreter again, after an error. In the
/// order of how soon that can help.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Retry {
    /// While uhr learns of the runtime.
    Soon,
    /// The process may have been starting, or changing what was read.
    Later,
    /// Once the process maps more code, which may hold what was missing.
    OnceItMapsMore,
    /// The reason holds for as long as the process runs this program.
    Never,
}

impl Error {
    pub fn retry(&self) -> Retry {
        match self {
            Error::Learning { .. } => Retry::Soon,
            Error::Read { .. } | Error::NotReady { .. } => Retry::Later,
            Error::Missing { .. } => Retry::OnceItMapsMore,
            Error::File { .. }
            | Error::Unsupported { .. }
            | Error::Probe { .. }
            | Error::Unreadable(_)
            | Error::Torn(_) => Retry::Never,
        }
    }
}

/// Learns what uhr can of the runtime `program` is before uhr starts it,
/// as `Runtime::prepare` does: `program` as a command names it.
pub fn prepare(program: &str, prober: &dyn Prober) {
    let Some(path) = resolve(program) else {
        return;
    };
    let Some(file) = path.file_name().and_then(|file| file.to_str()) else {
        return;
    };
    for runtime in RUNTIMES.iter().filter(|runtime| runtime.is_binary(file)) {
        runtime.prepare(&path, prober);
    }
}

/// The file a command runs, through `PATH` and links.
fn resolve(program: &str) -> Option<PathBuf> {
    if program.contains('/') {
        return fs::canonicalize(program).ok();
    }
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join(program))
        .find(|path| path.is_file())
        .and_then(|path| fs::canonicalize(path).ok())
}

/// The interpreter of the first runtime found in `process`. A runtime that
/// can't be read does not hide another the process runs too: its error is
/// returned only if none is found, and of several, the one that says to
/// look again soonest.
pub fn interpreter(process: &dyn Process) -> Result<Option<Box<dyn Interpreter>>, Error> {
    let mut unread: Option<Error> = None;
    for runtime in RUNTIMES {
        match runtime.interpreter(process) {
            Ok(Some(interpreter)) => return Ok(Some(interpreter)),
            Ok(None) => {}
            Err(error) => {
                if unread.as_ref().is_none_or(|e| error.retry() < e.retry()) {
                    unread = Some(error);
                }
            }
        }
    }
    unread.map_or(Ok(None), Err)
}

/// How a runtime names the code it compiles in a perf map when its
/// environment tells it to.
pub struct PerfMaps {
    /// The variable in its environment that turns them on.
    pub variable: &'static str,
    pub setting: Setting,
    /// Whether the variable's value turns them on.
    pub on: fn(&str) -> bool,
    /// What a name in its map says. `None` for one it did not write.
    pub code: for<'a> fn(&'a str) -> Option<JitCode<'a>>,
    /// Whether its names say where each function starts.
    pub starts: bool,
}

pub enum Setting {
    /// What uhr sets the variable to, when it is not set.
    Value(&'static str),
    /// Options uhr adds to the variable's, each with the options that do
    /// its work instead. One that is there already, or turned off with
    /// `--no-`, is left alone. `split` reads the options of a value.
    Options {
        wanted: &'static [&'static [&'static str]],
        split: fn(&str) -> Vec<String>,
    },
}

pub static RUNTIMES: &[&dyn Runtime] = &[
    &python::Python,
    &node::Node,
    &bun::Bun,
    &ruby::Ruby,
    &php::Php,
    &lua::Lua,
    &jvm::Jvm,
];

/// The runtime a binary is, by its file name.
pub fn binary_runtime(file: &str) -> Option<&'static str> {
    RUNTIMES
        .iter()
        .find(|runtime| runtime.is_binary(file))
        .map(|runtime| runtime.name())
}

/// What a runtime's perf map says about a piece of the code it compiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JitCode<'a> {
    pub runtime: &'static str,
    /// The program's function, or `None` for the runtime's own code, such as
    /// V8's builtins.
    pub function: Option<JitFunction<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JitFunction<'a> {
    /// `None` for an anonymous function.
    pub name: Option<&'a str>,
    pub file: &'a str,
    /// Where it starts, as `line` or `line:column`, when the runtime says.
    pub start: Option<&'a str>,
}

/// Whether functions of `runtime` that share a name and file are told apart
/// by where they start. Not those of a runtime whose perf maps don't say,
/// which group by name alone, so that its maps and its interpreter's frames
/// name a function alike.
pub fn starts_tell_apart(runtime: &str) -> bool {
    RUNTIMES
        .iter()
        .find(|r| r.name() == runtime)
        .and_then(|r| r.perf_maps())
        .is_none_or(|maps| maps.starts)
}

/// Reads a name from a perf map. `None` for one no runtime uhr knows wrote.
pub fn jit_code(name: &str) -> Option<JitCode<'_>> {
    RUNTIMES
        .iter()
        .filter_map(|runtime| runtime.perf_maps())
        .find_map(|maps| (maps.code)(name))
}

/// What to add to a target's environment, read with `get`, so that runtimes
/// write perf maps, unless `add` is false, and the runtimes whose maps are on
/// then. A variable that is set already is left alone, unless it holds
/// options to add to.
pub fn environment(
    get: impl Fn(&str) -> Option<OsString>,
    add: bool,
) -> (Vec<(&'static str, OsString)>, Vec<String>) {
    let mut set = Vec::new();
    let mut on = Vec::new();
    for runtime in RUNTIMES {
        let Some(maps) = runtime.perf_maps() else {
            continue;
        };
        let current = get(maps.variable);
        let value = match (current, &maps.setting) {
            (Some(current), _) if !add => current,
            (None, _) if !add => continue,
            (Some(current), Setting::Value(_)) => current,
            (None, Setting::Value(value)) => {
                set.push((maps.variable, value.into()));
                value.into()
            }
            (current, Setting::Options { wanted, split }) => {
                let mut value = current.unwrap_or_default();
                let present = split(&value.to_string_lossy());
                let missing: Vec<&str> = wanted
                    .iter()
                    .filter(|alternatives| !has(&present, alternatives))
                    .map(|alternatives| alternatives[0])
                    .collect();
                for option in &missing {
                    if !value.is_empty() {
                        value.push(" ");
                    }
                    value.push(option);
                }
                if !missing.is_empty() {
                    set.push((maps.variable, value.clone()));
                }
                value
            }
        };
        if (maps.on)(&value.to_string_lossy()) {
            on.push(runtime.name().to_owned());
        }
    }
    (set, on)
}

/// Whether `present` holds one of `alternatives`, or turns one off.
fn has(present: &[String], alternatives: &[&str]) -> bool {
    present.iter().any(|option| {
        let option = match option.strip_prefix("--no-") {
            Some(name) => format!("--{name}"),
            None => option.clone(),
        };
        alternatives.contains(&option.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording::Mapping;

    fn with(variables: &[(&str, &str)]) -> (Vec<(&'static str, String)>, Vec<String>) {
        environment_of(variables, true)
    }

    fn environment_of(
        variables: &[(&str, &str)],
        add: bool,
    ) -> (Vec<(&'static str, String)>, Vec<String>) {
        let (set, on) = environment(
            |name| {
                variables
                    .iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| v.into())
            },
            add,
        );
        let set = set
            .into_iter()
            .map(|(n, v)| (n, v.to_string_lossy().into_owned()))
            .collect();
        (set, on)
    }

    #[test]
    fn turns_on_every_runtime_by_default() {
        let (set, on) = with(&[]);
        assert_eq!(
            set,
            [
                ("PYTHONPERFSUPPORT", "1".to_owned()),
                (
                    "NODE_OPTIONS",
                    "--perf-basic-prof --interpreted-frames-native-stack".to_owned()
                ),
            ]
        );
        assert_eq!(on, ["python", "node"]);
    }

    #[test]
    fn keeps_what_the_user_set() {
        let (set, on) = with(&[
            ("PYTHONPERFSUPPORT", "0"),
            ("NODE_OPTIONS", "--max-old-space-size=4096"),
        ]);
        assert_eq!(
            set,
            [(
                "NODE_OPTIONS",
                "--max-old-space-size=4096 --perf-basic-prof --interpreted-frames-native-stack"
                    .to_owned()
            )]
        );
        assert_eq!(on, ["node"]);

        let (set, on) = with(&[
            ("PYTHONPERFSUPPORT", "2"),
            ("NODE_OPTIONS", "--perf-basic-prof"),
        ]);
        assert_eq!(
            set,
            [(
                "NODE_OPTIONS",
                "--perf-basic-prof --interpreted-frames-native-stack".to_owned()
            )]
        );
        assert_eq!(on, ["python", "node"]);
    }

    #[test]
    fn adds_no_option_that_is_set_or_turned_off() {
        let options = "--perf_basic_prof_only_functions --no-interpreted-frames-native-stack";
        let (set, on) = with(&[("PYTHONPERFSUPPORT", "1"), ("NODE_OPTIONS", options)]);
        assert!(set.is_empty(), "{set:?}");
        assert_eq!(on, ["python", "node"]);

        let (set, on) = with(&[
            ("PYTHONPERFSUPPORT", "1"),
            ("NODE_OPTIONS", "--perf-basic-prof --no-perf-basic-prof"),
        ]);
        assert_eq!(
            set,
            [(
                "NODE_OPTIONS",
                "--perf-basic-prof --no-perf-basic-prof --interpreted-frames-native-stack"
                    .to_owned()
            )]
        );
        assert_eq!(on, ["python"]);
    }

    #[test]
    fn reads_quoted_node_options() {
        let (set, on) = with(&[
            ("PYTHONPERFSUPPORT", "1"),
            (
                "NODE_OPTIONS",
                r#""--no-perf-basic-prof" "--interpreted-frames-native-stack""#,
            ),
        ]);
        assert!(set.is_empty(), "{set:?}");
        assert_eq!(on, ["python"]);
        let (_, on) = environment_of(&[("NODE_OPTIONS", r#""--perf-basic-prof""#)], false);
        assert_eq!(on, ["node"]);
    }

    #[test]
    fn only_reports_what_is_on_when_told_not_to_add() {
        let (set, on) = environment_of(&[("PYTHONPERFSUPPORT", "1")], false);
        assert!(set.is_empty());
        assert_eq!(on, ["python"]);
    }

    /// A process that maps this test's own program under other names.
    struct Renamed(Vec<Mapping>);

    impl Renamed {
        fn mapping(paths: &[&str]) -> Self {
            let mapping = |path: &&str| Mapping {
                pid: Some(1),
                start: 0x40_0000,
                end: 0x40_1000,
                file_offset: 0,
                path: (*path).to_owned(),
                build_id: None,
                time_ns: None,
            };
            Self(paths.iter().map(mapping).collect())
        }
    }

    impl Memory for Renamed {
        fn read(&self, _address: u64, _into: &mut [u8]) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    impl Process for Renamed {
        fn mappings(&self) -> &[Mapping] {
            &self.0
        }
        fn file(&self, _mapping: &Mapping) -> io::Result<Vec<u8>> {
            fs::read(env::current_exe()?)
        }
        fn memory(&self) -> &dyn Memory {
            self
        }
    }

    #[test]
    fn says_what_a_runtimes_file_lacks_and_when_to_look_again() {
        assert!(interpreter(&Renamed::mapping(&[])).unwrap().is_none());
        assert!(
            interpreter(&Renamed::mapping(&["/bin/sh"]))
                .unwrap()
                .is_none()
        );

        let error = interpreter(&Renamed::mapping(&["/opt/php"])).err().unwrap();
        assert_eq!(
            error.to_string(),
            "/opt/php names no executor_globals, by which uhr finds the frames of php"
        );
        assert_eq!(error.retry(), Retry::OnceItMapsMore);

        // Of two that can't be read, the one that is worth another look.
        let both = Renamed::mapping(&["/opt/lua5.4", "/opt/php"]);
        let error = interpreter(&both).err().unwrap();
        assert!(
            matches!(error, Error::Missing { runtime: "php", .. }),
            "{error}"
        );
    }

    #[test]
    fn tells_runtimes_by_their_binaries() {
        assert_eq!(binary_runtime("python3.12"), Some("python"));
        assert_eq!(binary_runtime("libpython3.13.so.1.0"), Some("python"));
        assert_eq!(binary_runtime("Python"), Some("python"));
        assert_eq!(binary_runtime("node"), Some("node"));
        assert_eq!(binary_runtime("libnode.so.115"), Some("node"));
        assert_eq!(binary_runtime("libnode.127.dylib"), Some("node"));
        assert_eq!(binary_runtime("libruby-3.2.so.3.2"), Some("ruby"));
        assert_eq!(binary_runtime("php8.3"), Some("php"));
        assert_eq!(binary_runtime("bun"), Some("bun"));
        assert_eq!(binary_runtime("lua5.4"), Some("lua"));
        assert_eq!(binary_runtime("libjvm.so"), Some("java"));
        assert_eq!(binary_runtime("nodemon"), None);
    }
}
