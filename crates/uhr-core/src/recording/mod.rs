mod interner;
mod manifest;
pub mod staging;
pub(crate) mod table;

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use arrow_schema::ArrowError;
use parquet::errors::ParquetError;
use serde::{Deserialize, Serialize};

pub use interner::Interner;
pub use manifest::*;
use table::{Column, Rows, Table, check_rows, read_rows, write_rows};

const MANIFEST: &str = "manifest.json";

type Result<T, E = Error> = std::result::Result<T, E>;

/// Why a recording could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "{} has no {MANIFEST}: it is not a recording, or the recording did not finish",
        .0.display()
    )]
    NotARecording(PathBuf),
    #[error(
        "{} has format version {found}, this build reads version {FORMAT_VERSION}",
        .path.display()
    )]
    FormatVersion { path: PathBuf, found: u32 },
    /// The files can be read, but break the format.
    #[error("invalid recording {}: {reason}", .path.display())]
    Invalid { path: PathBuf, reason: String },
    #[error("{action} {}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("{action} {}", .path.display())]
    Parquet {
        action: &'static str,
        path: PathBuf,
        source: ParquetError,
    },
    #[error("{action} {}", .path.display())]
    Arrow {
        action: &'static str,
        path: PathBuf,
        source: ArrowError,
    },
    #[error("{action} {}", .path.display())]
    Manifest {
        action: &'static str,
        path: PathBuf,
        source: serde_json::Error,
    },
}

/// Each returns a `map_err` argument that adds what was being done to which
/// file.
impl Error {
    pub(crate) fn io(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Self {
        let path = path.to_owned();
        move |source| Self::Io {
            action,
            path,
            source,
        }
    }

    pub(crate) fn parquet(action: &'static str, path: &Path) -> impl FnOnce(ParquetError) -> Self {
        let path = path.to_owned();
        move |source| Self::Parquet {
            action,
            path,
            source,
        }
    }

    pub(crate) fn arrow(action: &'static str, path: &Path) -> impl FnOnce(ArrowError) -> Self {
        let path = path.to_owned();
        move |source| Self::Arrow {
            action,
            path,
            source,
        }
    }

    fn manifest(action: &'static str, path: &Path) -> impl FnOnce(serde_json::Error) -> Self {
        let path = path.to_owned();
        move |source| Self::Manifest {
            action,
            path,
            source,
        }
    }
}

/// One finished profiling session. Ids are positions in their tables, and
/// `read` checks every reference, so code holding a `Recording` can index
/// without checks.
#[derive(Debug, Clone, PartialEq)]
pub struct Recording {
    pub manifest: Manifest,
    pub threads: Vec<Thread>,
    pub thread_names: Vec<ThreadName>,
    pub mappings: Vec<Mapping>,
    pub frames: Vec<Frame>,
    /// Frame ids, leaf first.
    pub stacks: Vec<Vec<u32>>,
    pub samples: Vec<Sample>,
    pub page_faults: Vec<FaultSample>,
    pub off_cpu: Vec<OffCPUInterval>,
    /// Sorted by start, and not overlapping.
    pub kernel_symbols: Vec<KernelSymbol>,
    /// Sorted by pid and start, and not overlapping in a process.
    pub jit_symbols: Vec<JitSymbol>,
    pub interpreted_code: Vec<InterpretedCode>,
    pub syscall_calls: Vec<SyscallCalls>,
    /// Sorted by time.
    pub memory: Vec<MemoryReading>,
    pub regions: Vec<MemoryRegion>,
    /// Sorted by time.
    pub region_memory: Vec<RegionMemory>,
    /// Sorted by path, build id and start, and not overlapping in an image.
    pub system_symbols: Vec<SystemSymbol>,
}

/// One lifetime of a thread. The kernel reuses ids, so `(pid, tid)` can
/// repeat; `start_ns` tells the lifetimes apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    pub pid: u32,
    pub tid: u32,
    /// The thread that created this one. `None` if it started before the
    /// recording.
    pub parent_pid: Option<u32>,
    pub parent_tid: Option<u32>,
    /// `None` if the thread started before the recording.
    pub start_ns: Option<u64>,
    /// `None` if the thread outlived the recording, or its exit was not seen.
    pub end_ns: Option<u64>,
    /// The thread its process started with, which on Linux has the pid as
    /// its tid.
    pub main: bool,
}

impl Rows for Thread {
    const FILE: &'static str = "threads.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u32("pid", rows.iter().map(|t| t.pid)),
            Column::u32("tid", rows.iter().map(|t| t.tid)),
            Column::optional_u32("parent_pid", rows.iter().map(|t| t.parent_pid)),
            Column::optional_u32("parent_tid", rows.iter().map(|t| t.parent_tid)),
            Column::optional_u64("start_ns", rows.iter().map(|t| t.start_ns)),
            Column::optional_u64("end_ns", rows.iter().map(|t| t.end_ns)),
            Column::bool("main", rows.iter().map(|t| t.main)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let parent_pid = table.optional_u32("parent_pid")?;
        let parent_tid = table.optional_u32("parent_tid")?;
        let start_ns = table.optional_u64("start_ns")?;
        let end_ns = table.optional_u64("end_ns")?;
        let main = table.added_bool("main")?;
        Ok((0..table.len())
            .map(|i| Thread {
                pid: pid[i],
                tid: tid[i],
                parent_pid: parent_pid[i],
                parent_tid: parent_tid[i],
                start_ns: start_ns[i],
                end_ns: end_ns[i],
                // Recordings from before the column are of Linux.
                main: main[i].unwrap_or(pid[i] == tid[i]),
            })
            .collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadName {
    pub pid: u32,
    pub tid: u32,
    /// `None` if the name was set before the recording.
    pub time_ns: Option<u64>,
    pub name: String,
}

impl Rows for ThreadName {
    const FILE: &'static str = "thread_names.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u32("pid", rows.iter().map(|n| n.pid)),
            Column::u32("tid", rows.iter().map(|n| n.tid)),
            Column::optional_u64("time_ns", rows.iter().map(|n| n.time_ns)),
            Column::string("name", rows.iter().map(|n| n.name.as_str())),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let time_ns = table.optional_u64("time_ns")?;
        let mut name = table.string("name")?;
        Ok((0..table.len())
            .map(|i| ThreadName {
                pid: pid[i],
                tid: tid[i],
                time_ns: time_ns[i],
                name: std::mem::take(&mut name[i]),
            })
            .collect())
    }
}

/// The path of the kernel's own mapping. A module's is its name in
/// brackets, as in `[ext4]`.
pub const KERNEL: &str = "[kernel]";

/// The source of the names of code runtimes compiled.
pub const JIT: &str = "[jit]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// `None` for kernel mappings.
    pub pid: Option<u32>,
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    pub path: String,
    pub build_id: Option<String>,
    pub time_ns: Option<u64>,
}

impl Rows for Mapping {
    const FILE: &'static str = "mappings.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::ids("mapping_id", rows.len()),
            Column::optional_u32("pid", rows.iter().map(|m| m.pid)),
            Column::u64("start", rows.iter().map(|m| m.start)),
            Column::u64("end", rows.iter().map(|m| m.end)),
            Column::u64("file_offset", rows.iter().map(|m| m.file_offset)),
            Column::string("path", rows.iter().map(|m| m.path.as_str())),
            Column::optional_string("build_id", rows.iter().map(|m| m.build_id.as_deref())),
            Column::optional_u64("time_ns", rows.iter().map(|m| m.time_ns)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        table.check_ids("mapping_id")?;
        let pid = table.optional_u32("pid")?;
        let start = table.u64("start")?;
        let end = table.u64("end")?;
        let file_offset = table.u64("file_offset")?;
        let mut path = table.string("path")?;
        let mut build_id = table.optional_string("build_id")?;
        let time_ns = table.optional_u64("time_ns")?;
        Ok((0..table.len())
            .map(|i| Mapping {
                pid: pid[i],
                start: start[i],
                end: end[i],
                file_offset: file_offset[i],
                path: std::mem::take(&mut path[i]),
                build_id: build_id[i].take(),
                time_ns: time_ns[i],
            })
            .collect())
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        for (id, mapping) in rows.iter().enumerate() {
            if mapping.start >= mapping.end {
                return Err(format!("mapping {id} has start >= end"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Frame {
    pub origin: Origin,
    pub address: u64,
    pub mapping: Option<u32>,
    pub file_offset: Option<u64>,
    /// Return addresses point one instruction past the call, so symbol
    /// lookup must step back into the call.
    pub return_address: bool,
    /// For an interpreted frame, the code it ran and where in it.
    pub interpreted: Option<Interpreted>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Interpreted {
    /// Its row in `interpreted_code`.
    pub code: u32,
    /// The line it was at, when the runtime says.
    pub line: Option<u32>,
}

/// Where the code lives, decided from the mappings at record time. Whether
/// a frame got a name is a separate question, answered by symbolization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Binary,
    Kernel,
    /// Code a runtime compiled as it ran, which the runtime named in its
    /// perf map.
    Jit,
    /// Code an interpreter ran, whose frames uhr read from its memory.
    Interpreted,
    /// No known code mapping contains the address.
    Unresolved,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::Binary => "binary",
            Origin::Kernel => "kernel",
            Origin::Jit => "jit",
            Origin::Interpreted => "interpreted",
            Origin::Unresolved => "unresolved",
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        Ok(match value {
            "binary" => Origin::Binary,
            "kernel" => Origin::Kernel,
            "jit" => Origin::Jit,
            "interpreted" => Origin::Interpreted,
            "unresolved" => Origin::Unresolved,
            _ => return Err(format!("unknown frame origin {value:?}")),
        })
    }
}

impl Rows for Frame {
    const FILE: &'static str = "frames.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        let interpreted = || rows.iter().map(|f| f.interpreted);
        vec![
            Column::ids("frame_id", rows.len()),
            Column::string("origin", rows.iter().map(|f| f.origin.as_str())),
            Column::u64("address", rows.iter().map(|f| f.address)),
            Column::optional_u32("mapping_id", rows.iter().map(|f| f.mapping)),
            Column::optional_u64("file_offset", rows.iter().map(|f| f.file_offset)),
            Column::bool("return_address", rows.iter().map(|f| f.return_address)),
            Column::optional_u32("code_id", interpreted().map(|i| Some(i?.code))),
            Column::optional_u32("line", interpreted().map(|i| i?.line)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        table.check_ids("frame_id")?;
        let origin = table.string("origin")?;
        let address = table.u64("address")?;
        let mapping = table.optional_u32("mapping_id")?;
        let file_offset = table.optional_u64("file_offset")?;
        let return_address = table.bool("return_address")?;
        let code = table.optional_u32("code_id")?;
        let line = table.optional_u32("line")?;
        (0..table.len())
            .map(|i| {
                Ok(Frame {
                    origin: Origin::parse(&origin[i]).map_err(|reason| table.invalid(reason))?,
                    address: address[i],
                    mapping: mapping[i],
                    file_offset: file_offset[i],
                    return_address: return_address[i],
                    interpreted: code[i].map(|code| Interpreted {
                        code,
                        line: line[i],
                    }),
                })
            })
            .collect()
    }

    fn check(rows: &[Self], recording: &Recording) -> Result<(), String> {
        for (id, frame) in rows.iter().enumerate() {
            if let Some(mapping) = frame.mapping {
                check_id("frame", id, "mapping", mapping, recording.mappings.len())?;
            }
            if (frame.origin == Origin::Interpreted) != frame.interpreted.is_some() {
                return Err(format!(
                    "frame {id} must have interpreted code if and only if it is interpreted"
                ));
            }
            if let Some(interpreted) = frame.interpreted {
                let code = recording.interpreted_code.len();
                check_id("frame", id, "interpreted code", interpreted.code, code)?;
            }
        }
        Ok(())
    }
}

/// A stack: the ids of its frames, leaf first.
impl Rows for Vec<u32> {
    const FILE: &'static str = "stacks.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::ids("stack_id", rows.len()),
            Column::u32_lists("frame_ids", rows.iter().map(Vec::as_slice)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        table.check_ids("stack_id")?;
        table.u32_lists("frame_ids")
    }

    fn check(rows: &[Self], recording: &Recording) -> Result<(), String> {
        for (id, stack) in rows.iter().enumerate() {
            if stack.is_empty() {
                return Err(format!("stack {id} has no frames"));
            }
            for &frame in stack {
                check_id("stack", id, "frame", frame, recording.frames.len())?;
            }
        }
        Ok(())
    }
}

/// Code a runtime compiled, as its perf map named it while recording. Only
/// the code frames fall in is kept: the map can be gone later, or belong to
/// a later process with the same pid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JitSymbol {
    pub pid: u32,
    pub start: u64,
    /// Exclusive.
    pub end: u64,
    pub name: String,
}

impl Rows for JitSymbol {
    const FILE: &'static str = "jit_symbols.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u32("pid", rows.iter().map(|s| s.pid)),
            Column::u64("start", rows.iter().map(|s| s.start)),
            Column::u64("end", rows.iter().map(|s| s.end)),
            Column::string("name", rows.iter().map(|s| s.name.as_str())),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let pid = table.u32("pid")?;
        let start = table.u64("start")?;
        let end = table.u64("end")?;
        let mut name = table.string("name")?;
        Ok((0..table.len())
            .map(|i| JitSymbol {
                pid: pid[i],
                start: start[i],
                end: end[i],
                name: std::mem::take(&mut name[i]),
            })
            .collect())
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        let unsorted = "is not after the one before it in pid and address";
        check_ranges("JIT symbol", rows, |s| (s.pid, s.start, s.end), unsorted)
    }
}

/// Code an interpreter ran, as uhr read it from the process's memory while
/// recording, the only time it could.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpretedCode {
    pub pid: u32,
    pub runtime: String,
    /// Where the runtime kept it.
    pub address: u64,
    /// `None` if it could not be read, as when the process freed it first.
    pub name: Option<String>,
    pub file: Option<String>,
    pub first_line: Option<u32>,
    pub first_column: Option<u32>,
}

impl Rows for InterpretedCode {
    const FILE: &'static str = "interpreted_code.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::ids("code_id", rows.len()),
            Column::u32("pid", rows.iter().map(|c| c.pid)),
            Column::string("runtime", rows.iter().map(|c| c.runtime.as_str())),
            Column::u64("address", rows.iter().map(|c| c.address)),
            Column::optional_string("name", rows.iter().map(|c| c.name.as_deref())),
            Column::optional_string("file", rows.iter().map(|c| c.file.as_deref())),
            Column::optional_u32("first_line", rows.iter().map(|c| c.first_line)),
            Column::optional_u32("first_column", rows.iter().map(|c| c.first_column)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        table.check_ids("code_id")?;
        let pid = table.u32("pid")?;
        let mut runtime = table.string("runtime")?;
        let address = table.u64("address")?;
        let mut name = table.optional_string("name")?;
        let mut file = table.optional_string("file")?;
        let first_line = table.optional_u32("first_line")?;
        let first_column = table.optional_u32("first_column")?;
        Ok((0..table.len())
            .map(|i| InterpretedCode {
                pid: pid[i],
                runtime: std::mem::take(&mut runtime[i]),
                address: address[i],
                name: name[i].take(),
                file: file[i].take(),
                first_line: first_line[i],
                first_column: first_column[i],
            })
            .collect())
    }
}

/// The calls a thread made to one syscall, under one name, that returned in
/// one interval of the capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallCalls {
    pub pid: u32,
    pub tid: u32,
    /// The thread's name when the calls returned: a thread renamed during
    /// the capture has rows for each name. `None` in a recording from before
    /// uhr kept it.
    pub thread_name: Option<String>,
    /// The syscall's number, in the table of the recording's architecture.
    pub number: u32,
    /// `None` for a number that table has no name for.
    pub name: Option<String>,
    /// Where on the recording's clock the interval starts that the calls
    /// returned in, which lasts the eBPF collector's `call_interval_ns`.
    /// `None` in a recording from before uhr counted by interval, where the
    /// calls are those of the whole capture.
    pub interval_start_ns: Option<u64>,
    /// Calls that returned in the interval.
    pub calls: u64,
    /// Their time from entry to exit, on CPU or not.
    pub time_ns: u64,
    /// The returned calls by time: bucket `i` counts those of at least
    /// `2^i` ns and less than `2^(i + 1)`, and the last one also every longer
    /// call.
    pub latency: Vec<u64>,
    /// The time so far of a call the thread was still in when the capture
    /// ended. `None` if it was in none.
    pub unfinished_ns: Option<u64>,
}

impl Rows for SyscallCalls {
    const FILE: &'static str = "syscall_calls.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u32("pid", rows.iter().map(|c| c.pid)),
            Column::u32("tid", rows.iter().map(|c| c.tid)),
            Column::optional_string("thread_name", rows.iter().map(|c| c.thread_name.as_deref())),
            Column::u32("number", rows.iter().map(|c| c.number)),
            Column::optional_string("name", rows.iter().map(|c| c.name.as_deref())),
            Column::optional_u64(
                "interval_start_ns",
                rows.iter().map(|c| c.interval_start_ns),
            ),
            Column::u64("calls", rows.iter().map(|c| c.calls)),
            Column::u64("time_ns", rows.iter().map(|c| c.time_ns)),
            Column::u64_lists("latency", rows.iter().map(|c| c.latency.as_slice())),
            Column::optional_u64("unfinished_ns", rows.iter().map(|c| c.unfinished_ns)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let mut thread_name = table.added_string("thread_name")?;
        let number = table.u32("number")?;
        let mut name = table.optional_string("name")?;
        let interval_start_ns = table.added_u64("interval_start_ns")?;
        let calls = table.u64("calls")?;
        let time_ns = table.u64("time_ns")?;
        let mut latency = table.u64_lists("latency")?;
        let unfinished_ns = table.optional_u64("unfinished_ns")?;
        Ok((0..table.len())
            .map(|i| SyscallCalls {
                pid: pid[i],
                tid: tid[i],
                thread_name: thread_name[i].take(),
                number: number[i],
                name: name[i].take(),
                interval_start_ns: interval_start_ns[i],
                calls: calls[i],
                time_ns: time_ns[i],
                latency: std::mem::take(&mut latency[i]),
                unfinished_ns: unfinished_ns[i],
            })
            .collect())
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        for (index, calls) in rows.iter().enumerate() {
            let by_latency: u64 = calls.latency.iter().sum();
            if by_latency != calls.calls {
                return Err(format!(
                    "syscall calls {index} has {} calls, but {by_latency} by latency",
                    calls.calls
                ));
            }
        }
        Ok(())
    }
}

/// How much memory a process had when it was read, in the kernel's counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryReading {
    pub time_ns: u64,
    pub pid: u32,
    /// Resident in RAM: memory of the process's own, such as its heap and
    /// stacks, pages of files it mapped, and shared memory.
    pub rss_anon_bytes: u64,
    pub rss_file_bytes: u64,
    pub rss_shmem_bytes: u64,
    /// Its own memory the kernel moved out to swap.
    pub swap_bytes: u64,
    /// The most it had resident since it started, or last exec'd, as the
    /// kernel tracks it, between readings too.
    pub peak_rss_bytes: u64,
    /// What macOS counts against the process: its own memory that is not a
    /// clean page of a file, resident or compressed. `None` on Linux, which
    /// does not count it.
    pub footprint_bytes: Option<u64>,
}

impl MemoryReading {
    pub fn rss_bytes(&self) -> u64 {
        self.rss_anon_bytes + self.rss_file_bytes + self.rss_shmem_bytes
    }
}

impl Rows for MemoryReading {
    const FILE: &'static str = "memory.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u64("time_ns", rows.iter().map(|m| m.time_ns)),
            Column::u32("pid", rows.iter().map(|m| m.pid)),
            Column::u64("rss_anon_bytes", rows.iter().map(|m| m.rss_anon_bytes)),
            Column::u64("rss_file_bytes", rows.iter().map(|m| m.rss_file_bytes)),
            Column::u64("rss_shmem_bytes", rows.iter().map(|m| m.rss_shmem_bytes)),
            Column::u64("swap_bytes", rows.iter().map(|m| m.swap_bytes)),
            Column::u64("peak_rss_bytes", rows.iter().map(|m| m.peak_rss_bytes)),
            Column::optional_u64("footprint_bytes", rows.iter().map(|m| m.footprint_bytes)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let time_ns = table.u64("time_ns")?;
        let pid = table.u32("pid")?;
        let rss_anon_bytes = table.u64("rss_anon_bytes")?;
        let rss_file_bytes = table.u64("rss_file_bytes")?;
        let rss_shmem_bytes = table.u64("rss_shmem_bytes")?;
        let swap_bytes = table.u64("swap_bytes")?;
        let peak_rss_bytes = table.u64("peak_rss_bytes")?;
        let footprint_bytes = table.added_u64("footprint_bytes")?;
        Ok((0..table.len())
            .map(|i| MemoryReading {
                time_ns: time_ns[i],
                pid: pid[i],
                rss_anon_bytes: rss_anon_bytes[i],
                rss_file_bytes: rss_file_bytes[i],
                rss_shmem_bytes: rss_shmem_bytes[i],
                swap_bytes: swap_bytes[i],
                peak_rss_bytes: peak_rss_bytes[i],
                footprint_bytes: footprint_bytes[i],
            })
            .collect())
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        check_times("memory reading", rows, |m| m.time_ns)
    }
}

/// A region of a process's memory, as the kernel reported mapping it. A
/// region that grew in place, as a heap or a stack does, is one, as far as
/// it reached. The kernel does not report unmapping one, so a region holds
/// its addresses until a later one maps over them, or its process execs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegion {
    pub pid: u32,
    pub start: u64,
    /// Exclusive.
    pub end: u64,
    /// As in `r-xp`: whether it can be read, written and run, and `p` for
    /// private or `s` for shared.
    pub permissions: String,
    pub file_offset: u64,
    /// The file mapped, or the kernel's name for the region, as `[heap]`,
    /// or the name its process gave it, as `[anon:name]`. `None` for memory
    /// that maps no file and has no name.
    pub path: Option<String>,
    pub kind: RegionKind,
    /// When it was mapped. `None` if before the recording.
    pub time_ns: Option<u64>,
    /// When a later region took its place, its process changed or took
    /// away its name, or its process exec'd. `None` if it held its addresses still, as far as the
    /// recording knows.
    pub unmapped_ns: Option<u64>,
}

/// How much memory a process had resident, and in swap, in its regions of
/// one kind and name, when read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionMemory {
    pub time_ns: u64,
    pub pid: u32,
    pub kind: RegionKind,
    /// The name the process gave the memory, as `[anon:name]`. `None` for
    /// memory it gave none.
    pub name: Option<String>,
    pub rss_bytes: u64,
    pub swap_bytes: u64,
}

/// What a region of memory is, from how it was mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    /// The heap the program grows with `brk`, where malloc starts.
    Heap,
    /// The main thread's stack. Other threads' are anonymous memory.
    Stack,
    /// Memory of the process's own that maps no file, as what malloc maps
    /// for large or per-thread allocations, a runtime's garbage-collected
    /// heap, and threads' stacks.
    Anonymous,
    /// Anonymous memory that can run code, as what a JIT compiles into.
    AnonymousCode,
    /// Memory shared with other processes, as shared memory and files in
    /// memory.
    Shared,
    /// A file's code.
    Code,
    /// The rest of a file mapped: its data, or a file mapped to be read.
    File,
    /// What the kernel maps into every process, as `[vdso]`.
    Kernel,
}

impl RegionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RegionKind::Heap => "heap",
            RegionKind::Stack => "stack",
            RegionKind::Anonymous => "anonymous",
            RegionKind::AnonymousCode => "anonymous_code",
            RegionKind::Shared => "shared",
            RegionKind::Code => "code",
            RegionKind::File => "file",
            RegionKind::Kernel => "kernel",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        Ok(match value {
            "heap" => RegionKind::Heap,
            "stack" => RegionKind::Stack,
            "anonymous" => RegionKind::Anonymous,
            "anonymous_code" => RegionKind::AnonymousCode,
            "shared" => RegionKind::Shared,
            "code" => RegionKind::Code,
            "file" => RegionKind::File,
            "kernel" => RegionKind::Kernel,
            _ => return Err(format!("unknown kind of memory region {value:?}")),
        })
    }
}

impl Rows for MemoryRegion {
    const FILE: &'static str = "regions.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u32("pid", rows.iter().map(|r| r.pid)),
            Column::u64("start", rows.iter().map(|r| r.start)),
            Column::u64("end", rows.iter().map(|r| r.end)),
            Column::string("permissions", rows.iter().map(|r| r.permissions.as_str())),
            Column::u64("file_offset", rows.iter().map(|r| r.file_offset)),
            Column::optional_string("path", rows.iter().map(|r| r.path.as_deref())),
            Column::string("kind", rows.iter().map(|r| r.kind.as_str())),
            Column::optional_u64("time_ns", rows.iter().map(|r| r.time_ns)),
            Column::optional_u64("unmapped_ns", rows.iter().map(|r| r.unmapped_ns)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let pid = table.u32("pid")?;
        let start = table.u64("start")?;
        let end = table.u64("end")?;
        let mut permissions = table.string("permissions")?;
        let file_offset = table.u64("file_offset")?;
        let mut path = table.optional_string("path")?;
        let kind = table.string("kind")?;
        let time_ns = table.optional_u64("time_ns")?;
        let unmapped_ns = table.optional_u64("unmapped_ns")?;
        (0..table.len())
            .map(|i| {
                Ok(MemoryRegion {
                    pid: pid[i],
                    start: start[i],
                    end: end[i],
                    permissions: std::mem::take(&mut permissions[i]),
                    file_offset: file_offset[i],
                    path: path[i].take(),
                    kind: RegionKind::parse(&kind[i]).map_err(|reason| table.invalid(reason))?,
                    time_ns: time_ns[i],
                    unmapped_ns: unmapped_ns[i],
                })
            })
            .collect()
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        for (index, region) in rows.iter().enumerate() {
            if region.start >= region.end {
                return Err(format!("memory region {index} has start >= end"));
            }
            if let Some(unmapped) = region.unmapped_ns
                && unmapped < region.time_ns.unwrap_or(0)
            {
                return Err(format!(
                    "memory region {index} was unmapped before it was mapped"
                ));
            }
        }
        Ok(())
    }
}

impl Rows for RegionMemory {
    const FILE: &'static str = "region_memory.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u64("time_ns", rows.iter().map(|r| r.time_ns)),
            Column::u32("pid", rows.iter().map(|r| r.pid)),
            Column::string("kind", rows.iter().map(|r| r.kind.as_str())),
            Column::optional_string("name", rows.iter().map(|r| r.name.as_deref())),
            Column::u64("rss_bytes", rows.iter().map(|r| r.rss_bytes)),
            Column::u64("swap_bytes", rows.iter().map(|r| r.swap_bytes)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let time_ns = table.u64("time_ns")?;
        let pid = table.u32("pid")?;
        let kind = table.string("kind")?;
        let mut name = table.optional_string("name")?;
        let rss_bytes = table.u64("rss_bytes")?;
        let swap_bytes = table.u64("swap_bytes")?;
        (0..table.len())
            .map(|i| {
                Ok(RegionMemory {
                    time_ns: time_ns[i],
                    pid: pid[i],
                    kind: RegionKind::parse(&kind[i]).map_err(|reason| table.invalid(reason))?,
                    name: name[i].take(),
                    rss_bytes: rss_bytes[i],
                    swap_bytes: swap_bytes[i],
                })
            })
            .collect()
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        check_times("region memory reading", rows, |r| r.time_ns)
    }
}

/// A function of the system's own code, which an update of the system
/// replaces, as the image's file or the dyld shared cache had it while
/// recording. Only the ones frames fall in are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemSymbol {
    /// The image, as in its mappings.
    pub path: String,
    pub build_id: Option<String>,
    /// Where its code is, end exclusive, as frames' `file_offset` counts:
    /// on macOS from the start of the image's `__TEXT` segment, so `start`
    /// is also where it starts relative to the image's base.
    pub start: u64,
    pub end: u64,
    /// `None` for a function the image has no name for.
    pub name: Option<String>,
}

impl Rows for SystemSymbol {
    const FILE: &'static str = "system_symbols.parquet";
    const ADDED: bool = true;

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::string("path", rows.iter().map(|s| s.path.as_str())),
            Column::optional_string("build_id", rows.iter().map(|s| s.build_id.as_deref())),
            Column::u64("start", rows.iter().map(|s| s.start)),
            Column::u64("end", rows.iter().map(|s| s.end)),
            Column::optional_string("name", rows.iter().map(|s| s.name.as_deref())),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let mut path = table.string("path")?;
        let mut build_id = table.optional_string("build_id")?;
        let start = table.u64("start")?;
        let end = table.u64("end")?;
        let mut name = table.optional_string("name")?;
        Ok((0..table.len())
            .map(|i| SystemSymbol {
                path: std::mem::take(&mut path[i]),
                build_id: build_id[i].take(),
                start: start[i],
                end: end[i],
                name: name[i].take(),
            })
            .collect())
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        let unsorted = "is not after the one before it in image and address";
        check_ranges(
            "system symbol",
            rows,
            |s| ((s.path.as_str(), s.build_id.as_deref()), s.start, s.end),
            unsorted,
        )
    }
}

/// A kernel function or BPF program, as the kernel listed it while
/// recording. Only the ones kernel frames fall in are kept: the kernel
/// moves on every boot, so its symbols cannot be read again later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelSymbol {
    pub start: u64,
    /// Exclusive: where the next function starts, or the mapping ends.
    pub end: u64,
    pub name: String,
    /// `None` for the kernel itself, as in `ext4` for a module, or `bpf`.
    pub module: Option<String>,
}

impl Rows for KernelSymbol {
    const FILE: &'static str = "kernel_symbols.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u64("start", rows.iter().map(|s| s.start)),
            Column::u64("end", rows.iter().map(|s| s.end)),
            Column::string("name", rows.iter().map(|s| s.name.as_str())),
            Column::optional_string("module", rows.iter().map(|s| s.module.as_deref())),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let start = table.u64("start")?;
        let end = table.u64("end")?;
        let mut name = table.string("name")?;
        let mut module = table.optional_string("module")?;
        Ok((0..table.len())
            .map(|i| KernelSymbol {
                start: start[i],
                end: end[i],
                name: std::mem::take(&mut name[i]),
                module: module[i].take(),
            })
            .collect())
    }

    fn check(rows: &[Self], _: &Recording) -> Result<(), String> {
        let unsorted = "starts before the one before it ends";
        check_ranges("kernel symbol", rows, |s| ((), s.start, s.end), unsorted)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub time_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub cpu: Option<u32>,
    pub mode: Mode,
    /// `None` for CPU time whose stack no sampler saw: on macOS, what a
    /// thread used that no poll found it running for.
    pub stack: Option<u32>,
    pub cpu_ns: u64,
}

/// A sample of the page faults a thread took: its stack at one, which
/// stands for `faults` of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultSample {
    pub time_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub cpu: Option<u32>,
    /// What the fault came from: user code, or the kernel, as when a
    /// syscall copied to or from the process's memory.
    pub mode: Mode,
    pub stack: u32,
    pub faults: u64,
    /// Where the fault was: the memory touched.
    pub address: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    User,
    Kernel,
    /// Hypervisor, guest or a CPU mode perf did not report.
    Unknown,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::User => "user",
            Mode::Kernel => "kernel",
            Mode::Unknown => "unknown",
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        Ok(match value {
            "user" => Mode::User,
            "kernel" => Mode::Kernel,
            "unknown" => Mode::Unknown,
            _ => return Err(format!("unknown mode {value:?}")),
        })
    }
}

impl Rows for Sample {
    const FILE: &'static str = "samples.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u64("time_ns", rows.iter().map(|s| s.time_ns)),
            Column::u32("pid", rows.iter().map(|s| s.pid)),
            Column::u32("tid", rows.iter().map(|s| s.tid)),
            Column::optional_u32("cpu", rows.iter().map(|s| s.cpu)),
            Column::string("mode", rows.iter().map(|s| s.mode.as_str())),
            Column::optional_u32("stack_id", rows.iter().map(|s| s.stack)),
            Column::u64("cpu_ns", rows.iter().map(|s| s.cpu_ns)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let time_ns = table.u64("time_ns")?;
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let cpu = table.optional_u32("cpu")?;
        let mode = table.string("mode")?;
        let stack = table.optional_u32("stack_id")?;
        let cpu_ns = table.u64("cpu_ns")?;
        (0..table.len())
            .map(|i| {
                Ok(Sample {
                    time_ns: time_ns[i],
                    pid: pid[i],
                    tid: tid[i],
                    cpu: cpu[i],
                    mode: Mode::parse(&mode[i]).map_err(|reason| table.invalid(reason))?,
                    stack: stack[i],
                    cpu_ns: cpu_ns[i],
                })
            })
            .collect()
    }

    fn check(rows: &[Self], recording: &Recording) -> Result<(), String> {
        for (index, sample) in rows.iter().enumerate() {
            if let Some(stack) = sample.stack {
                check_id("sample", index, "stack", stack, recording.stacks.len())?;
            }
        }
        Ok(())
    }
}

impl Rows for FaultSample {
    const FILE: &'static str = "page_faults.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        vec![
            Column::u64("time_ns", rows.iter().map(|f| f.time_ns)),
            Column::u32("pid", rows.iter().map(|f| f.pid)),
            Column::u32("tid", rows.iter().map(|f| f.tid)),
            Column::optional_u32("cpu", rows.iter().map(|f| f.cpu)),
            Column::string("mode", rows.iter().map(|f| f.mode.as_str())),
            Column::u32("stack_id", rows.iter().map(|f| f.stack)),
            Column::u64("faults", rows.iter().map(|f| f.faults)),
            Column::u64("address", rows.iter().map(|f| f.address)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let time_ns = table.u64("time_ns")?;
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let cpu = table.optional_u32("cpu")?;
        let mode = table.string("mode")?;
        let stack = table.u32("stack_id")?;
        let faults = table.u64("faults")?;
        let address = table.u64("address")?;
        (0..table.len())
            .map(|i| {
                Ok(FaultSample {
                    time_ns: time_ns[i],
                    pid: pid[i],
                    tid: tid[i],
                    cpu: cpu[i],
                    mode: Mode::parse(&mode[i]).map_err(|reason| table.invalid(reason))?,
                    stack: stack[i],
                    faults: faults[i],
                    address: address[i],
                })
            })
            .collect()
    }

    fn check(rows: &[Self], recording: &Recording) -> Result<(), String> {
        let stacks = recording.stacks.len();
        for (index, sample) in rows.iter().enumerate() {
            check_id("page-fault sample", index, "stack", sample.stack, stacks)?;
        }
        Ok(())
    }
}

/// A time a thread spent off CPU, from the moment it was switched out to the
/// moment it was switched back in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffCPUInterval {
    pub start_ns: u64,
    pub end_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub state: ThreadState,
    /// Where it was switched out. `None` if its stack was not recorded.
    pub stack: Option<u32>,
    /// When it was woken, for a blocked thread, which from then on waited
    /// for a CPU. `None` if its wakeup was not recorded.
    pub wakeup: Option<Wakeup>,
}

/// When a thread that blocked was woken, and what woke it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wakeup {
    pub time_ns: u64,
    pub waker: Waker,
    /// Where the kernel was asked to wake it: the kernel's frames, and the
    /// waking thread's own if it is one of the target's. `None` if not
    /// recorded.
    pub stack: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waker {
    /// A thread, the target's or another process's, by the name it had.
    Thread { pid: u32, tid: u32, name: String },
    /// An interrupt, such as a timer's or a device's, or the kernel's work
    /// deferred from one.
    Interrupt,
}

/// Why a thread was off CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadState {
    /// Preempted: it could have run, but had to wait for a CPU.
    Runnable,
    /// It gave up the CPU to wait: for a lock, I/O, a timer or another
    /// thread. Once woken, it can wait for a CPU too, from its wakeup where
    /// that is known.
    Blocked,
    /// It was off CPU already when an attached capture started, so whether
    /// it was preempted or blocked is not known.
    Unknown,
}

impl ThreadState {
    pub fn as_str(self) -> &'static str {
        match self {
            ThreadState::Runnable => "runnable",
            ThreadState::Blocked => "blocked",
            ThreadState::Unknown => "unknown",
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        Ok(match value {
            "runnable" => ThreadState::Runnable,
            "blocked" => ThreadState::Blocked,
            "unknown" => ThreadState::Unknown,
            _ => return Err(format!("unknown thread state {value:?}")),
        })
    }
}

impl Rows for OffCPUInterval {
    const FILE: &'static str = "off_cpu.parquet";

    fn columns(rows: &[Self]) -> Vec<Column> {
        let wakeup = || rows.iter().map(|i| i.wakeup.as_ref());
        let waker = || {
            wakeup().map(|wakeup| match &wakeup?.waker {
                Waker::Thread { pid, tid, name } => Some((*pid, *tid, name.as_str())),
                Waker::Interrupt => None,
            })
        };
        let woken_by = wakeup().map(|wakeup| match wakeup?.waker {
            Waker::Thread { .. } => Some("thread"),
            Waker::Interrupt => Some("interrupt"),
        });
        vec![
            Column::u64("start_ns", rows.iter().map(|i| i.start_ns)),
            Column::u64("end_ns", rows.iter().map(|i| i.end_ns)),
            Column::u32("pid", rows.iter().map(|i| i.pid)),
            Column::u32("tid", rows.iter().map(|i| i.tid)),
            Column::string("state", rows.iter().map(|i| i.state.as_str())),
            Column::optional_u32("stack_id", rows.iter().map(|i| i.stack)),
            Column::optional_u64("woken_ns", wakeup().map(|wakeup| Some(wakeup?.time_ns))),
            Column::optional_string("woken_by", woken_by),
            Column::optional_u32("waker_pid", waker().map(|waker| Some(waker?.0))),
            Column::optional_u32("waker_tid", waker().map(|waker| Some(waker?.1))),
            Column::optional_string("waker_name", waker().map(|waker| Some(waker?.2))),
            Column::optional_u32("waker_stack_id", wakeup().map(|wakeup| wakeup?.stack)),
        ]
    }

    fn read(table: &Table) -> Result<Vec<Self>> {
        let start_ns = table.u64("start_ns")?;
        let end_ns = table.u64("end_ns")?;
        let pid = table.u32("pid")?;
        let tid = table.u32("tid")?;
        let state = table.string("state")?;
        let stack = table.optional_u32("stack_id")?;
        let woken_ns = table.added_u64("woken_ns")?;
        let woken_by = table.added_string("woken_by")?;
        let waker_pid = table.added_u32("waker_pid")?;
        let waker_tid = table.added_u32("waker_tid")?;
        let waker_name = table.added_string("waker_name")?;
        let waker_stack = table.added_u32("waker_stack_id")?;
        (0..table.len())
            .map(|i| {
                let waker = match (woken_by[i].as_deref(), waker_pid[i], waker_tid[i]) {
                    (None, ..) => None,
                    (Some("thread"), Some(pid), Some(tid)) => Some(Waker::Thread {
                        pid,
                        tid,
                        name: waker_name[i].clone().unwrap_or_default(),
                    }),
                    (Some("interrupt"), None, None) => Some(Waker::Interrupt),
                    (Some(by), ..) => {
                        return Err(table
                            .invalid(format!("woken by {by:?}, with waker ids that don't fit")));
                    }
                };
                let wakeup = match (woken_ns[i], waker) {
                    (Some(time_ns), Some(waker)) => Some(Wakeup {
                        time_ns,
                        waker,
                        stack: waker_stack[i],
                    }),
                    (None, None) => None,
                    _ => return Err(table.invalid("woken_ns and woken_by must be set together")),
                };
                Ok(OffCPUInterval {
                    start_ns: start_ns[i],
                    end_ns: end_ns[i],
                    pid: pid[i],
                    tid: tid[i],
                    state: ThreadState::parse(&state[i]).map_err(|reason| table.invalid(reason))?,
                    stack: stack[i],
                    wakeup,
                })
            })
            .collect()
    }

    fn check(rows: &[Self], recording: &Recording) -> Result<(), String> {
        let stacks = recording.stacks.len();
        for (index, interval) in rows.iter().enumerate() {
            if interval.start_ns > interval.end_ns {
                return Err(format!("off-CPU interval {index} ends before it starts"));
            }
            if let Some(stack) = interval.stack {
                check_id("off-CPU interval", index, "stack", stack, stacks)?;
            }
            let Some(wakeup) = &interval.wakeup else {
                continue;
            };
            if interval.state != ThreadState::Blocked {
                return Err(format!(
                    "off-CPU interval {index} was woken, but did not block"
                ));
            }
            if !(interval.start_ns..=interval.end_ns).contains(&wakeup.time_ns) {
                return Err(format!(
                    "off-CPU interval {index} was woken outside its time off CPU"
                ));
            }
            if let Some(stack) = wakeup.stack {
                check_id("off-CPU interval", index, "waker stack", stack, stacks)?;
            }
        }
        Ok(())
    }
}

impl Recording {
    /// With every table empty.
    pub fn new(manifest: Manifest) -> Self {
        Self {
            manifest,
            threads: Vec::new(),
            thread_names: Vec::new(),
            mappings: Vec::new(),
            frames: Vec::new(),
            stacks: Vec::new(),
            samples: Vec::new(),
            page_faults: Vec::new(),
            off_cpu: Vec::new(),
            kernel_symbols: Vec::new(),
            jit_symbols: Vec::new(),
            interpreted_code: Vec::new(),
            syscall_calls: Vec::new(),
            memory: Vec::new(),
            regions: Vec::new(),
            region_memory: Vec::new(),
            system_symbols: Vec::new(),
        }
    }

    /// Writes the manifest last: a directory without one is a recording that
    /// did not finish. Checks first what `read` checks, so a recording that
    /// could not be read back is never written.
    pub fn write(&self, dir: &Path) -> Result<()> {
        self.validate().map_err(|reason| Error::Invalid {
            path: dir.to_owned(),
            reason,
        })?;
        fs::create_dir_all(dir).map_err(Error::io("creating", dir))?;
        self.write_tables(dir)?;
        let path = dir.join(MANIFEST);
        let manifest = serde_json::to_vec_pretty(&self.manifest)
            .map_err(Error::manifest("serializing", &path))?;
        let partial = dir.join(format!("{MANIFEST}.partial"));
        fs::write(&partial, manifest).map_err(Error::io("writing", &partial))?;
        fs::rename(&partial, &path).map_err(Error::io("renaming into place", &path))?;
        Ok(())
    }

    pub fn read(dir: &Path) -> Result<Self> {
        let recording = Self {
            manifest: read_manifest(dir)?,
            threads: read_rows(dir)?,
            thread_names: read_rows(dir)?,
            mappings: read_rows(dir)?,
            frames: read_rows(dir)?,
            stacks: read_rows(dir)?,
            samples: read_rows(dir)?,
            page_faults: read_rows(dir)?,
            off_cpu: read_rows(dir)?,
            kernel_symbols: read_rows(dir)?,
            jit_symbols: read_rows(dir)?,
            interpreted_code: read_rows(dir)?,
            syscall_calls: read_rows(dir)?,
            memory: read_rows(dir)?,
            regions: read_rows(dir)?,
            region_memory: read_rows(dir)?,
            system_symbols: read_rows(dir)?,
        };
        recording.validate().map_err(|reason| Error::Invalid {
            path: dir.to_owned(),
            reason,
        })?;
        Ok(recording)
    }

    /// The saved kernel function a kernel frame falls in.
    pub fn kernel_symbol(&self, frame: &Frame) -> Option<&KernelSymbol> {
        if frame.origin != Origin::Kernel {
            return None;
        }
        let address = frame
            .address
            .saturating_sub(u64::from(frame.return_address));
        let symbols = &self.kernel_symbols;
        let index = symbols
            .partition_point(|s| s.start <= address)
            .checked_sub(1)?;
        Some(&symbols[index]).filter(|s| address < s.end)
    }

    /// Which stacks run uhr's own eBPF programs. `None` without them, or
    /// without kernel stacks, or their names, to find them by.
    pub(crate) fn in_own_programs(&self) -> Option<Vec<bool>> {
        let streams = &self.manifest.streams;
        let tags = streams.iter().find_map(|s| match &s.collector {
            Collector::Ebpf { programs, .. } => Some(programs),
            Collector::Perf { .. }
            | Collector::Procfs { .. }
            | Collector::Mach { .. }
            | Collector::TaskInfo { .. } => None,
        })?;
        let sampled = streams
            .iter()
            .any(|s| s.signals.contains(&Signal::KernelStacks));
        self.in_programs(tags).filter(|_| sampled)
    }

    /// The syscalls uhr's eBPF programs were asked not to count.
    pub(crate) fn skipped_syscalls(&self) -> Vec<&str> {
        let streams = &self.manifest.streams;
        streams
            .iter()
            .flat_map(|s| match &s.collector {
                Collector::Ebpf {
                    skipped_syscalls, ..
                } => &skipped_syscalls[..],
                Collector::Perf { .. }
                | Collector::Procfs { .. }
                | Collector::Mach { .. }
                | Collector::TaskInfo { .. } => &[],
            })
            .map(String::as_str)
            .collect()
    }

    /// Which stacks run one of the eBPF programs with these tags, if they
    /// are in the kernel stacks. `None` without the names of kernel frames
    /// to find them by.
    pub fn in_programs(&self, tags: &[String]) -> Option<Vec<bool>> {
        if self.manifest.kernel_symbols != KernelSymbols::Saved {
            return None;
        }
        let own: Vec<bool> = self
            .frames
            .iter()
            .map(|frame| {
                self.kernel_symbol(frame)
                    .and_then(|symbol| bpf_program(&symbol.name))
                    .is_some_and(|program| tags.iter().any(|tag| program.get(..16) == Some(tag)))
            })
            .collect();
        Some(
            self.stacks
                .iter()
                .map(|stack| stack.iter().any(|&frame| own[frame as usize]))
                .collect(),
        )
    }

    /// The saved runtime code a JIT frame falls in.
    pub fn jit_symbol(&self, frame: &Frame) -> Option<&JitSymbol> {
        if frame.origin != Origin::Jit {
            return None;
        }
        let pid = self.mappings[frame.mapping? as usize].pid?;
        let address = frame
            .address
            .saturating_sub(u64::from(frame.return_address));
        let symbols = &self.jit_symbols;
        let index = symbols
            .partition_point(|s| (s.pid, s.start) <= (pid, address))
            .checked_sub(1)?;
        Some(&symbols[index]).filter(|s| s.pid == pid && address < s.end)
    }

    fn write_tables(&self, dir: &Path) -> Result<()> {
        write_rows(dir, &self.threads)?;
        write_rows(dir, &self.thread_names)?;
        write_rows(dir, &self.mappings)?;
        write_rows(dir, &self.frames)?;
        write_rows(dir, &self.stacks)?;
        write_rows(dir, &self.samples)?;
        write_rows(dir, &self.page_faults)?;
        write_rows(dir, &self.off_cpu)?;
        write_rows(dir, &self.kernel_symbols)?;
        write_rows(dir, &self.jit_symbols)?;
        write_rows(dir, &self.interpreted_code)?;
        write_rows(dir, &self.syscall_calls)?;
        write_rows(dir, &self.memory)?;
        write_rows(dir, &self.regions)?;
        write_rows(dir, &self.system_symbols)?;
        write_rows(dir, &self.region_memory)
    }

    /// Why the tables break the format, if they do: a row refers to one
    /// that is not there, covers no range or no time, is out of the order
    /// its table keeps, or has parts that do not add up.
    fn validate(&self) -> Result<(), String> {
        check_rows(&self.threads, self)?;
        check_rows(&self.thread_names, self)?;
        check_rows(&self.mappings, self)?;
        check_rows(&self.frames, self)?;
        check_rows(&self.stacks, self)?;
        check_rows(&self.samples, self)?;
        check_rows(&self.page_faults, self)?;
        check_rows(&self.off_cpu, self)?;
        check_rows(&self.kernel_symbols, self)?;
        check_rows(&self.system_symbols, self)?;
        check_rows(&self.jit_symbols, self)?;
        check_rows(&self.interpreted_code, self)?;
        check_rows(&self.syscall_calls, self)?;
        check_rows(&self.regions, self)?;
        check_rows(&self.region_memory, self)?;
        check_rows(&self.memory, self)
    }
}

/// Reads the manifest alone, without the tables.
pub fn read_manifest(dir: &Path) -> Result<Manifest> {
    let path = dir.join(MANIFEST);
    let text = match fs::read(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(Error::NotARecording(dir.to_owned()));
        }
        Err(e) => return Err(Error::io("reading", &path)(e)),
    };

    #[derive(Deserialize)]
    struct Version {
        format_version: u32,
    }
    let version: Version = serde_json::from_slice(&text)
        .map_err(Error::manifest("reading the format version of", &path))?;
    if version.format_version != FORMAT_VERSION {
        return Err(Error::FormatVersion {
            path: dir.to_owned(),
            found: version.format_version,
        });
    }
    serde_json::from_slice(&text).map_err(Error::manifest("parsing", &path))
}

/// The tag and name of a BPF program, from its kernel symbol
/// `bpf_prog_<tag>` or `bpf_prog_<tag>_<name>`. The name tells apart
/// functions with the same instructions.
pub(crate) fn bpf_program(name: &str) -> Option<&str> {
    let program = name.strip_prefix("bpf_prog_")?;
    let tag = program.get(..16)?;
    let tagged = tag.bytes().all(|b| b.is_ascii_hexdigit())
        && matches!(program.as_bytes().get(16), None | Some(b'_'));
    tagged.then_some(program)
}

fn check_id(kind: &str, index: usize, target: &str, id: u32, len: usize) -> Result<(), String> {
    if id as usize >= len {
        return Err(format!(
            "{kind} {index} refers to {target} {id}, but there are only {len}"
        ));
    }
    Ok(())
}

/// Checks ranges that are looked up by address, which `name` says the kind
/// of: each covers addresses, and they are sorted by their key, start and
/// end, as `place` gives them, without overlap under one key. `unsorted`
/// is what one that breaks the order is said to do.
fn check_ranges<'a, T, K: PartialOrd>(
    name: &str,
    ranges: &'a [T],
    place: impl Fn(&'a T) -> (K, u64, u64),
    unsorted: &str,
) -> Result<(), String> {
    let mut before: Option<(K, u64)> = None;
    for (index, range) in ranges.iter().enumerate() {
        let (key, start, end) = place(range);
        if start >= end {
            return Err(format!("{name} {index} has start >= end"));
        }
        let from = (key, start);
        if before.is_some_and(|before| before > from) {
            return Err(format!("{name} {index} {unsorted}"));
        }
        before = Some((from.0, end));
    }
    Ok(())
}

/// Checks that readings, which `name` says the kind of, are sorted by time.
fn check_times<T>(name: &str, readings: &[T], time_ns: impl Fn(&T) -> u64) -> Result<(), String> {
    match readings
        .windows(2)
        .position(|pair| time_ns(&pair[0]) > time_ns(&pair[1]))
    {
        Some(before) => Err(format!(
            "{name} {} comes before the one before it",
            before + 1
        )),
        None => Ok(()),
    }
}
