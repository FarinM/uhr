//! How much memory the processes of a recording had, and the regions it
//! was in.

use serde::Serialize;

use super::table::{Column, Rows, Table};
use super::{Recording, Result};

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
