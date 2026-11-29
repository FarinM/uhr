mod code;
mod interner;
mod manifest;
mod memory;
mod observations;
pub mod staging;
pub(crate) mod table;
mod threads;

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use arrow_schema::ArrowError;
use parquet::errors::ParquetError;
use serde::Deserialize;

pub use code::*;
pub use interner::Interner;
pub use manifest::*;
pub use memory::*;
pub use observations::*;
use table::{check_rows, read_rows, write_rows};
pub use threads::*;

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
        let invalid = |reason| Error::Invalid {
            path: dir.to_owned(),
            reason,
        };
        self.manifest.check().map_err(invalid)?;
        self.validate().map_err(invalid)?;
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
        let sampled = self.manifest.recorded(Signal::KernelStacks);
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
    let manifest: Manifest =
        serde_json::from_slice(&text).map_err(Error::manifest("parsing", &path))?;
    manifest.check().map_err(|reason| Error::Invalid {
        path: dir.to_owned(),
        reason,
    })?;
    Ok(manifest)
}

fn check_id(kind: &str, index: usize, target: &str, id: u32, len: usize) -> Result<(), String> {
    if id as usize >= len {
        return Err(format!(
            "{kind} {index} refers to {target} {id}, but there are only {len}"
        ));
    }
    Ok(())
}
