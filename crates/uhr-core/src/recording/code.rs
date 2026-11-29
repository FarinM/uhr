//! Where the code of a recording was: its mappings, frames and stacks, and
//! the names read while recording of code that cannot be named later.

use serde::Serialize;

use super::table::{Column, Rows, Table};
use super::{Recording, Result, check_id};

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
