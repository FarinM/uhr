//! CPython's frames, which it keeps in its memory: each thread's state has
//! its innermost frame, and each frame the one that called it.
//!
//! 3.13 and later say where their structures keep what uhr reads, in
//! `_Py_DebugOffsets` at the start of `_PyRuntime`. For 3.11 and 3.12 the
//! offsets are those of each version's headers, which stay the same within
//! a version: those of 3.11.1 and 3.11.17 agree, as do those of 3.12.0 and
//! 3.12.15. Earlier versions keep frames another way.

use std::collections::HashMap;
use std::iter::Peekable;
use std::ops::Range;

use super::super::process::{
    Binary, MAX_STRING, binaries, bytes_at, identity_of, missing, u32_at, u64_at,
};
use super::super::text;
use super::super::{
    Code, Copy, Error, Found, Frames, Interpreter, Memory, Process, Record, Runtime, States, Step,
    Thread, Walk, WalkedFrame,
};

/// The longest line table read, in bytes, and the most a code object holds
/// before its instructions.
const MAX_LINE_TABLE: u64 = 1 << 20;
const MAX_CODE_HEADER: u64 = 1024;

/// The bit of `PyThreadState._status` that 3.12 and later set while the
/// thread runs in that state and holds the GIL.
const ACTIVE: u32 = 0x10;

/// The owner of the frame that starts each call into the interpreter, a
/// local of the eval loop's native frame: FRAME_OWNED_BY_CSTACK in 3.12 and
/// 3.13, FRAME_OWNED_BY_INTERPRETER from 3.14. 3.14 still names a
/// FRAME_OWNED_BY_CSTACK, 4, but gives it to no frame. From 3.15 the frame
/// each thread's frames end at has this owner too, outward of every call.
const ENTRY_OWNER: u8 = 3;

/// What uhr reads of `PyObject`, `PyBytesObject` and `PyASCIIObject`, the
/// same in every version uhr reads.
const OB_TYPE: u64 = 8;
const BYTES_SIZE: u64 = 16;
const BYTES_DATA: u64 = 32;
const STRING_LENGTH: u64 = 16;
const STRING_STATE: u64 = 32;

/// Where one version's structures keep what uhr reads.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Layout {
    /// In `_PyRuntimeState`, `PyInterpreterState` and `PyThreadState`.
    interpreters_head: u32,
    interpreter_next: u32,
    threads_head: u32,
    thread_next: u32,
    native_thread_id: u32,
    /// Where a thread state keeps its status, whose bit `ACTIVE` is set
    /// while its thread runs in it and holds the GIL. 3.11 has none.
    thread_status: Option<u32>,
    /// From a thread's state to its innermost frame.
    current_frame: Vec<u32>,
    /// Where a thread's state holds the frame its frames end at, which runs
    /// no code. Before 3.15 they end at a null one.
    base_frame: Option<u32>,
    frame: FrameLayout,
    code: CodeLayout,
    /// Where a compact string's characters start, if all ASCII and if not.
    ascii_data: u32,
    compact_data: u32,
}

/// In `_PyInterpreterFrame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FrameLayout {
    code: u32,
    previous: u32,
    instruction: u32,
    owner: u32,
    entry: Entry,
    /// Bits of the code pointer that tag it rather than point.
    tag_bits: u64,
}

/// How a version marks where native code called into the interpreter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    /// A flag at this offset in the outermost frame of the call.
    Flag(u32),
    /// A frame of its own below the call's, whose owner is `ENTRY_OWNER`.
    Owner,
}

/// In `PyCodeObject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CodeLayout {
    filename: u32,
    qualname: u32,
    first_line: u32,
    line_table: u32,
    instructions: u32,
    /// Whether a code object holds a version CPython gives no other, as
    /// those of 3.12 and later do, before their instructions.
    numbered: bool,
}

fn python311() -> Layout {
    Layout {
        interpreters_head: 40,
        interpreter_next: 0,
        threads_head: 16,
        thread_next: 8,
        native_thread_id: 160,
        thread_status: None,
        current_frame: vec![56, 8],
        base_frame: None,
        frame: FrameLayout {
            code: 32,
            previous: 48,
            instruction: 56,
            owner: 69,
            entry: Entry::Flag(68),
            tag_bits: 0,
        },
        code: CodeLayout {
            filename: 112,
            qualname: 128,
            first_line: 72,
            line_table: 136,
            instructions: 184,
            numbered: false,
        },
        ascii_data: 48,
        compact_data: 72,
    }
}

fn python312() -> Layout {
    Layout {
        interpreters_head: 40,
        interpreter_next: 0,
        threads_head: 72,
        thread_next: 8,
        native_thread_id: 144,
        thread_status: Some(24),
        current_frame: vec![56, 0],
        base_frame: None,
        frame: FrameLayout {
            code: 0,
            previous: 8,
            instruction: 56,
            owner: 70,
            entry: Entry::Owner,
            tag_bits: 0,
        },
        code: CodeLayout {
            filename: 112,
            qualname: 128,
            first_line: 68,
            line_table: 136,
            instructions: 192,
            numbered: true,
        },
        ascii_data: 40,
        compact_data: 56,
    }
}

/// Where `_Py_DebugOffsets` holds each offset uhr reads, which differs from
/// version to version.
struct DebugOffsets {
    size: usize,
    interpreters_head: usize,
    interpreter_next: usize,
    threads_head: usize,
    thread_next: usize,
    current_frame: usize,
    base_frame: Option<usize>,
    native_thread_id: usize,
    thread_status: usize,
    frame_previous: usize,
    frame_code: usize,
    frame_instruction: usize,
    frame_owner: usize,
    code_filename: usize,
    code_qualname: usize,
    code_line_table: usize,
    code_first_line: usize,
    code_instructions: usize,
    ob_type: usize,
    bytes_data: usize,
    string_state: usize,
    string_length: usize,
    ascii_size: usize,
}

const DEBUG_OFFSETS_313: DebugOffsets = DebugOffsets {
    size: 584,
    interpreters_head: 40,
    interpreter_next: 64,
    threads_head: 72,
    thread_next: 168,
    current_frame: 184,
    base_frame: None,
    native_thread_id: 200,
    thread_status: 216,
    frame_previous: 232,
    frame_code: 240,
    frame_instruction: 248,
    frame_owner: 264,
    code_filename: 280,
    code_qualname: 296,
    code_line_table: 304,
    code_first_line: 312,
    code_instructions: 344,
    ob_type: 360,
    bytes_data: 528,
    string_state: 544,
    string_length: 552,
    ascii_size: 560,
};

const DEBUG_OFFSETS_314: DebugOffsets = DebugOffsets {
    size: 760,
    interpreters_head: 40,
    interpreter_next: 64,
    threads_head: 72,
    thread_next: 192,
    current_frame: 208,
    base_frame: None,
    native_thread_id: 224,
    thread_status: 240,
    frame_previous: 256,
    frame_code: 264,
    frame_instruction: 272,
    frame_owner: 288,
    code_filename: 320,
    code_qualname: 336,
    code_line_table: 344,
    code_first_line: 352,
    code_instructions: 384,
    ob_type: 408,
    bytes_data: 608,
    string_state: 624,
    string_length: 632,
    ascii_size: 640,
};

const DEBUG_OFFSETS_315: DebugOffsets = DebugOffsets {
    size: 888,
    interpreters_head: 40,
    interpreter_next: 64,
    threads_head: 72,
    thread_next: 192,
    current_frame: 208,
    base_frame: Some(216),
    native_thread_id: 248,
    thread_status: 264,
    frame_previous: 320,
    frame_code: 328,
    frame_instruction: 336,
    frame_owner: 352,
    code_filename: 384,
    code_qualname: 400,
    code_line_table: 408,
    code_first_line: 416,
    code_instructions: 448,
    ob_type: 472,
    bytes_data: 704,
    string_state: 720,
    string_length: 728,
    ascii_size: 736,
};

/// Reads the layout of 3.13 or later from its `_Py_DebugOffsets`, at
/// `runtime`.
fn debug_layout(
    name: &'static str,
    memory: &dyn Memory,
    runtime: u64,
    minor: u8,
) -> Result<Layout, Error> {
    let (positions, tag_bits) = match minor {
        13 => (&DEBUG_OFFSETS_313, 0),
        // Frames hold their code as a `_PyStackRef`, tagged in its low bits.
        14 => (&DEBUG_OFFSETS_314, 3),
        _ => (&DEBUG_OFFSETS_315, 3),
    };
    let bytes = bytes_at(memory, "CPython's debug offsets", runtime, positions.size)?;
    if &bytes[..8] != b"xdebugpy" {
        return Err(Error::Unreadable(
            "CPython's debug offsets are not where its runtime starts".into(),
        ));
    }
    let field = |at: usize| u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap());
    if field(16) != 0 {
        return Err(Error::Unsupported {
            runtime: name,
            build: format!("3.{minor} without the GIL"),
        });
    }
    let offset = |at: usize| {
        u32::try_from(field(at))
            .ok()
            .filter(|&n| n < (1 << 20))
            .ok_or_else(|| {
                Error::Unreadable(format!(
                    "CPython 3.{minor}'s debug offsets are out of range"
                ))
            })
    };
    // What every version has in the same place, to catch a layout uhr has
    // wrong.
    let same = field(positions.ob_type) == OB_TYPE
        && field(positions.bytes_data) == BYTES_DATA
        && field(positions.string_state) == STRING_STATE
        && field(positions.string_length) == STRING_LENGTH;
    if !same {
        return Err(Error::Unreadable(format!(
            "CPython 3.{minor}'s debug offsets are not laid out as uhr expects"
        )));
    }
    let ascii_data = offset(positions.ascii_size)?;
    Ok(Layout {
        interpreters_head: offset(positions.interpreters_head)?,
        interpreter_next: offset(positions.interpreter_next)?,
        threads_head: offset(positions.threads_head)?,
        thread_next: offset(positions.thread_next)?,
        native_thread_id: offset(positions.native_thread_id)?,
        thread_status: Some(offset(positions.thread_status)?),
        current_frame: vec![offset(positions.current_frame)?],
        base_frame: positions.base_frame.map(offset).transpose()?,
        frame: FrameLayout {
            code: offset(positions.frame_code)?,
            previous: offset(positions.frame_previous)?,
            instruction: offset(positions.frame_instruction)?,
            owner: offset(positions.frame_owner)?,
            entry: Entry::Owner,
            tag_bits,
        },
        code: CodeLayout {
            filename: offset(positions.code_filename)?,
            qualname: offset(positions.code_qualname)?,
            first_line: offset(positions.code_first_line)?,
            line_table: offset(positions.code_line_table)?,
            instructions: offset(positions.code_instructions)?,
            numbered: true,
        },
        ascii_data,
        // `PyCompactUnicodeObject` adds the length and pointer of its UTF-8.
        compact_data: ascii_data.saturating_add(16),
    })
}

struct CPython {
    found: Found,
    layout: Layout,
    code_type: u64,
}

/// The CPython in `process`: in a library it maps, which can embed it in
/// any program, or else in a `python3` program.
pub(super) fn find(
    python: &dyn Runtime,
    process: &dyn Process,
) -> Result<Option<Box<dyn Interpreter>>, Error> {
    let library = |name: &str| name.starts_with("libpython") || name == "Python";
    let files = binaries(python, process, library);
    for mapping in &files {
        let symbols = Binary::read(process, mapping)?.symbols(|name| {
            matches!(
                name,
                "_PyRuntime" | "Py_Version" | "PyCode_Type" | "_PyEval_EvalFrameDefault"
            ) || name.starts_with("_TAIL_CALL_")
        })?;
        if symbols.contains_key("_PyRuntime") {
            let cpython = CPython::new(python.name(), process.memory(), &symbols)?;
            return Ok(Some(Box::new(cpython)));
        }
    }
    missing(python, &files, "_PyRuntime")
}

impl CPython {
    fn new(
        name: &'static str,
        memory: &dyn Memory,
        symbols: &HashMap<String, Range<u64>>,
    ) -> Result<Self, Error> {
        let at = |name: &str| symbols.get(name).map(|range| range.start);
        let runtime = at("_PyRuntime").expect("found by its runtime");
        // 3.11 and later say their version here.
        let Some(version) = at("Py_Version") else {
            return Err(Error::Unsupported {
                runtime: name,
                build: "before 3.11".into(),
            });
        };
        let hex = u64_at(memory, "CPython's version", version)?;
        let (major, minor, micro) = ((hex >> 24) as u8, (hex >> 16) as u8, (hex >> 8) as u8);
        let version = format!("{major}.{minor}.{micro}");
        let layout = match (major, minor) {
            (3, 11) => python311(),
            (3, 12) => python312(),
            (3, 13..=15) => debug_layout(name, memory, runtime, minor)?,
            _ => {
                return Err(Error::Unsupported {
                    runtime: name,
                    build: version,
                });
            }
        };
        let code_type = at("PyCode_Type")
            .ok_or_else(|| Error::Unreadable("CPython has no PyCode_Type symbol".into()))?;
        // Builds that dispatch by tail calls run the program's bytecode in
        // a function per instruction, called from the eval loop.
        let mut eval_loop: Vec<Range<u64>> = symbols
            .iter()
            .filter(|(name, _)| {
                *name == "_PyEval_EvalFrameDefault" || name.starts_with("_TAIL_CALL_")
            })
            .map(|(_, range)| range.clone())
            .filter(|range| !range.is_empty())
            .collect();
        eval_loop.sort_by_key(|range| range.start);
        Ok(Self {
            found: Found {
                runtime: name,
                version,
                walk: walk(&layout, runtime),
                eval_loop,
            },
            layout,
            code_type,
        })
    }

    /// A compact string, as names are.
    fn string(
        &self,
        memory: &dyn Memory,
        what: &'static str,
        address: u64,
    ) -> Result<String, Error> {
        let state = u32_at(memory, what, address.wrapping_add(STRING_STATE))?;
        let length = u64_at(memory, what, address.wrapping_add(STRING_LENGTH))?;
        let (kind, compact, ascii) = ((state >> 2) & 7, (state >> 5) & 1, (state >> 6) & 1);
        let width = u64::from(kind);
        if compact == 0 || !matches!(width, 1 | 2 | 4) || length > MAX_STRING {
            return Err(Error::Torn(format!(
                "no string uhr can read at {address:#x}"
            )));
        }
        let data = match ascii {
            1 => self.layout.ascii_data,
            _ => self.layout.compact_data,
        };
        let bytes = bytes_at(
            memory,
            what,
            address.wrapping_add(u64::from(data)),
            (length * width) as usize,
        )?;
        let chars = bytes.chunks_exact(width as usize).map(|c| match c {
            [a] => u32::from(*a),
            [a, b] => u32::from(u16::from_ne_bytes([*a, *b])),
            _ => u32::from_ne_bytes(c.try_into().unwrap()),
        });
        // CPython keeps the bytes of a file name that are not UTF-8 as
        // lone surrogates, which are no characters.
        Ok(text::chars(chars))
    }
}

/// How uhr's sampler walks the frames of a CPython of `layout`, whose
/// `_PyRuntime` is at `runtime`.
fn walk(layout: &Layout, runtime: u64) -> Walk {
    let frame = &layout.frame;
    let flag = match frame.entry {
        Entry::Flag(at) => at.saturating_add(1),
        Entry::Owner => 0,
    };
    let end = [
        frame.code.saturating_add(8),
        frame.previous.saturating_add(8),
        frame.instruction.saturating_add(8),
        frame.owner.saturating_add(1),
        flag,
    ];
    Walk {
        frames: Frames::Memory {
            thread: Thread::States(States {
                base: runtime,
                lists: vec![layout.interpreters_head],
                next_list: Some(layout.interpreter_next),
                first_state: layout.threads_head,
                next_state: layout.thread_next,
                thread_id: layout.native_thread_id,
                active: layout.thread_status.map(|status| (status, ACTIVE)),
                frame: layout.current_frame.clone(),
                base_frame: layout.base_frame,
            }),
            step: Step::Pointer(frame.previous),
        },
        copy: Copy {
            from: 0,
            bytes: end.into_iter().max().unwrap_or(0).next_multiple_of(8),
            reads: Vec::new(),
        },
        frame_pointers: matches!(frame.entry, Entry::Owner),
        awaits: None,
    }
}

impl Interpreter for CPython {
    fn found(&self) -> &Found {
        &self.found
    }

    fn frame(&self, record: &Record) -> WalkedFrame {
        let frame = &self.layout.frame;
        let word = |at: u32| record.word(at as usize);
        let byte = |at: u32| record.byte(at as usize);
        let entered = match frame.entry {
            Entry::Owner if byte(frame.owner) == ENTRY_OWNER => return WalkedFrame::Entry,
            Entry::Owner => false,
            Entry::Flag(at) => byte(at) != 0,
        };
        let code = word(frame.code) & !frame.tag_bits;
        if code == 0 {
            return WalkedFrame::Native;
        }
        WalkedFrame::Code {
            code,
            instruction: word(frame.instruction),
            entered,
        }
    }

    fn code(&self, memory: &dyn Memory, address: u64) -> Result<Code, Error> {
        let code = &self.layout.code;
        let field = |offset: u32| address.wrapping_add(u64::from(offset));
        if u64_at(
            memory,
            "a code object's type",
            address.wrapping_add(OB_TYPE),
        )? != self.code_type
        {
            return Err(Error::Torn(format!("no code object at {address:#x}")));
        }
        let name = u64_at(memory, "a code object's name", field(code.qualname))?;
        let file = u64_at(memory, "a code object's file", field(code.filename))?;
        let first_line = u32_at(memory, "a code object's first line", field(code.first_line))?;
        let table = u64_at(memory, "a code object's line table", field(code.line_table))?;
        let size = u64_at(
            memory,
            "a line table's size",
            table.wrapping_add(BYTES_SIZE),
        )?;
        if size > MAX_LINE_TABLE {
            return Err(Error::Torn(format!("a line table of {size} bytes")));
        }
        let table = bytes_at(
            memory,
            "a line table",
            table.wrapping_add(BYTES_DATA),
            size as usize,
        )?;
        Ok(Code {
            name: self.string(memory, "a code object's name", name)?,
            file: self.string(memory, "a code object's file", file)?,
            first_line,
            first_column: None,
            lines: lines(&table, field(code.instructions), first_line),
        })
    }

    /// All a code object holds before its instructions, but its count of
    /// references, which changes as it runs: its type, what it points to,
    /// and from 3.12 a version CPython gives no other code object. The rest
    /// changes a few times in a code object's life, as when CPython
    /// specializes it, after which uhr reads the same code again. 3.11
    /// numbers no code, and can put all a code object points to where it
    /// kept that of the one before, so there its name and file tell it.
    fn identity(&self, memory: &dyn Memory, address: u64) -> Result<Option<u64>, Error> {
        let code = &self.layout.code;
        let len = u64::from(code.instructions)
            .saturating_sub(OB_TYPE)
            .min(MAX_CODE_HEADER);
        let header = bytes_at(
            memory,
            "a code object",
            address.wrapping_add(OB_TYPE),
            len as usize,
        )?;
        if code.numbered {
            return Ok(Some(identity_of(header)));
        }
        // 0, at which no string is, for one the header does not reach.
        let pointer = |offset: u32| {
            let at = u64::from(offset).wrapping_sub(OB_TYPE) as usize;
            let word = at.checked_add(8).and_then(|end| header.get(at..end));
            word.map_or(0, |word| {
                u64::from_ne_bytes(word.try_into().expect("eight bytes"))
            })
        };
        let name = self.string(memory, "a code object's name", pointer(code.qualname))?;
        let file = self.string(memory, "a code object's file", pointer(code.filename))?;
        Ok(Some(identity_of((header, name, file))))
    }
}

/// A number in 6-bit pieces, low first, with the 0x40 bit set in all but
/// the last, which never runs into the next entry.
fn varint(bytes: &mut Peekable<impl Iterator<Item = u8>>) -> u64 {
    let (mut value, mut shift) = (0u64, 0);
    while let Some(byte) = bytes.next_if(|b| b & 0x80 == 0) {
        value |= u64::from(byte & 63) << shift;
        shift += 6;
        if byte & 64 == 0 || shift > 60 {
            break;
        }
    }
    value
}

/// The lines of the instructions starting at `start`, from the line table
/// 3.11 and later keep: entries of a first byte, with the 0x80 bit set,
/// the kind in the next four bits and how many 2-byte instructions it
/// covers, less 1, in the last three, then what the kind says follows.
fn lines(table: &[u8], start: u64, first_line: u32) -> Vec<(Range<u64>, u32)> {
    let mut lines: Vec<(Range<u64>, u32)> = Vec::new();
    let mut line = i64::from(first_line);
    let mut at = start;
    let mut bytes = table.iter().copied().peekable();
    while let Some(first) = bytes.next() {
        let kind = (first >> 3) & 15;
        let end = at.wrapping_add(2 * (u64::from(first & 7) + 1));
        let delta = match kind {
            // No line.
            15 => None,
            // The line, end line and columns, or the line alone.
            13 | 14 => {
                let value = varint(&mut bytes);
                let delta = if value & 1 == 1 {
                    -((value >> 1) as i64)
                } else {
                    (value >> 1) as i64
                };
                if kind == 14 {
                    for _ in 0..3 {
                        varint(&mut bytes);
                    }
                }
                Some(delta)
            }
            // The next one, two or three lines, with two bytes of columns.
            10..=12 => {
                bytes.next_if(|b| b & 0x80 == 0);
                bytes.next_if(|b| b & 0x80 == 0);
                Some(i64::from(kind) - 10)
            }
            // The same line, with a byte of columns.
            _ => {
                bytes.next_if(|b| b & 0x80 == 0);
                Some(0)
            }
        };
        if let Some(delta) = delta {
            line += delta;
            if let Ok(line) = u32::try_from(line) {
                lines.push((at..end, line));
            }
        }
        at = end;
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    /// Memory of `bytes` from `at` on.
    struct Bytes {
        at: u64,
        bytes: Vec<u8>,
    }

    impl Memory for Bytes {
        fn read(&self, address: u64, into: &mut [u8]) -> io::Result<()> {
            let start = address
                .checked_sub(self.at)
                .ok_or(io::ErrorKind::InvalidInput)? as usize;
            let bytes = self.bytes.get(start..start + into.len());
            into.copy_from_slice(bytes.ok_or(io::ErrorKind::InvalidInput)?);
            Ok(())
        }
    }

    #[test]
    fn keeps_names_with_no_characters_apart() {
        let python = CPython {
            found: Found {
                runtime: "python",
                version: "3.12.3".into(),
                walk: walk(&python312(), 0),
                eval_loop: Vec::new(),
            },
            layout: python312(),
            code_type: 0,
        };
        // A compact string of 2-byte characters at 0x1000, as 3.12 keeps
        // `mod-\xff\\.py` decoded with surrogateescape.
        let units: Vec<u16> = "mod-"
            .encode_utf16()
            .chain([0xdcff])
            .chain("\\.py".encode_utf16())
            .collect();
        let mut bytes = vec![0; 56];
        bytes[16..24].copy_from_slice(&(units.len() as u64).to_ne_bytes());
        // Kind 2, compact, not ASCII.
        bytes[32..36].copy_from_slice(&(2u32 << 2 | 1 << 5).to_ne_bytes());
        bytes.extend(units.iter().flat_map(|u| u.to_ne_bytes()));
        let memory = Bytes { at: 0x1000, bytes };
        let name = python.string(&memory, "a name", 0x1000).unwrap();
        assert_eq!(name, "mod-\\udcff\\\\.py");
    }

    #[test]
    fn reads_line_tables() {
        // `compile(src, "f", "exec")` on 3.12, of "x = 1\n\ny = (\n  2)\nfor
        // i in range(3):\n    x += i\nprint(x)\n", with the line of each
        // instruction from its `co_lines()`. The loop jumps back to line 5.
        let table = [
            240, 3, 1, 1, 1, 216, 4, 5, 128, 1, 240, 6, 0, 3, 4, 240, 3, 0, 1, 2, 225, 9, 14, 136,
            113, 139, 24, 242, 0, 1, 1, 11, 128, 65, 216, 4, 5, 136, 17, 129, 70, 129, 65, 240, 3,
            1, 1, 11, 225, 0, 5, 128, 97, 133, 8,
        ];
        let mut expected = vec![0, 1, 1, 4, 3];
        expected.extend([5; 11]);
        expected.extend([6; 6]);
        expected.push(5);
        expected.extend([7; 9]);
        let code = Code {
            name: "<module>".into(),
            file: "f".into(),
            first_line: 1,
            first_column: None,
            lines: lines(&table, 0x1000, 1),
        };
        let found: Vec<_> = (0..expected.len() as u64)
            .map(|unit| code.line(0x1000 + 2 * unit))
            .collect();
        assert_eq!(found, expected.into_iter().map(Some).collect::<Vec<_>>());
        assert_eq!(code.line(0x1000 + 2 * 32), None);
        assert_eq!(code.line(0xfff), None);
    }

    /// The words of `_Py_DebugOffsets` after its cookie, as a CPython 3.14.11
    /// and a 3.15.3 have them in their memory.
    const OFFSETS_31411: [u64; 94] = [
        0x30e0bf0, 0, 316056, 784, 808, 225912, 7280, 7272, 7344, 7360, 7408, 7688, 7672, 7680, 16,
        7784, 0, 7800, 7792, 8040, 0, 832, 0, 8, 16, 72, 152, 160, 232, 32, 88, 8, 0, 56, 80, 74,
        64, 0, 216, 112, 120, 128, 136, 68, 52, 96, 104, 208, 0, 16, 8, 416, 24, 88, 168, 40, 32,
        16, 40, 24, 16, 200, 24, 40, 32, 48, 32, 40, 24, 16, 32, 16, 24, 40, 16, 32, 64, 32, 16,
        40, 264, 192, 160, 24, 72, 67, 0, 8, 24, 304, 8124, 0, 4, 512,
    ];
    const OFFSETS_3153: [u64; 110] = [
        0x30f03f0, 0, 346104, 912, 936, 226296, 7272, 7264, 7336, 7352, 7400, 7592, 7576, 7584, 16,
        7736, 0, 7752, 7744, 7992, 0, 888, 0, 8, 16, 72, 80, 88, 96, 176, 184, 256, 32, 36, 40,
        136, 288, 0, 88, 8, 0, 56, 80, 74, 64, 0, 216, 112, 120, 128, 136, 68, 52, 96, 104, 208, 0,
        16, 8, 424, 24, 88, 168, 32, 288, 944, 888, 40, 32, 16, 40, 24, 16, 200, 24, 40, 32, 48,
        32, 40, 24, 16, 32, 16, 24, 40, 16, 32, 64, 32, 16, 40, 56, 176, 112, 120, 1120, 104, 160,
        24, 72, 67, 0, 8, 24, 344, 8076, 0, 4, 512,
    ];

    fn published(minor: u8, words: &[u64]) -> Layout {
        let mut bytes = b"xdebugpy".to_vec();
        bytes.extend(words.iter().flat_map(|word| word.to_ne_bytes()));
        debug_layout("python", &Bytes { at: 0x1000, bytes }, 0x1000, minor).unwrap()
    }

    #[test]
    fn reads_the_offsets_cpython_publishes() {
        let layouts = [
            (14, published(14, &OFFSETS_31411), 160, None),
            (15, published(15, &OFFSETS_3153), 184, Some(80)),
        ];
        for (minor, layout, thread_id, base_frame) in layouts {
            assert_eq!(layout.current_frame, [72], "3.{minor}");
            assert_eq!(layout.base_frame, base_frame, "3.{minor}");
            assert_eq!(layout.native_thread_id, thread_id, "3.{minor}");
            assert_eq!(layout.thread_status, Some(32), "3.{minor}");
            assert_eq!(
                layout.frame,
                FrameLayout {
                    code: 0,
                    previous: 8,
                    instruction: 56,
                    owner: 74,
                    entry: Entry::Owner,
                    tag_bits: 3,
                },
                "3.{minor}"
            );
            assert_eq!(
                layout.code,
                CodeLayout {
                    filename: 112,
                    qualname: 128,
                    first_line: 68,
                    line_table: 136,
                    instructions: 208,
                    numbered: true,
                },
                "3.{minor}"
            );
        }
    }

    #[test]
    fn tells_the_frames_that_start_calls_from_the_programs() {
        let layouts = [
            python312(),
            published(14, &OFFSETS_31411),
            published(15, &OFFSETS_3153),
        ];
        for layout in layouts {
            let at = layout.frame;
            let python = CPython {
                found: Found {
                    runtime: "python",
                    version: String::new(),
                    walk: walk(&layout, 0),
                    eval_loop: Vec::new(),
                },
                layout,
                code_type: 0,
            };
            let frame = |owner: u8, code: u64| {
                let mut bytes = vec![0u8; 8 + python.found.walk.copy.bytes as usize];
                let word = 8 + at.code as usize;
                bytes[word..word + 8].copy_from_slice(&code.to_ne_bytes());
                bytes[8 + at.owner as usize] = owner;
                let records = crate::runtimes::records::Records::new(&bytes, bytes.len(), 0);
                python.frame(&records.iter().next().unwrap())
            };
            assert_eq!(frame(3, 0x1000), WalkedFrame::Entry);
            assert_eq!(frame(0, 0), WalkedFrame::Native);
            assert_eq!(
                frame(0, 0x1000 | at.tag_bits),
                WalkedFrame::Code {
                    code: 0x1000,
                    instruction: 0,
                    entered: false,
                }
            );
        }
    }
}
