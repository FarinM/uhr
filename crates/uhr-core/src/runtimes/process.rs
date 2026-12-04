//! A running process as runtimes read it. Each platform says how to read
//! its memory and files; what a runtime keeps where is the runtime's.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::ops::Range;

use samply_symbols::object::{self, Object, ObjectSection, ObjectSegment, ObjectSymbol};

use super::probe::Prober;
use super::{Error, Runtime};
use crate::macho;
use crate::recording::Mapping;

pub trait Memory {
    /// Reads `into.len()` bytes at `address`.
    fn read(&self, address: u64, into: &mut [u8]) -> io::Result<()>;
}

pub trait Process {
    /// Its mappings of files, by start.
    fn mappings(&self) -> &[Mapping];
    /// What the file of a mapping holds: the one mapped, even if its path
    /// now holds another.
    fn file(&self, mapping: &Mapping) -> io::Result<Vec<u8>>;
    /// The separate file of debug info of the file whose build id is
    /// `build_id`, where the system keeps one: on macOS, the Mach-O UUID,
    /// and the file in a dSYM.
    fn debug_file(&self, _build_id: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn memory(&self) -> &dyn Memory;
    /// How to run a probe of the runtime the process runs, where the
    /// platform can.
    fn prober(&self) -> Option<&'static dyn Prober> {
        None
    }
    /// The user and group a probe of the process's runtime runs as, where
    /// not uhr's: the process's own, where uhr runs as root and it does
    /// not.
    fn probe_user(&self) -> Option<(u32, u32)> {
        None
    }
    /// A path that runs the file of the process's program, where its path
    /// may not: one that holds another file since, or that is in another
    /// mount namespace.
    fn executable(&self) -> Option<String> {
        None
    }
}

/// The longest name or path read from a process: memory that is no string
/// says any length.
pub(super) const MAX_STRING: u64 = 4096;

/// The name of a mapping's file, without where it is.
pub(super) fn file_name(mapping: &Mapping) -> &str {
    mapping.path.rsplit('/').next().unwrap_or(&mapping.path)
}

/// The files of `runtime` that `process` maps, each once, those whose name
/// `first` holds for before the others: a library that holds the runtime
/// comes before a program that only starts it.
pub(super) fn binaries<'a>(
    runtime: &dyn Runtime,
    process: &'a dyn Process,
    first: impl Fn(&str) -> bool,
) -> Vec<&'a Mapping> {
    let mut files: Vec<&Mapping> = Vec::new();
    for mapping in process.mappings() {
        if runtime.is_binary(file_name(mapping)) && !files.iter().any(|m| m.path == mapping.path) {
            files.push(mapping);
        }
    }
    files.sort_by_key(|mapping| !first(file_name(mapping)));
    files
}

/// What a look says that found none of a runtime's `files` to name
/// `symbol`, by which it would find the runtime's frames: that the process
/// does not run it, if it maps none of them.
pub(super) fn missing<T>(
    runtime: &dyn Runtime,
    files: &[&Mapping],
    symbol: &'static str,
) -> Result<Option<T>, Error> {
    match files.first() {
        Some(file) => Err(Error::Missing {
            runtime: runtime.name(),
            path: file.path.clone(),
            symbol,
        }),
        None => Ok(None),
    }
}

/// A mapping's file, read once for all that a look for a runtime takes
/// from it.
pub(super) struct Binary<'a> {
    process: &'a dyn Process,
    mapping: &'a Mapping,
    bytes: Vec<u8>,
}

impl<'a> Binary<'a> {
    pub(super) fn read(process: &'a dyn Process, mapping: &'a Mapping) -> Result<Self, Error> {
        let bytes = process.file(mapping).map_err(|source| Error::File {
            path: mapping.path.clone(),
            source,
        })?;
        Ok(Self {
            process,
            mapping,
            bytes,
        })
    }

    /// Where the symbols `wanted` of a mapping's file are in the process: from
    /// its symbol table, or its dynamic one if it has none, and from its
    /// separate debug info where the system keeps that, as for the functions
    /// of a stripped library only that names.
    /// What its code runs on.
    pub(super) fn architecture(&self) -> Result<object::Architecture, Error> {
        Ok(parse(&self.bytes, self.mapping)?.0.architecture())
    }

    pub(super) fn symbols(
        &self,
        wanted: impl Fn(&str) -> bool,
    ) -> Result<HashMap<String, Range<u64>>, Error> {
        let (process, mapping) = (self.process, self.mapping);
        let (file, data) = parse(&self.bytes, mapping)?;
        let bias = bias(&file, mapping)
            .ok_or_else(|| Error::Unreadable(format!("{} is not mapped as code", mapping.path)))?;
        if file.format() == object::BinaryFormat::MachO {
            let mut found = macho_symbols(&file, data, bias, &wanted);
            // A dSYM keeps its binary's addresses.
            if let Some(uuid) = file.mach_uuid().ok().flatten()
                && let Some(debug) = process.debug_file(&uuid)
                && let Some((debug, data)) = parse_debug(&debug, &uuid)
            {
                for (name, range) in macho_symbols(&debug, data, bias, &wanted) {
                    found.entry(name).or_insert(range);
                }
            }
            return Ok(found);
        }
        let mut found = HashMap::new();
        let mut add = |file: &object::File| {
            for symbol in file.symbols().chain(file.dynamic_symbols()) {
                let Ok(name) = symbol.name() else {
                    continue;
                };
                // Labels, such as one that marks where code ends, are no
                // definitions, but are in a section.
                if symbol.section_index().is_some() && wanted(name) {
                    let start = symbol.address().wrapping_add(bias);
                    let range = start..start.wrapping_add(symbol.size());
                    if symbol.is_global() {
                        found.insert(name.to_owned(), range);
                    } else {
                        found.entry(name.to_owned()).or_insert(range);
                    }
                }
            }
        };
        add(&file);
        let debug = file
            .build_id()
            .ok()
            .flatten()
            .and_then(|id| process.debug_file(id));
        if let Some(debug) = debug
            && let Ok(debug) = object::File::parse(&*debug)
        {
            add(&debug);
        }
        Ok(found)
    }
    /// Where the section `name` of a mapping's file is in the process.
    pub(super) fn section(&self, name: &str) -> Result<Option<Range<u64>>, Error> {
        let mapping = self.mapping;
        let (file, _) = parse(&self.bytes, mapping)?;
        let Some(bias) = bias(&file, mapping) else {
            return Ok(None);
        };
        Ok(file.section_by_name(name).map(|section| {
            let start = section.address().wrapping_add(bias);
            start..start.wrapping_add(section.size())
        }))
    }

    /// The pointers to follow from a thread's thread pointer to its thread-local
    /// `symbol` of a mapping's file, as glibc finds those of a library: the
    /// dynamic linker writes where the variable is where the file's relocation
    /// of it says. `None` until it has.
    ///
    /// A relocation of the module's index has the dynamic linker write the
    /// index it gave the module, by which the thread finds its block of the
    /// module's thread-locals, in a table the thread pointer points to. One of
    /// a TLS descriptor has it write a function that finds the variable, and
    /// its argument: for a block the thread was given at its start, the
    /// variable's offset from the thread pointer, else the module's index and
    /// the variable's offset in its block.
    pub(super) fn thread_local(&self, symbol: &str) -> Result<Option<Vec<i32>>, Error> {
        let (process, mapping) = (self.process, self.mapping);
        let (file, _) = parse(&self.bytes, mapping)?;
        if file.format() != object::BinaryFormat::Elf {
            return Err(Error::Unreadable(format!(
                "uhr finds thread-locals only in ELF files, not in {}",
                mapping.path
            )));
        }
        let bias = bias(&file, mapping)
            .ok_or_else(|| Error::Unreadable(format!("{} is not mapped as code", mapping.path)))?;
        let missing =
            || Error::Unreadable(format!("{} has no thread-local {symbol}", mapping.path));
        let architecture = file.architecture();
        // Where glibc's thread control block keeps the table, and the
        // relocations of a module's index and of a descriptor.
        let (table, module_index, descriptor) = match architecture {
            object::Architecture::X86_64 => (
                8,
                object::elf::R_X86_64_DTPMOD64,
                object::elf::R_X86_64_TLSDESC,
            ),
            object::Architecture::Aarch64 => (
                0,
                object::elf::R_AARCH64_TLS_DTPMOD,
                object::elf::R_AARCH64_TLSDESC,
            ),
            other => {
                return Err(Error::Unreadable(format!(
                    "uhr can't find thread-locals on {other:?}"
                )));
            }
        };
        let (index, variable) = file
            .dynamic_symbols()
            .find(|s| s.name() == Ok(symbol) && s.kind() == object::SymbolKind::Tls)
            .map(|s| (s.index(), s.address()))
            .ok_or_else(missing)?;
        let (slot, kind) = file
            .dynamic_relocations()
            .into_iter()
            .flatten()
            .find_map(|(offset, relocation)| {
                let object::RelocationFlags::Elf { r_type } = relocation.flags() else {
                    return None;
                };
                (relocation.target() == object::RelocationTarget::Symbol(index)
                    && (r_type == module_index || r_type == descriptor))
                    .then_some((offset.wrapping_add(bias), r_type))
            })
            .ok_or_else(missing)?;
        let memory = process.memory();
        let too_far = |offset: u64| Error::Unreadable(format!("{symbol} is {offset:#x} in"));
        if kind == module_index {
            let module = u64_at(memory, "a module's index", slot)?;
            return in_block(table, module, variable).map_err(too_far);
        }
        let function = u64_at(memory, "a TLS descriptor", slot)?;
        let argument = u64_at(memory, "a TLS descriptor", slot.wrapping_add(8))?;
        if function == 0 {
            return Ok(None);
        }
        if returns_its_argument(memory, architecture, function) {
            let offset = i32::try_from(argument as i64).map_err(|_| too_far(argument))?;
            return Ok(Some(vec![offset]));
        }
        let module = u64_at(memory, "a TLS descriptor's module", argument)?;
        let offset = u64_at(
            memory,
            "a TLS descriptor's offset",
            argument.wrapping_add(8),
        )?;
        in_block(table, module, offset).map_err(too_far)
    }
}

/// The symbols `wanted` of a Mach-O file, by their names without the
/// underscore Mach-O starts them with, which C does not write. Its symbols
/// have no sizes, so each ends where the next function, symbol or section
/// starts, or where its section ends.
fn macho_symbols(
    file: &object::File,
    data: &[u8],
    bias: u64,
    wanted: impl Fn(&str) -> bool,
) -> HashMap<String, Range<u64>> {
    let mut bounds = macho::function_starts(file, data);
    bounds.extend(file.symbols().filter_map(|symbol| {
        if symbol.section_index().is_none() || !symbol.is_definition() {
            return None;
        }
        if let Ok(name) = symbol.name()
            && (name.starts_with("ltmp") || name.starts_with('L'))
        {
            return None;
        }
        Some(symbol.address())
    }));
    bounds.extend(file.sections().flat_map(|section| {
        let start = section.address();
        [start, start.wrapping_add(section.size())]
    }));
    bounds.sort_unstable();
    bounds.dedup();
    let mut found = HashMap::new();
    for symbol in file.symbols() {
        let Ok(name) = symbol.name() else {
            continue;
        };
        let name = name.strip_prefix('_').unwrap_or(name);
        if symbol.section_index().is_none() || !wanted(name) {
            continue;
        }
        let start = symbol.address();
        let end = bounds
            .get(bounds.partition_point(|&bound| bound <= start))
            .copied()
            .unwrap_or(start);
        found
            .entry(name.to_owned())
            .or_insert(start.wrapping_add(bias)..end.wrapping_add(bias));
    }
    found
}

/// The build id of the 64-bit ELF file a mapping maps from its start, read
/// from the notes the program headers say it holds, in the process's
/// memory, which saves reading the file.
pub(super) fn mapped_build_id(memory: &dyn Memory, mapping: &Mapping) -> Option<Vec<u8>> {
    const PT_NOTE: u32 = 4;
    const NT_GNU_BUILD_ID: u32 = 3;
    if mapping.file_offset != 0 {
        return None;
    }
    let size = mapping.end.saturating_sub(mapping.start);
    let header = bytes_at(memory, "an ELF header", mapping.start, 64).ok()?;
    // 64-bit little-endian ELF.
    if &header[..6] != b"\x7fELF\x02\x01" {
        return None;
    }
    let half = |at: usize| u64::from(u16::from_le_bytes([header[at], header[at + 1]]));
    let (table, entry, count) = (
        u64::from_le_bytes(header[32..40].try_into().ok()?),
        half(54),
        half(56),
    );
    let fits = |from: u64, length: u64| from.checked_add(length).is_some_and(|end| end <= size);
    let table_bytes = entry.checked_mul(count)?;
    if !fits(table, table_bytes) || entry < 56 {
        return None;
    }
    let headers = bytes_at(
        memory,
        "ELF program headers",
        mapping.start.checked_add(table)?,
        usize::try_from(table_bytes).ok()?,
    )
    .ok()?;
    for header in headers.chunks_exact(entry as usize) {
        let kind = u32::from_le_bytes(header[0..4].try_into().ok()?);
        let offset = u64::from_le_bytes(header[8..16].try_into().ok()?);
        let length = u64::from_le_bytes(header[32..40].try_into().ok()?);
        if kind != PT_NOTE || !fits(offset, length) || length > 1 << 16 {
            continue;
        }
        let notes = bytes_at(
            memory,
            "ELF notes",
            mapping.start.checked_add(offset)?,
            length as usize,
        )
        .ok()?;
        let mut at = 0;
        while at + 12 <= notes.len() {
            let word =
                |at: usize| u32::from_le_bytes(notes[at..at + 4].try_into().unwrap()) as usize;
            let (name, desc, kind) = (word(at), word(at + 4), word(at + 8) as u32);
            let name_at = at + 12;
            let desc_at = name
                .checked_next_multiple_of(4)
                .and_then(|n| name_at.checked_add(n));
            let end = desc
                .checked_next_multiple_of(4)
                .and_then(|d| desc_at?.checked_add(d));
            let (Some(desc_at), Some(end)) = (desc_at, end) else {
                break;
            };
            if end > notes.len() {
                break;
            }
            if kind == NT_GNU_BUILD_ID && &notes[name_at..name_at + name] == b"GNU\0" {
                return Some(notes[desc_at..desc_at + desc].to_vec());
            }
            at = end;
        }
    }
    None
}

/// Where the symbols `wanted` of the separate debug info of the file with
/// `build_id` are in the process, mapped by `mapping`, where the system
/// keeps that info. Debug info keeps the program headers of its file, which
/// say where the mapping put it.
pub(super) fn debug_symbols(
    process: &dyn Process,
    mapping: &Mapping,
    build_id: &[u8],
    wanted: impl Fn(&str) -> bool,
) -> HashMap<String, Range<u64>> {
    let mut found = HashMap::new();
    let Some(bytes) = process.debug_file(build_id) else {
        return found;
    };
    let Some((file, data)) = parse_debug(&bytes, build_id) else {
        return found;
    };
    let Some(bias) = bias(&file, mapping) else {
        return found;
    };
    if file.format() == object::BinaryFormat::MachO {
        return macho_symbols(&file, data, bias, wanted);
    }
    for symbol in file.symbols() {
        if let Ok(name) = symbol.name()
            && symbol.section_index().is_some()
            && wanted(name)
        {
            let start = symbol.address().wrapping_add(bias);
            found
                .entry(name.to_owned())
                .or_insert(start..start.wrapping_add(symbol.size()));
        }
    }
    found
}

/// A file of debug info for the file with `build_id`, and its bytes: in a
/// universal Mach-O file, the slice with that UUID. One with another UUID,
/// as a dSYM of another build, is not.
fn parse_debug<'a>(bytes: &'a [u8], build_id: &[u8]) -> Option<(object::File<'a>, &'a [u8])> {
    let uuid = <[u8; 16]>::try_from(build_id).ok();
    let data = &bytes[macho::slice(bytes, uuid)];
    let file = object::File::parse(data).ok()?;
    match file.mach_uuid().ok().flatten() {
        Some(found) if Some(found) != uuid => None,
        _ => Some((file, data)),
    }
}

/// The object a mapping's file holds, and its bytes: in a universal Mach-O
/// file, the slice that ran, which has the recorded UUID. A Mach-O file
/// with another UUID is another build than the one mapped.
fn parse<'a>(bytes: &'a [u8], mapping: &Mapping) -> Result<(object::File<'a>, &'a [u8]), Error> {
    let invalid = |source| Error::File {
        path: mapping.path.clone(),
        source: io::Error::new(io::ErrorKind::InvalidData, source),
    };
    let uuid = mapping.build_id.as_deref().and_then(macho::uuid);
    let data = &bytes[macho::slice(bytes, uuid)];
    let file = object::File::parse(data).map_err(|e| invalid(e.to_string()))?;
    let found = file.mach_uuid().ok().flatten();
    if let (Some(uuid), Some(found)) = (uuid, found)
        && uuid != found
    {
        return Err(invalid("another build than the one mapped".into()));
    }
    Ok((file, data))
}

/// The most modules with thread-locals a process has, past which the
/// dynamic linker has written no index of one.
const MAX_MODULES: u64 = 1 << 16;

/// The path to the variable at `offset` in the block of module `module`,
/// or the offset, too far to follow. The dynamic linker gives modules
/// indexes from 1, so 0 is one it has not written yet.
fn in_block(table: i32, module: u64, offset: u64) -> Result<Option<Vec<i32>>, u64> {
    if !(1..MAX_MODULES).contains(&module) {
        return Ok(None);
    }
    // Each entry of the table is a pointer and what to free.
    let entry = (module * 16) as i32;
    let offset = i32::try_from(offset).map_err(|_| offset)?;
    Ok(Some(vec![table, entry, offset]))
}

/// Whether the function a TLS descriptor holds is glibc's for a block the
/// thread was given at its start, which returns the descriptor's argument.
/// The dynamic linker keeps no symbols, so it is known by its code.
fn returns_its_argument(
    memory: &dyn Memory,
    architecture: object::Architecture,
    function: u64,
) -> bool {
    let Ok(code) = bytes_at(memory, "a TLS descriptor's function", function, 12) else {
        return false;
    };
    match architecture {
        // An optional `endbr64`, `mov rax, [rax + 8]`, `ret`.
        object::Architecture::X86_64 => {
            let code = code
                .strip_prefix(&[0xf3, 0x0f, 0x1e, 0xfa])
                .unwrap_or(&code);
            code.starts_with(&[0x48, 0x8b, 0x40, 0x08, 0xc3])
        }
        // `bti c`, or a `nop` in its place where glibc is built without
        // BTI, then `ldr x0, [x0, #8]`, `ret`.
        object::Architecture::Aarch64 => {
            let words: Vec<u32> = code
                .as_chunks()
                .0
                .iter()
                .map(|&word| u32::from_le_bytes(word))
                .collect();
            let words = match words.first() {
                Some(0xd503_245f | 0xd503_201f) => &words[1..],
                _ => &words[..],
            };
            words.starts_with(&[0xf940_0400, 0xd65f_03c0])
        }
        _ => false,
    }
}

/// What to add to an address in the file to get where the process has it.
fn bias(file: &object::File, mapping: &Mapping) -> Option<u64> {
    // On macOS a mapping's offset is from the start of its image's
    // `__TEXT`, which the image's slide moves with the rest.
    if file.format() == object::BinaryFormat::MachO {
        let text = file
            .segments()
            .find(|segment| segment.name() == Ok(Some("__TEXT")))?;
        return Some(
            mapping
                .start
                .wrapping_sub(mapping.file_offset)
                .wrapping_sub(text.address()),
        );
    }
    let mapped_len = mapping.end.saturating_sub(mapping.start);
    file.segments().find_map(|segment| {
        let (offset, size) = segment.file_range();
        // On 4 KiB, 16 KiB, or 64 KiB pages, the kernel rounds mapping.file_offset
        // down to the host page boundary, which can precede `offset`.
        let inside = mapping.file_offset < offset.saturating_add(size)
            && offset < mapping.file_offset.saturating_add(mapped_len)
            && offset.saturating_sub(mapping.file_offset) < 65536;
        inside.then(|| {
            let address = segment
                .address()
                .wrapping_add(mapping.file_offset)
                .wrapping_sub(offset);
            mapping.start.wrapping_sub(address)
        })
    })
}

/// Reads one plain number at `address`, as `what`.
pub(super) fn read<const N: usize>(
    memory: &dyn Memory,
    what: &'static str,
    address: u64,
) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    memory
        .read(address, &mut bytes)
        .map_err(|source| Error::Read {
            what,
            address,
            source,
        })?;
    Ok(bytes)
}

pub(super) fn u64_at(memory: &dyn Memory, what: &'static str, address: u64) -> Result<u64, Error> {
    read(memory, what, address).map(u64::from_ne_bytes)
}

pub(super) fn u32_at(memory: &dyn Memory, what: &'static str, address: u64) -> Result<u32, Error> {
    read(memory, what, address).map(u32::from_ne_bytes)
}

/// A number for what tells code from other code a runtime keeps at its
/// address, as `Interpreter::identity` gives one.
pub(super) fn identity_of(what: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    what.hash(&mut hasher);
    hasher.finish()
}

/// The `length` bytes of the string at `address`, which `what` names the
/// kind of, unless that is longer than any uhr reads.
pub(super) fn string_bytes(
    memory: &dyn Memory,
    what: &'static str,
    address: u64,
    length: u64,
) -> Result<Vec<u8>, Error> {
    if length > MAX_STRING {
        return Err(Error::Torn(format!("{what} of {length} bytes")));
    }
    bytes_at(memory, what, address, length as usize)
}

pub(super) fn bytes_at(
    memory: &dyn Memory,
    what: &'static str,
    address: u64,
    len: usize,
) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; len];
    memory
        .read(address, &mut bytes)
        .map_err(|source| Error::Read {
            what,
            address,
            source,
        })?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Code(Vec<u8>);

    impl Memory for Code {
        fn read(&self, address: u64, into: &mut [u8]) -> io::Result<()> {
            let code = self.0.get(address as usize..address as usize + into.len());
            into.copy_from_slice(code.ok_or(io::ErrorKind::InvalidInput)?);
            Ok(())
        }
    }

    #[test]
    fn knows_the_function_of_a_block_given_at_the_start() {
        let arm = |words: &[u32]| {
            let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            code.resize(16, 0);
            returns_its_argument(&Code(code), object::Architecture::Aarch64, 0)
        };
        // As Ubuntu 24.04's glibc for arm64 has it, without BTI.
        assert!(arm(&[0xd503_201f, 0xf940_0400, 0xd65f_03c0]));
        assert!(arm(&[0xd503_245f, 0xf940_0400, 0xd65f_03c0]));
        assert!(!arm(&[0xf81f_0fe1, 0xf940_0400, 0xd53b_d041]));
        let mut code = vec![0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x8b, 0x40, 0x08, 0xc3];
        code.resize(16, 0xcc);
        assert!(returns_its_argument(
            &Code(code),
            object::Architecture::X86_64,
            0
        ));
    }

    #[test]
    fn waits_for_the_dynamic_linker() {
        assert_eq!(in_block(8, 0, 16), Ok(None));
        assert_eq!(in_block(8, 2, 16), Ok(Some(vec![8, 32, 16])));
        assert_eq!(in_block(8, 2, 1 << 40), Err(1 << 40));
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod glibc {
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::fs::{self, File};
    use std::os::unix::fs::FileExt;
    use std::path::Path;
    use std::process::Command;

    use super::*;

    unsafe extern "C" {
        fn dlopen(file: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    /// This process, as uhr reads another.
    struct Itself {
        mappings: Vec<Mapping>,
        memory: File,
    }

    impl Memory for Itself {
        fn read(&self, address: u64, into: &mut [u8]) -> io::Result<()> {
            self.memory.read_exact_at(into, address)
        }
    }

    impl Process for Itself {
        fn mappings(&self) -> &[Mapping] {
            &self.mappings
        }
        fn memory(&self) -> &dyn Memory {
            self
        }
        fn file(&self, mapping: &Mapping) -> io::Result<Vec<u8>> {
            fs::read(&mapping.path)
        }
    }

    fn itself() -> Itself {
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let mappings = maps
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let (start, end) = fields[0].split_once('-')?;
                Some(Mapping {
                    pid: Some(std::process::id()),
                    start: u64::from_str_radix(start, 16).ok()?,
                    end: u64::from_str_radix(end, 16).ok()?,
                    file_offset: u64::from_str_radix(fields[2], 16).ok()?,
                    path: fields.get(5)?.to_string(),
                    build_id: None,
                    time_ns: None,
                })
            })
            .collect();
        let memory = File::open("/proc/self/mem").unwrap();
        Itself { mappings, memory }
    }

    /// Builds a library whose thread-local `current` `set` sets, and loads
    /// it.
    fn load(dir: &Path, name: &str, flags: &[&str]) -> Option<unsafe extern "C" fn(u64)> {
        let source = dir.join(format!("{name}.c"));
        // A large block is past what glibc gives a thread at its start.
        let large = if name.contains("large") { 1 << 16 } else { 1 };
        fs::write(
            &source,
            format!(
                "__thread unsigned long current, pad[{large}];\n\
                 void set(unsigned long value) {{ current = value; pad[0] = value; }}\n"
            ),
        )
        .unwrap();
        let library = dir.join(format!("lib{name}.so"));
        let built = Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(&library)
            .args(flags)
            .arg(&source)
            .status()
            .ok()?;
        assert!(built.success(), "cc failed");
        let path = CString::new(library.to_str().unwrap()).unwrap();
        let handle = unsafe { dlopen(path.as_ptr(), 2) };
        assert!(!handle.is_null());
        let set = unsafe { dlsym(handle, c"set".as_ptr()) };
        assert!(!set.is_null());
        Some(unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn(u64)>(set) })
    }

    /// What the path from this thread's thread pointer leads to.
    fn follow(process: &Itself, path: &[i32]) -> u64 {
        let pointer: u64;
        // glibc's thread control block starts with a pointer to itself.
        unsafe { std::arch::asm!("mov {}, fs:0", out(reg) pointer) };
        path.iter().fold(pointer, |at, &offset| {
            u64_at(process, "a test", at.wrapping_add_signed(i64::from(offset))).unwrap()
        })
    }

    #[test]
    fn finds_thread_locals_as_glibc_does() {
        let dir = std::env::temp_dir().join(format!("uhr-tls-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // Each with the pointers its path follows: by the module's index,
        // from the thread pointer, then by the index a descriptor holds.
        let libraries = [
            ("module", &[][..], 3),
            ("descriptor", &["-mtls-dialect=gnu2"][..], 1),
            ("large_descriptor", &["-mtls-dialect=gnu2"][..], 3),
        ];
        for (name, flags, pointers) in libraries {
            let Some(set) = load(&dir, name, flags) else {
                eprintln!("skipped: needs a C compiler");
                break;
            };
            let value = 0x1234_5678 + name.len() as u64;
            unsafe { set(value) };
            let process = itself();
            let mapping = process
                .mappings
                .iter()
                .find(|m| m.path.ends_with(&format!("/lib{name}.so")) && m.file_offset == 0)
                .unwrap();
            let path = Binary::read(&process, mapping)
                .unwrap()
                .thread_local("current")
                .unwrap()
                .unwrap();
            assert_eq!(path.len(), pointers, "{name}: {path:?}");
            assert_eq!(follow(&process, &path), value, "{name}: {path:?}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macho_files {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::*;

    /// A process that maps one file, whose memory uhr does not read.
    struct Mapped(Vec<Mapping>);

    impl Memory for Mapped {
        fn read(&self, _address: u64, _into: &mut [u8]) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    impl Process for Mapped {
        fn mappings(&self) -> &[Mapping] {
            &self.0
        }
        fn file(&self, mapping: &Mapping) -> io::Result<Vec<u8>> {
            fs::read(&mapping.path)
        }
        /// As uhr's sampler finds it: in the dSYM beside the file.
        fn debug_file(&self, _build_id: &[u8]) -> Option<Vec<u8>> {
            let path = Path::new(&self.0[0].path);
            let name = path.file_name()?.to_str()?;
            fs::read(format!(
                "{}.dSYM/Contents/Resources/DWARF/{name}",
                path.display()
            ))
            .ok()
        }
        fn memory(&self) -> &dyn Memory {
            self
        }
    }

    fn uuid(file: &Path) -> String {
        let output = Command::new("dwarfdump")
            .arg("--uuid")
            .arg(file)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        text.split_whitespace()
            .nth(1)
            .unwrap()
            .replace('-', "")
            .to_lowercase()
    }

    /// Builds `source` into a library in `dir`, with a dSYM beside it, and
    /// strips what the library says of its own functions.
    fn stripped(dir: &Path, name: &str, source: &str) -> PathBuf {
        let path = dir.join(format!("{name}.c"));
        fs::write(&path, source).unwrap();
        let object = dir.join(format!("{name}.o"));
        let library = dir.join(format!("lib{name}.dylib"));
        let run = |command: &mut Command| assert!(command.status().unwrap().success());
        // dsymutil reads the DWARF from the object files the library names.
        run(Command::new("cc")
            .args(["-c", "-g", "-O1", "-o"])
            .arg(&object)
            .arg(&path));
        run(Command::new("cc")
            .args(["-shared", "-o"])
            .arg(&library)
            .arg(&object));
        run(Command::new("dsymutil").arg(&library));
        run(Command::new("strip").arg("-x").arg(&library));
        library
    }

    #[test]
    fn finds_what_only_the_dsym_names() {
        let dir = std::env::temp_dir().join(format!("uhr-dsym-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let source = "static int __attribute__((noinline)) hidden(int x) { return x * 7; }\n\
                      int shown(int x) { return hidden(x) + 1; }\n";
        let library = stripped(&dir, "hidden", source);
        let mapping = |library: &Path, build_id: String| Mapping {
            pid: Some(1),
            start: 0x1_0000_0000,
            end: 0x1_0000_4000,
            file_offset: 0,
            path: library.to_str().unwrap().to_owned(),
            build_id: Some(build_id),
            time_ns: None,
        };
        let process = Mapped(vec![mapping(&library, uuid(&library))]);
        let wanted = |name: &str| matches!(name, "hidden" | "shown");
        let found = Binary::read(&process, &process.0[0])
            .unwrap()
            .symbols(wanted)
            .unwrap();
        assert!(found.contains_key("shown"), "{found:?}");
        assert!(found.contains_key("hidden"), "{found:?}");
        let id = super::macho::uuid(&uuid(&library)).unwrap();
        let debug = debug_symbols(&process, &process.0[0], &id, wanted);
        assert_eq!(debug.get("hidden"), found.get("hidden"));

        // The dSYM of another build names nothing.
        let other = stripped(&dir, "other", "int shown(int x) { return x; }\n");
        let dsym = |library: &Path| library.with_extension("dylib.dSYM");
        fs::remove_dir_all(dsym(&library)).unwrap();
        fs::rename(dsym(&other), dsym(&library)).unwrap();
        let found = Binary::read(&process, &process.0[0])
            .unwrap()
            .symbols(wanted)
            .unwrap();
        assert!(!found.contains_key("hidden"), "{found:?}");
        assert!(debug_symbols(&process, &process.0[0], &id, wanted).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Each slice's UUID, as uhr records it, and the address `nm` gives each
    /// of `names` in it.
    fn slices(library: &Path, names: &[&str]) -> Vec<(String, Vec<u64>)> {
        let output = Command::new("dwarfdump")
            .arg("--uuid")
            .arg(library)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        text.lines()
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let uuid = fields[1].replace('-', "").to_lowercase();
                let arch = fields[2].trim_matches(['(', ')']);
                let nm = Command::new("nm")
                    .args(["-arch", arch])
                    .arg(library)
                    .output()
                    .unwrap();
                let nm = String::from_utf8(nm.stdout).unwrap();
                let address = |name: &str| {
                    nm.lines()
                        .find_map(|line| {
                            let fields: Vec<&str> = line.split_whitespace().collect();
                            (fields[2] == format!("_{name}"))
                                .then(|| u64::from_str_radix(fields[0], 16).unwrap())
                        })
                        .unwrap()
                };
                (uuid, names.iter().map(|name| address(name)).collect())
            })
            .collect()
    }

    #[test]
    fn finds_the_functions_of_the_slice_that_ran() {
        let dir = std::env::temp_dir().join(format!("uhr-macho-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("f.c");
        fs::write(
            &source,
            "int counter;\n\
             int first(int x) { counter += x; return x * 3; }\n\
             int second(int x) { return first(x) + 1; }\n",
        )
        .unwrap();
        let library = dir.join("libf.dylib");
        let built = Command::new("cc")
            .args(["-shared", "-O1", "-arch", "arm64", "-arch", "x86_64", "-o"])
            .arg(&library)
            .arg(&source)
            .status()
            .unwrap();
        assert!(built.success(), "cc failed");
        let slices = slices(&library, &["first", "second"]);
        assert_eq!(slices.len(), 2);
        let start = 0x1_2340_0000;
        for (uuid, addresses) in slices {
            let process = Mapped(vec![Mapping {
                pid: Some(1),
                start,
                end: start + 0x4000,
                file_offset: 0,
                path: library.to_str().unwrap().to_owned(),
                build_id: Some(uuid.clone()),
                time_ns: None,
            }]);
            let found = Binary::read(&process, &process.0[0])
                .unwrap()
                .symbols(|name| matches!(name, "first" | "second" | "counter"))
                .unwrap();
            let (first, second) = (start + addresses[0], start + addresses[1]);
            assert_eq!(found["first"], first..second, "{uuid}");
            assert_eq!(found["second"].start, second, "{uuid}");
            assert!(!found["second"].is_empty(), "{uuid}");
            assert!(found.contains_key("counter"), "{uuid}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
