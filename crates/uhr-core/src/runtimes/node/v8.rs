//! V8's frames, which it keeps on the native stack: the frame of each
//! JavaScript function holds its context and its `JSFunction`, whose
//! `SharedFunctionInfo` names it.
//!
//! V8 says where its structures keep most of what uhr reads, for debuggers,
//! in its `v8dbg_` symbols. Those don't say how a `ScopeInfo` lays out what
//! follows its fixed fields, which is that of the headers of V8 11, 12 and
//! 13, as Node 20, 22 and 24 run them.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ops::Range;

use tracing::debug;

use super::super::process::{
    Binary, MAX_STRING, binaries, bytes_at, identity_of, missing, u32_at, u64_at,
};
use super::super::text;
use super::super::{
    Awaits, Code, Copy, Error, Found, Frames, Interpreter, Memory, PathStep, Process, Read, Record,
    Runtime, Walk, WalkedFrame,
};

/// The longest source read to find lines in, in characters, and the most
/// lines of a script read.
const MAX_SOURCE: usize = 16 << 20;
const MAX_LINES: usize = 1 << 24;

/// How deep a string of strings is read.
const MAX_PARTS: usize = 64;

/// The bit of `kUncachedExternalStringMask` in V8's headers, for V8 11,
/// which does not publish its types of uncached strings.
const UNCACHED_EXTERNAL_STRING: u16 = 1 << 4;

/// Below this, no address is an object's.
const MIN_ADDRESS: u64 = 4096;

/// What a `ScopeInfo` keeps past its map, of 8-byte tagged values: its
/// flags, the number of context locals, then the parts its flags say it
/// has, with where the function starts in its script among them.
const SCOPE_FLAGS: u64 = 8;
const SCOPE_CONTEXT_LOCALS: u64 = 24;
const SCOPE_PARTS: u64 = 32;
/// Context locals past this many keep their names in a table of their own.
const SCOPE_MAX_INLINED_NAMES: u64 = 75;

/// What V8 does not publish of how an async function waits, from the
/// headers of V8 11 to 13, in 8-byte tagged values past the map. The
/// builtin that resumes an async function runs in the context of its
/// `await`, whose third slot holds the function's `JSAsyncFunctionObject`.
/// That holds its function and the promise of its result, a `JSPromise` its
/// reactions and its flags, which say it is pending in their low two bits,
/// and a `PromiseReaction` a handler, of the `await` of the function that
/// waits, whichever of the two where V8 keeps more in a reaction.
const AWAIT_CONTEXT_SLOT: u64 = 2;
const GENERATOR_FUNCTION: u64 = 24;
const ASYNC_FUNCTION_PROMISE: u64 = 80;
const PROMISE_REACTIONS: u64 = 24;
const PROMISE_FLAGS: u64 = 32;
const PROMISE_STATUS_MASK: u64 = 0b11;
const REACTION_HANDLER: u64 = 24;

/// How one major version of V8 lays out a `ScopeInfo`'s parts.
#[derive(Debug, Clone, Copy)]
struct Scopes {
    /// Whether its flags are a Smi rather than 32 bits.
    smi_flags: bool,
    /// Whether where the function starts comes first, rather than after
    /// its name, for the scopes that say.
    position_first: bool,
    /// Whether a module's scope keeps its number of variables before the
    /// names of its locals, rather than last.
    module_count_first: bool,
    module_scope: u32,
    /// The scopes that say where they start, where that comes after the
    /// name, and a class's scope, which does where it is not empty.
    positioned: &'static [u32],
    class_scope: u32,
}

fn scopes(major: u32) -> Option<Scopes> {
    // Function, script, eval, module and shadow realm scopes, as V8 11 and
    // 12 number them.
    let positioned = &[2, 4, 1, 3, 8];
    match major {
        11 | 12 => Some(Scopes {
            smi_flags: true,
            position_first: false,
            module_count_first: major == 12,
            module_scope: 3,
            positioned,
            class_scope: 0,
        }),
        13 => Some(Scopes {
            smi_flags: false,
            position_first: true,
            module_count_first: true,
            module_scope: 5,
            positioned: &[],
            class_scope: 2,
        }),
        _ => None,
    }
}

/// The `v8dbg_` constants uhr reads, by name or by the start of one.
#[derive(Debug, Clone)]
struct Layout {
    fp_context: i32,
    fp_function: i32,
    heap_object_tag: u64,
    heap_object_tag_mask: u64,
    smi_tag_mask: u64,
    smi_shift: u32,
    map: u64,
    instance_type: u64,
    /// Where a map keeps the size of its objects, in words, where V8 says.
    instance_words: Option<u64>,
    function_shared: u64,
    function_context: u64,
    shared_name: u64,
    shared_script: u64,
    script_name: u64,
    script_source: u64,
    script_line_ends: u64,
    string_length: u64,
    one_byte_chars: u64,
    two_byte_chars: u64,
    cons_first: u64,
    cons_second: u64,
    thin_actual: u64,
    sliced_parent: u64,
    sliced_offset: u64,
    external_resource: u64,
    array_length: u64,
    array_data: u64,
    shared_type: u16,
    async_function_type: u16,
    reaction_type: u16,
    scope_type: u16,
    script_type: u16,
    array_type: u16,
    first_nonstring_type: u16,
    representation_mask: u16,
    encoding_mask: u16,
    one_byte_tag: u16,
    seq_tag: u16,
    cons_tag: u16,
    thin_tag: u16,
    sliced_tag: u16,
    external_tag: u16,
    /// The bit of the type of an external string that keeps no address of
    /// its characters.
    uncached: u16,
}

impl Layout {
    fn read(memory: &dyn Memory, symbols: &HashMap<String, Range<u64>>) -> Result<Self, Error> {
        let at = |name: &str| {
            let exact = symbols.get(&format!("v8dbg_{name}"));
            // Field names end with their type, which changes across
            // versions.
            let field = || {
                let prefix = format!("v8dbg_{name}__");
                symbols
                    .iter()
                    .find(|(symbol, _)| symbol.starts_with(&prefix))
                    .map(|(_, range)| range)
            };
            exact
                .or_else(field)
                .map(|range| range.start)
                .ok_or_else(|| Error::Unreadable(format!("V8 has no v8dbg_{name}")))
        };
        let int = |name: &str| -> Result<i32, Error> {
            Ok(u32_at(memory, "a V8 constant", at(name)?)? as i32)
        };
        let offset = |name: &str| -> Result<u64, Error> {
            u64::try_from(int(name)?)
                .map_err(|_| Error::Unreadable(format!("V8's {name} is negative")))
        };
        let small = |name: &str| -> Result<u16, Error> { Ok(int(name)? as u16) };
        if int("TaggedSize")? != 8 || int("SystemPointerSize")? != 8 {
            return Err(Error::Unreadable(
                "V8 compresses its pointers, which uhr can't read yet".into(),
            ));
        }
        Ok(Self {
            fp_context: int("off_fp_context")?,
            fp_function: int("off_fp_function")?,
            heap_object_tag: offset("HeapObjectTag")?,
            heap_object_tag_mask: offset("HeapObjectTagMask")?,
            smi_tag_mask: offset("SmiTagMask")?,
            smi_shift: (int("SmiShiftSize")? + int("SmiValueShift")?) as u32,
            map: offset("class_HeapObject__map")?,
            instance_type: offset("class_Map__instance_type")?,
            instance_words: offset("class_Map__instance_size_in_words").ok(),
            function_shared: offset("class_JSFunction__shared")?,
            function_context: offset("class_JSFunction__context")?,
            shared_name: offset("class_SharedFunctionInfo__name_or_scope_info")?,
            // A `DebugInfo` there before V8 12 is for a function being
            // debugged.
            shared_script: offset("class_SharedFunctionInfo__script")
                .or_else(|_| offset("class_SharedFunctionInfo__script_or_debug_info"))?,
            script_name: offset("class_Script__name")?,
            script_source: offset("class_Script__source")?,
            script_line_ends: offset("class_Script__line_ends")?,
            string_length: offset("class_String__length")?,
            one_byte_chars: offset("class_SeqOneByteString__chars")?,
            two_byte_chars: offset("class_SeqTwoByteString__chars")?,
            cons_first: offset("class_ConsString__first")?,
            cons_second: offset("class_ConsString__second")?,
            thin_actual: offset("class_ThinString__actual")?,
            sliced_parent: offset("class_SlicedString__parent")?,
            sliced_offset: offset("class_SlicedString__offset")?,
            external_resource: offset("class_ExternalString__resource")?,
            array_length: offset("class_FixedArrayBase__length")?,
            array_data: offset("class_FixedArray__data")?,
            shared_type: small("type_SharedFunctionInfo__SHARED_FUNCTION_INFO_TYPE")?,
            async_function_type: small(
                "type_JSAsyncFunctionObject__JS_ASYNC_FUNCTION_OBJECT_TYPE",
            )?,
            reaction_type: small("type_PromiseReaction__PROMISE_REACTION_TYPE")?,
            scope_type: small("type_ScopeInfo__SCOPE_INFO_TYPE")?,
            script_type: small("type_Script__SCRIPT_TYPE")?,
            array_type: small("type_FixedArray__FIXED_ARRAY_TYPE")?,
            first_nonstring_type: small("FirstNonstringType")?,
            representation_mask: small("StringRepresentationMask")?,
            encoding_mask: small("StringEncodingMask")?,
            one_byte_tag: small("OneByteStringTag")?,
            seq_tag: small("SeqStringTag")?,
            cons_tag: small("ConsStringTag")?,
            thin_tag: small("ThinStringTag")?,
            sliced_tag: small("SlicedStringTag")?,
            external_tag: small("ExternalStringTag")?,
            uncached: match (
                small("type_UncachedExternalString__UNCACHED_EXTERNAL_ONE_BYTE_STRING_TYPE"),
                small("type_ExternalOneByteString__EXTERNAL_ONE_BYTE_STRING_TYPE"),
            ) {
                (Ok(uncached), Ok(cached)) => uncached ^ cached,
                _ => UNCACHED_EXTERNAL_STRING,
            },
        })
    }
}

/// How the sampler finds the async functions that wait for one a thread
/// runs, as V8's own async stack traces do, from the frame of the builtin
/// that resumed it: `copied_from` is where a frame's copy starts.
fn awaits(layout: &Layout, copied_from: i32) -> Awaits {
    // Of a tagged pointer.
    let field = |offset: u64| (offset as i64 - layout.heap_object_tag as i64) as i32;
    let object = |word: i32| {
        (
            word as u32,
            layout.heap_object_tag_mask,
            layout.heap_object_tag,
        )
    };
    let is = |kind: u16| PathStep {
        via: Some(field(layout.instance_type)),
        ..PathStep::check(field(layout.map), 0xffff, u64::from(kind))
    };
    let state = is(layout.async_function_type);
    let slot = field(layout.array_data.wrapping_add(8 * AWAIT_CONTEXT_SLOT));
    let pending = PathStep::check(
        field(PROMISE_FLAGS),
        PROMISE_STATUS_MASK << layout.smi_shift,
        0,
    );
    Awaits {
        // As `frame` tells one: its context, its function and that
        // function's `SharedFunctionInfo` are objects.
        frame: vec![
            object(layout.fp_context.wrapping_sub(copied_from)),
            object(layout.fp_function.wrapping_sub(copied_from)),
            object(-copied_from),
        ],
        copy_code: layout.fp_function.wrapping_sub(copied_from) as u32,
        start: vec![PathStep::to(layout.fp_context), PathStep::to(slot)],
        state: vec![state],
        code: vec![PathStep::to(field(GENERATOR_FUNCTION))],
        next: vec![vec![
            PathStep::to(field(ASYNC_FUNCTION_PROMISE)),
            pending,
            PathStep::to(field(PROMISE_REACTIONS)),
            is(layout.reaction_type),
            PathStep::to(field(REACTION_HANDLER)),
            PathStep::to(field(layout.function_context)),
            PathStep::to(slot),
        ]],
    }
}

struct V8 {
    found: Found,
    layout: Layout,
    scopes: Scopes,
    /// The lines of each script, by its address and that of its source,
    /// as V8 can free a script and put another at its address. `None` for
    /// one whose lines could not be read.
    lines: RefCell<HashMap<(u64, u64), Option<Lines>>>,
    /// The size of a `SharedFunctionInfo`, once read from its map.
    shared_bytes: Cell<Option<usize>>,
}

/// Where each line of a script ends, as far as uhr read its source.
struct Lines {
    ends: Vec<u32>,
    read: u64,
}

/// The V8 in `process`: in a `libnode` it maps, or else in a `node`
/// program.
pub(super) fn find(
    node: &dyn Runtime,
    process: &dyn Process,
) -> Result<Option<Box<dyn Interpreter>>, Error> {
    let files = binaries(node, process, |name| name.starts_with("libnode"));
    for mapping in &files {
        let symbols = Binary::read(process, mapping)?.symbols(|name| {
            name.starts_with("v8dbg_")
                || name.starts_with("_ZN2v88internal7Version")
                || name.starts_with("Builtins_Interpreter")
                || (name.starts_with("Builtins_") && name.ends_with("Handler"))
        })?;
        if symbols.contains_key("v8dbg_off_fp_function") {
            let v8 = V8::new(node.name(), process.memory(), &symbols)?;
            return Ok(Some(Box::new(v8)));
        }
    }
    missing(node, &files, "v8dbg_off_fp_function")
}

impl V8 {
    fn new(
        name: &'static str,
        memory: &dyn Memory,
        symbols: &HashMap<String, Range<u64>>,
    ) -> Result<Self, Error> {
        let part = |name: &str| -> Result<u32, Error> {
            let symbol = format!("_ZN2v88internal7Version{name}_E");
            let at = symbols
                .get(&symbol)
                .ok_or_else(|| Error::Unreadable("V8 does not say its version".into()))?;
            u32_at(memory, "V8's version", at.start)
        };
        let (major, minor) = (part("6major")?, part("6minor")?);
        let version = format!("{major}.{minor}.{}.{}", part("6build")?, part("6patch")?);
        let Some(scopes) = scopes(major) else {
            return Err(Error::Unsupported {
                runtime: name,
                build: format!("V8 {version}"),
            });
        };
        let layout = Layout::read(memory, symbols)?;
        let mut eval_loop: Vec<Range<u64>> = symbols
            .iter()
            .filter(|(name, _)| name.starts_with("Builtins_"))
            .map(|(_, range)| range.clone())
            .filter(|range| !range.is_empty())
            .collect();
        eval_loop.sort_by_key(|range| range.start);
        // From the lowest slot uhr reads up to the frame pointer.
        let from = layout.fp_context.min(layout.fp_function);
        let walk = Walk {
            frames: Frames::Native,
            copy: Copy {
                from,
                bytes: from.unsigned_abs(),
                // The `SharedFunctionInfo`, as the garbage collector can
                // move the `JSFunction` before uhr reads it.
                reads: vec![Read {
                    word: layout.fp_function.wrapping_sub(from) as u32,
                    offset: layout.function_shared.wrapping_sub(layout.heap_object_tag) as i32,
                }],
            },
            frame_pointers: true,
            awaits: Some(awaits(&layout, from)),
        };
        Ok(Self {
            found: Found {
                runtime: name,
                version,
                walk,
                eval_loop,
            },
            layout,
            scopes,
            lines: RefCell::new(HashMap::new()),
            shared_bytes: Cell::new(None),
        })
    }

    /// Whether `value` points to an object.
    fn is_object(&self, value: u64) -> bool {
        value & self.layout.heap_object_tag_mask == self.layout.heap_object_tag
            && value >= MIN_ADDRESS
    }

    fn smi(&self, value: u64) -> Option<i64> {
        (value & self.layout.smi_tag_mask == 0).then_some(value as i64 >> self.layout.smi_shift)
    }

    /// Where the object `value` points to starts.
    fn start(&self, value: u64) -> u64 {
        value.wrapping_sub(self.layout.heap_object_tag)
    }

    /// Where the object `value` points to keeps what is at `offset` in it.
    fn at(&self, value: u64, offset: u64) -> u64 {
        self.start(value).wrapping_add(offset)
    }

    /// The tagged value of the field at `offset` of the object at `object`.
    fn field(&self, memory: &dyn Memory, object: u64, offset: u64) -> Result<u64, Error> {
        u64_at(memory, "a V8 object's field", self.at(object, offset))
    }

    /// The instance type of the object `value` points to, `None` for no
    /// object.
    fn type_of(&self, memory: &dyn Memory, value: u64) -> Result<Option<u16>, Error> {
        if !self.is_object(value) {
            return Ok(None);
        }
        let map = self.field(memory, value, self.layout.map)?;
        if !self.is_object(map) {
            return Ok(None);
        }
        let at = self.at(map, self.layout.instance_type);
        let bytes = bytes_at(memory, "a V8 map's instance type", at, 2)?;
        Ok(Some(u16::from_ne_bytes([bytes[0], bytes[1]])))
    }

    fn is_string(&self, memory: &dyn Memory, value: u64) -> Result<bool, Error> {
        Ok(self
            .type_of(memory, value)?
            .is_some_and(|t| t < self.layout.first_nonstring_type))
    }

    /// The first `limit` UTF-16 code units of the string `value` points to.
    fn units(&self, memory: &dyn Memory, value: u64, limit: usize) -> Result<Vec<u16>, Error> {
        let mut units = Vec::new();
        // Each with where in it to start, and how many units to take.
        let mut parts = vec![(value, 0usize, usize::MAX)];
        let mut taken = 0;
        while let Some((part, skip, take)) = parts.pop() {
            if units.len() >= limit {
                break;
            }
            taken += 1;
            if taken > MAX_PARTS {
                return Err(Error::Torn("a V8 string of too many parts".into()));
            }
            let Some(kind) = self.type_of(memory, part)? else {
                return Err(Error::Torn(format!("no V8 string at {part:#x}")));
            };
            let layout = &self.layout;
            if kind >= layout.first_nonstring_type {
                return Err(Error::Torn(format!("no V8 string at {part:#x}")));
            }
            let length = u32_at(
                memory,
                "a V8 string's length",
                self.at(part, layout.string_length),
            )? as usize;
            let take = take
                .min(length.saturating_sub(skip))
                .min(limit - units.len());
            let one_byte = kind & layout.encoding_mask == layout.one_byte_tag;
            let chars = match kind & layout.representation_mask {
                tag if tag == layout.seq_tag => match one_byte {
                    true => self.at(part, layout.one_byte_chars),
                    false => self.at(part, layout.two_byte_chars),
                },
                // As Node keeps its own modules' source. Without pointer
                // compression, the address of its characters follows its
                // resource.
                tag if tag == layout.external_tag && kind & layout.uncached == 0 => u64_at(
                    memory,
                    "a V8 external string",
                    self.at(part, layout.external_resource).wrapping_add(8),
                )?,
                tag if tag == layout.cons_tag => {
                    let first = self.field(memory, part, layout.cons_first)?;
                    let second = self.field(memory, part, layout.cons_second)?;
                    if !self.is_object(first) || !self.is_object(second) {
                        return Err(Error::Torn("a V8 ConsString part is not an object".into()));
                    }
                    let first_length = u32_at(
                        memory,
                        "a V8 string's length",
                        self.at(first, layout.string_length),
                    )? as usize;
                    // The second after the first, which goes on top.
                    if skip + take > first_length {
                        let second_skip = skip.saturating_sub(first_length);
                        let from_first = first_length.saturating_sub(skip);
                        parts.push((second, second_skip, take.saturating_sub(from_first)));
                    }
                    if skip < first_length {
                        parts.push((first, skip, take));
                    }
                    continue;
                }
                tag if tag == layout.thin_tag => {
                    parts.push((self.field(memory, part, layout.thin_actual)?, skip, take));
                    continue;
                }
                tag if tag == layout.sliced_tag => {
                    let parent = self.field(memory, part, layout.sliced_parent)?;
                    let offset = self.field(memory, part, layout.sliced_offset)?;
                    let offset = self.smi(offset).unwrap_or(0).max(0) as usize;
                    parts.push((parent, offset + skip, take));
                    continue;
                }
                _ => {
                    return Err(Error::Torn(
                        "a V8 string kept where only its embedder can read it".into(),
                    ));
                }
            };
            let width = if one_byte { 1 } else { 2 };
            let at = chars.wrapping_add((skip * width) as u64);
            let bytes = bytes_at(memory, "a V8 string", at, take * width)?;
            match one_byte {
                true => units.extend(bytes.iter().map(|&b| u16::from(b))),
                false => units.extend(
                    bytes
                        .as_chunks()
                        .0
                        .iter()
                        .map(|&unit| u16::from_ne_bytes(unit)),
                ),
            }
        }
        Ok(units)
    }

    fn string(&self, memory: &dyn Memory, value: u64) -> Result<String, Error> {
        Ok(text::utf16(self.units(
            memory,
            value,
            MAX_STRING as usize,
        )?))
    }

    /// The name a `ScopeInfo` gives its function, as V8's
    /// `FunctionDebugName` takes it, and where the function starts in its
    /// script.
    fn scope(&self, memory: &dyn Memory, scope: u64) -> Result<(String, Option<u64>), Error> {
        let start = self.start(scope);
        let scopes = &self.scopes;
        let word = |offset: u64| u64_at(memory, "a V8 scope", start.wrapping_add(offset));
        let flags = match scopes.smi_flags {
            true => self.smi(word(SCOPE_FLAGS)?).unwrap_or(0) as u32,
            false => u32_at(
                memory,
                "a V8 scope's flags",
                start.wrapping_add(SCOPE_FLAGS),
            )?,
        };
        let (kind, is_empty) = (flags & 15, (flags >> 29) & 1 == 1);
        if is_empty {
            return Ok((String::new(), None));
        }
        let position_at = |at: u64| -> Result<Option<u64>, Error> {
            Ok(self.smi(word(at)?).and_then(|p| u64::try_from(p).ok()))
        };
        let locals = self
            .smi(word(SCOPE_CONTEXT_LOCALS)?)
            .and_then(|n| u64::try_from(n).ok())
            .filter(|&n| n < 1 << 20)
            .ok_or_else(|| Error::Torn(format!("no V8 scope at {scope:#x}")))?;
        let mut at = SCOPE_PARTS;
        let mut position = None;
        if scopes.position_first {
            position = position_at(at)?;
            at += 16;
        }
        if kind == scopes.module_scope && scopes.module_count_first {
            at += 8;
        }
        // The names of the locals, or a table of them, then their kinds.
        at += 8 * if locals < SCOPE_MAX_INLINED_NAMES {
            locals
        } else {
            1
        };
        at += 8 * locals;
        if (flags >> 10) & 1 == 1 {
            at += 8;
        }
        let mut name = None;
        if (flags >> 12) & 3 != 0 {
            name = Some(word(at)?);
            at += 16;
        }
        let mut inferred = None;
        if (flags >> 14) & 1 == 1 {
            inferred = Some(word(at)?);
            at += 8;
        }
        if !scopes.position_first
            && (scopes.positioned.contains(&kind) || kind == scopes.class_scope)
        {
            position = position_at(at)?;
        }
        for candidate in [name, inferred].into_iter().flatten() {
            if self.is_string(memory, candidate)? {
                let text = self.string(memory, candidate)?;
                if !text.is_empty() {
                    return Ok((text, position));
                }
            }
        }
        Ok((String::new(), position))
    }

    /// The line and column of `position` in the script `script` points to,
    /// from 1.
    fn place(&self, memory: &dyn Memory, script: u64, position: u64) -> Option<(u32, u32)> {
        let source = self.field(memory, script, self.layout.script_source).ok()?;
        let mut lines = self.lines.borrow_mut();
        let lines = lines
            .entry((script, source))
            .or_insert_with(|| {
                self.lines(memory, script)
                    .inspect_err(
                        |error| debug!(%error, script, "reading where a script's lines end"),
                    )
                    .ok()
            })
            .as_ref()?;
        if position >= lines.read {
            return None;
        }
        let line = lines.ends.partition_point(|&end| u64::from(end) < position);
        let starts = match line {
            0 => 0,
            line => u64::from(lines.ends[line - 1]) + 1,
        };
        let column = position.checked_sub(starts)? + 1;
        Some((u32::try_from(line + 1).ok()?, u32::try_from(column).ok()?))
    }

    /// Where each line of a script ends: as V8 keeps them once it needs
    /// them, or else from its source.
    fn lines(&self, memory: &dyn Memory, script: u64) -> Result<Lines, Error> {
        let layout = &self.layout;
        let ends = self.field(memory, script, layout.script_line_ends)?;
        if self.type_of(memory, ends)? == Some(layout.array_type) {
            let length = self.field(memory, ends, layout.array_length)?;
            let length = self.smi(length).unwrap_or(0).max(0) as usize;
            let bytes = bytes_at(
                memory,
                "a V8 script's line ends",
                self.at(ends, layout.array_data),
                8 * length.min(MAX_LINES),
            )?;
            let ends: Vec<u32> = bytes
                .as_chunks()
                .0
                .iter()
                .filter_map(|&word| self.smi(u64::from_ne_bytes(word)))
                .map(|end| end.max(0) as u32)
                .collect();
            // Past the ends read, which line a position is on is not known.
            let read = match length > MAX_LINES {
                true => ends.last().map_or(0, |&end| u64::from(end) + 1),
                false => u64::MAX,
            };
            return Ok(Lines { ends, read });
        }
        let source = self.field(memory, script, layout.script_source)?;
        let units = self.units(memory, source, MAX_SOURCE)?;
        // Short of the limit, that is all of it.
        let read = match units.len() < MAX_SOURCE {
            true => u64::MAX,
            false => units.len() as u64,
        };
        Ok(Lines {
            ends: line_ends(&units),
            read,
        })
    }
}

/// Where each line of source ends, as V8 finds them: at each line
/// terminator JavaScript has, with a CR before an LF ending none.
fn line_ends(units: &[u16]) -> Vec<u32> {
    let (lf, cr) = (u16::from(b'\n'), u16::from(b'\r'));
    units
        .iter()
        .enumerate()
        .filter(|&(at, &unit)| match unit {
            0x2028 | 0x2029 => true,
            unit if unit == cr => units.get(at + 1) != Some(&lf),
            unit => unit == lf,
        })
        .map(|(at, _)| at as u32)
        .collect()
}

impl Interpreter for V8 {
    fn found(&self) -> &Found {
        &self.found
    }

    fn frame(&self, record: &Record) -> WalkedFrame {
        let copy = &self.found.walk.copy;
        let slot = |offset: i32| record.word(offset.wrapping_sub(copy.from) as usize);
        let (context, function) = (slot(self.layout.fp_context), slot(self.layout.fp_function));
        let shared = record.word(copy.bytes as usize);
        // Other frames hold a marker of their type where JavaScript's hold
        // the context, which is no object's address.
        if !self.is_object(context) || !self.is_object(function) || !self.is_object(shared) {
            return WalkedFrame::Native;
        }
        WalkedFrame::Code {
            code: shared,
            instruction: 0,
            entered: false,
        }
    }

    fn waiting(&self, record: &Record) -> Option<u64> {
        let copy = &self.found.walk.copy;
        // The sampler writes only the function, so no context.
        let function = record.word(self.layout.fp_function.wrapping_sub(copy.from) as usize);
        let shared = record.word(copy.bytes as usize);
        (self.is_object(function) && self.is_object(shared)).then_some(shared)
    }

    fn code(&self, memory: &dyn Memory, shared: u64) -> Result<Code, Error> {
        let layout = &self.layout;
        if self.type_of(memory, shared)? != Some(layout.shared_type) {
            return Err(Error::Torn(format!("no V8 function at {shared:#x}")));
        }
        let name = self.field(memory, shared, layout.shared_name)?;
        let (name, position) = match self.type_of(memory, name)? {
            Some(kind) if kind < layout.first_nonstring_type => (self.string(memory, name)?, None),
            Some(kind) if kind == layout.scope_type => self.scope(memory, name)?,
            // A function without a name of its own.
            _ => (String::new(), None),
        };
        let script = self.field(memory, shared, layout.shared_script)?;
        let mut file = String::new();
        let mut start = None;
        if self.type_of(memory, script)? == Some(layout.script_type) {
            let script_name = self.field(memory, script, layout.script_name)?;
            if self.is_string(memory, script_name)? {
                file = self.string(memory, script_name)?;
            }
            if let Some(position) = position {
                start = self.place(memory, script, position);
            }
        }
        Ok(Code {
            name,
            file,
            first_line: start.map_or(0, |(line, _)| line),
            first_column: start.map(|(_, column)| column),
            lines: Vec::new(),
        })
    }

    /// All of the `SharedFunctionInfo`: what it points to, and the numbers
    /// V8 gives it. V8 changes some as the function runs, as when it
    /// compiles it, after which uhr reads the same code again.
    fn identity(&self, memory: &dyn Memory, shared: u64) -> Result<Option<u64>, Error> {
        if !self.is_object(shared) {
            return Err(Error::Torn(format!("no V8 function at {shared:#x}")));
        }
        let Some(bytes) = self.shared_bytes(memory, shared)? else {
            return Ok(None);
        };
        let object = bytes_at(memory, "a V8 function", self.start(shared), bytes)?;
        Ok(Some(identity_of(object)))
    }
}

impl V8 {
    /// The size of a `SharedFunctionInfo`, from the map of the one `shared`
    /// points to, which all share. `None` where V8 does not say where a
    /// map keeps it, or `shared` points to none.
    fn shared_bytes(&self, memory: &dyn Memory, shared: u64) -> Result<Option<usize>, Error> {
        if let Some(bytes) = self.shared_bytes.get() {
            return Ok(Some(bytes));
        }
        let layout = &self.layout;
        let Some(instance_words) = layout.instance_words else {
            return Ok(None);
        };
        if self.type_of(memory, shared)? != Some(layout.shared_type) {
            return Ok(None);
        }
        let map = self.field(memory, shared, layout.map)?;
        let at = self.at(map, instance_words);
        let words = bytes_at(memory, "a V8 map's instance size", at, 1)?[0];
        let bytes = usize::from(words) * 8;
        self.shared_bytes.set(Some(bytes));
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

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
    fn ends_lines_where_javascript_does() {
        let units: Vec<u16> = "a\nb\r\nc\rd\u{2028}e\u{2029}f".encode_utf16().collect();
        assert_eq!(line_ends(&units), [1, 4, 6, 8, 10]);
    }

    #[test]
    fn cons_string_truncates_second_part_to_remaining_slice() {
        let layout = Layout {
            fp_context: 0,
            fp_function: 0,
            heap_object_tag: 1,
            heap_object_tag_mask: 1,
            smi_tag_mask: 1,
            smi_shift: 32,
            map: 0,
            instance_type: 12,
            instance_words: None,
            function_shared: 0,
            function_context: 0,
            shared_name: 0,
            shared_script: 0,
            script_name: 0,
            script_source: 0,
            script_line_ends: 0,
            string_length: 12,
            one_byte_chars: 16,
            two_byte_chars: 16,
            cons_first: 16,
            cons_second: 24,
            thin_actual: 16,
            sliced_parent: 16,
            sliced_offset: 24,
            external_resource: 16,
            array_length: 0,
            array_data: 0,
            shared_type: 0x80,
            async_function_type: 0x81,
            reaction_type: 0x82,
            scope_type: 0x83,
            script_type: 0x84,
            array_type: 0x85,
            first_nonstring_type: 0x40,
            representation_mask: 0x07,
            encoding_mask: 0x08,
            one_byte_tag: 0x08,
            seq_tag: 0x00,
            cons_tag: 0x01,
            thin_tag: 0x05,
            sliced_tag: 0x03,
            external_tag: 0x02,
            uncached: 0x10,
        };
        let v8 = V8 {
            found: Found {
                runtime: "node",
                version: "12.0".into(),
                walk: Walk {
                    frames: Frames::Native,
                    copy: Copy {
                        from: 0,
                        bytes: 16,
                        reads: Vec::new(),
                    },
                    frame_pointers: true,
                    awaits: None,
                },
                eval_loop: Vec::new(),
            },
            layout,
            scopes: scopes(12).unwrap(),
            lines: RefCell::default(),
            shared_bytes: Cell::new(None),
        };

        let base = 0x10000u64;
        let mut buf = vec![0u8; 0x1000];
        let write_u16 = |buf: &mut [u8], off: usize, v: u16| {
            buf[off..off + 2].copy_from_slice(&v.to_ne_bytes());
        };
        let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
            buf[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        };
        let write_u64 = |buf: &mut [u8], off: usize, v: u64| {
            buf[off..off + 8].copy_from_slice(&v.to_ne_bytes());
        };
        let tag = |off: usize| base + off as u64 + 1;

        // Maps with instance_type at +12: seq one-byte (0x08), cons (0x09), sliced (0x0b).
        let (map_seq, map_cons, map_sliced) = (0x100, 0x140, 0x180);
        write_u16(&mut buf, map_seq + 12, 0x08);
        write_u16(&mut buf, map_cons + 12, 0x09);
        write_u16(&mut buf, map_sliced + 12, 0x0b);

        // first = "abc"
        let first = 0x200;
        write_u64(&mut buf, first, tag(map_seq));
        write_u32(&mut buf, first + 12, 3);
        buf[first + 16..first + 19].copy_from_slice(b"abc");

        // second = "defgh"
        let second = 0x240;
        write_u64(&mut buf, second, tag(map_seq));
        write_u32(&mut buf, second + 12, 5);
        buf[second + 16..second + 21].copy_from_slice(b"defgh");

        // cons = first + second ("abcdefgh", len 8)
        let cons = 0x280;
        write_u64(&mut buf, cons, tag(map_cons));
        write_u32(&mut buf, cons + 12, 8);
        write_u64(&mut buf, cons + 16, tag(first));
        write_u64(&mut buf, cons + 24, tag(second));

        // sliced = cons[1..5] ("bcde", offset=1 as Smi, len=4)
        let sliced = 0x2c0;
        write_u64(&mut buf, sliced, tag(map_sliced));
        write_u32(&mut buf, sliced + 12, 4);
        write_u64(&mut buf, sliced + 16, tag(cons));
        write_u64(&mut buf, sliced + 24, 1u64 << 32);

        let memory = Bytes {
            at: base,
            bytes: buf,
        };
        let got = v8.string(&memory, tag(sliced)).unwrap();
        assert_eq!(got, "bcde");
    }
}
