use std::collections::HashMap;

use serde::Serialize;

use crate::recording::{Frame, InterpretedCode, KERNEL, Mapping, Origin, Recording, bpf_program};
use crate::runtimes::{JitCode, RUNTIMES, binary_runtime, jit_code, starts_tell_apart};
use crate::symbols::{FrameName, Symbols};

/// One function, or the unnamed code of one module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Function {
    /// The build-id, or the module path when there is none, and the function
    /// start, as in `3f9a01c2+0x1550`. Starts come from symbols or the
    /// binary's unwind tables, so the id stays the same across results and
    /// when symbols are resolved again. A kernel function's start counts
    /// from the kernel's or its module's mapping, which stays the same
    /// across boots. An inlined function has no start: its id is the
    /// build-id or path and a hash of its name and the file and line it is
    /// declared at, as in `3f9a01c2+inline:5d2c91a04e7b33f0`. A BPF program
    /// has the tag and name of its kernel symbol, as in
    /// `bpf+6deef7357e7b4530_sd_fw_egress`. `None` for code with none of
    /// these: other kernel code outside every mapping, a recording not yet
    /// symbolized, and the range a stripped binary's `EntryPoint`
    /// placeholder covers.
    pub id: Option<String>,
    /// `None` for frames without a name.
    #[serde(rename = "function")]
    pub name: Option<String>,
    /// The label samply-symbols made up from the address when there is no name,
    /// such as `fun_1200`. Counted as unnamed.
    pub placeholder: Option<String>,
    /// Code inlined into other functions, from debug info. It has no
    /// machine code of its own. A copy of the function that was called
    /// rather than inlined is a separate function.
    pub inlined: bool,
    /// Path of the file the code was mapped from. The first one seen, when
    /// copies of one binary ran from several paths.
    pub module: Option<String>,
    pub build_id: Option<String>,
    /// Function start relative to the binary's image base, when known.
    /// `None` for inlined code.
    pub function_address: Option<u32>,
    /// The source file the function is declared in, from debug info.
    pub file: Option<String>,
    pub origin: Origin,
}

impl Function {
    /// As the text of a result writes it: its name, or for code with none
    /// what stands in for one, then what tells apart functions of one name,
    /// where it starts or that it is inlined. `Functions::select` takes it
    /// back.
    pub fn shown(&self) -> String {
        let name = match (&self.name, &self.placeholder) {
            (Some(name), _) => name.clone(),
            (None, Some(placeholder)) => format!("{placeholder} (no symbol)"),
            (None, None) => "<unnamed>".into(),
        };
        match self.function_address {
            Some(address) => format!("{name} @0x{address:x}"),
            None if self.inlined => format!("{name} (inlined)"),
            None => name,
        }
    }
}

/// A place in source code, from debug info.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct SourceLine {
    /// As written in the debug info, usually absolute.
    pub file: String,
    pub line: u32,
}

/// The placeholder samply-symbols gives the range from a stripped binary's entry
/// point to the next function start it knows. That range is not one
/// function, and debug symbols split it up.
const ENTRY_POINT: &str = "EntryPoint";

/// Where `function` is called outermost on a stack, whose functions `path`
/// are leaf first, as `Functions::expand` gives them.
pub(crate) fn outermost_call(path: &[u32], function: u32) -> Option<usize> {
    path.iter().rposition(|&f| f == function)
}

/// What identifies a function's file. Copies of one binary at different
/// paths share a build-id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Module<'a> {
    BuildId(&'a str),
    /// For a file whose build-id was not recorded.
    Path(&'a str),
}

impl Module<'_> {
    fn as_str(&self) -> &str {
        match self {
            Module::BuildId(id) | Module::Path(id) => id,
        }
    }
}

/// What identifies a function's code within its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Code<'a> {
    /// Machine code, by its start when known.
    Start(Option<u32>),
    /// Kernel code outside every mapping has no start to count from. A BPF
    /// program goes by its tag and name: the tag hashes its instructions,
    /// so it stays the same when the program is loaded again.
    Bpf(&'a str),
    /// Other such code, such as a BPF trampoline, by where its saved
    /// function starts.
    Unmapped(u64),
    /// Code inlined from the function of this name, declared here.
    Inlined {
        name: Option<&'a str>,
        file: Option<&'a str>,
        line: Option<u32>,
    },
    /// Code a runtime compiled or interpreted, which moves from run to run,
    /// by what the runtime called it.
    Jit(Jit<'a>),
    /// Interpreted code of this runtime with a name but no source file.
    InterpretedNamed { runtime: &'a str, name: &'a str },
    /// Interpreted code of this runtime that could not be read.
    Unnamed(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Jit<'a> {
    /// One of the program's functions, as its id names it.
    Function {
        runtime: &'a str,
        file: &'a str,
        name: Option<&'a str>,
        start: Option<Start>,
    },
    /// The runtime's own code, or code of a runtime uhr can't read the
    /// names of, by its name in the map.
    Named(&'a str),
}

/// Where one of the program's functions starts in its file, which tells
/// apart functions of one name, as two classes' methods can be. Written as
/// `line` or `line:column`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Start {
    pub(crate) line: u32,
    pub(crate) column: Option<u32>,
}

impl Start {
    /// `line` or `line:column`, as a perf map says.
    fn parse(start: &str) -> Option<Start> {
        let (line, column) = match start.split_once(':') {
            Some((line, column)) => (line, Some(column.parse().ok()?)),
            None => (start, None),
        };
        Some(Start {
            line: line.parse().ok()?,
            column,
        })
    }
}

impl std::fmt::Display for Start {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.column {
            Some(column) => write!(f, "{}:{column}", self.line),
            None => write!(f, "{}", self.line),
        }
    }
}

/// A runtime's code has no origin in its key: a function is the same
/// whether a perf map named its compiled code or uhr read it from the
/// interpreter's frames.
type Key<'a> = (Option<Origin>, Option<Module<'a>>, Code<'a>);

/// Why no single function matched what was asked for.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the recording has no function names or ids yet: run `uhr symbolize`")]
    NotSymbolized,
    #[error("no function in the recorded stacks has the id or name {0:?}")]
    NotFound(String),
    #[error(
        "{} functions are named {name:?}. Pass one of their ids: {}",
        .ids.len(),
        .ids.join(", ")
    )]
    Ambiguous { name: String, ids: Vec<String> },
}

/// The frames of a recording, grouped into functions by build-id (or path
/// without one) and function start, or by name and declaration for inlined
/// code. Mapping ids change across processes and reloads, and build-ids
/// tell apart different binaries at the same path.
pub(crate) struct Functions {
    /// The functions of each frame, innermost inlined call first. The last
    /// is the function the frame's machine code belongs to.
    chains: Vec<Vec<Step>>,
    /// Whether each frame is an interpreter's.
    interpreted: Vec<bool>,
    functions: Vec<Function>,
    roles: Vec<Role>,
    /// The line, and column where known, each function starts or is
    /// declared at, where its key says.
    starts: Vec<Option<Start>>,
    lines: Vec<SourceLine>,
    files: Vec<String>,
    symbolized: bool,
}

/// What a function is to the runtime that compiled the program's code, if
/// one did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// One of the program's functions, which this runtime compiled.
    Program(&'static str),
    /// This runtime's own code, as its interpreter or V8's builtins.
    Runtime(&'static str),
    Other,
}

/// A function in a frame's chain, and the line/file the frame is at in it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Step {
    pub(crate) function: u32,
    /// Index of the line, `None` without line info.
    pub(crate) line: Option<u32>,
    /// Index of the frame's line-info file, `None` when none was recorded.
    pub(crate) file: Option<u32>,
}

/// The functions and lines found in the frames so far, each kept once.
struct Builder<'a> {
    recording: &'a Recording,
    symbols: Option<&'a Symbols>,
    ids: HashMap<Key<'a>, u32>,
    functions: Vec<Function>,
    roles: Vec<Role>,
    starts: Vec<Option<Start>>,
    line_ids: HashMap<(&'a str, u32), u32>,
    lines: Vec<SourceLine>,
    file_ids: HashMap<&'a str, u32>,
    files: Vec<String>,
}

impl<'a> Builder<'a> {
    /// The functions of a frame, innermost inlined call first, by the kind
    /// of code it ran.
    fn chain(&mut self, frame_id: usize, frame: &'a Frame) -> Vec<Step> {
        let alone = self
            .interpreted(frame)
            .or_else(|| self.jit(frame))
            .or_else(|| self.unmapped_kernel(frame_id, frame));
        match alone {
            Some(step) => vec![step],
            None => self.native(frame_id, frame),
        }
    }

    fn mapping(&self, frame: &Frame) -> Option<&'a Mapping> {
        let recording = self.recording;
        frame.mapping.map(|m| &recording.mappings[m as usize])
    }

    fn line(&mut self, place: Option<(&'a str, u32)>) -> Option<u32> {
        let place = place?;
        Some(*self.line_ids.entry(place).or_insert_with(|| {
            self.lines.push(SourceLine {
                file: place.0.to_owned(),
                line: place.1,
            });
            self.lines.len() as u32 - 1
        }))
    }

    fn file(&mut self, path: Option<&'a str>) -> Option<u32> {
        let path = path.filter(|p| !p.is_empty())?;
        Some(*self.file_ids.entry(path).or_insert_with(|| {
            self.files.push(path.to_owned());
            self.files.len() as u32 - 1
        }))
    }

    /// The function `code` of the file `frame` is of, which `make` gives
    /// if it is new.
    fn function(&mut self, frame: &Frame, code: Code<'a>, make: impl FnOnce() -> Function) -> u32 {
        // The same runtime code in other processes, or other copies of it,
        // is one function.
        let runtime = matches!(
            code,
            Code::Jit(_) | Code::InterpretedNamed { .. } | Code::Unnamed(_)
        );
        let module = module(self.mapping(frame)).filter(|_| !runtime);
        let origin = (!runtime).then_some(frame.origin);
        *self.ids.entry((origin, module, code)).or_insert_with(|| {
            let function = make();
            self.roles.push(role(&function, code));
            self.starts.push(match code {
                Code::Jit(Jit::Function { start, .. }) => start,
                Code::Inlined { line, .. } => line.map(|line| Start { line, column: None }),
                _ => None,
            });
            self.functions.push(function);
            self.functions.len() as u32 - 1
        })
    }

    /// Of a frame an interpreter ran, once its code has names.
    fn interpreted(&mut self, frame: &'a Frame) -> Option<Step> {
        let interpreted = frame.interpreted.filter(|_| self.symbols.is_some())?;
        let code: &'a InterpretedCode = &self.recording.interpreted_code[interpreted.code as usize];
        let key = match (&code.name, &code.file) {
            (Some(name), Some(file)) => Code::Jit(Jit::Function {
                runtime: &code.runtime,
                file,
                name: Some(name.as_str()).filter(|name| !name.is_empty()),
                start: interpreted_start(code),
            }),
            (Some(name), None) => Code::InterpretedNamed {
                runtime: &code.runtime,
                name: name.as_str(),
            },
            (None, _) => Code::Unnamed(&code.runtime),
        };
        let function = self.function(frame, key, || interpreted_function(code));
        let place = code.file.as_deref().zip(interpreted.line);
        Some(Step {
            function,
            line: self.line(place),
            file: self.file(code.file.as_deref()),
        })
    }

    /// Of a frame in code a runtime compiled and named in its perf map.
    fn jit(&mut self, frame: &'a Frame) -> Option<Step> {
        let symbol = self.symbols.and(self.recording.jit_symbol(frame))?;
        let code = jit_code(&symbol.name);
        let key = match code {
            Some(JitCode {
                runtime,
                function: Some(f),
            }) => Jit::Function {
                runtime,
                file: f.file,
                name: f.name,
                start: f.start.and_then(Start::parse),
            },
            _ => Jit::Named(&symbol.name),
        };
        let function = self.function(frame, Code::Jit(key), || jit_function(&symbol.name, code));
        Some(Step {
            function,
            line: None,
            file: None,
        })
    }

    /// Of a frame in kernel code outside every mapping, as a BPF program.
    fn unmapped_kernel(&mut self, frame_id: usize, frame: &'a Frame) -> Option<Step> {
        if frame.mapping.is_some() {
            return None;
        }
        let symbols = self.symbols?;
        let symbol = self.recording.kernel_symbol(frame)?;
        let program = bpf_program(&symbol.name);
        let code = match program {
            Some(program) => Code::Bpf(program),
            None => Code::Unmapped(symbol.start),
        };
        let name = symbols.names[frame_id].as_ref().and_then(FrameName::symbol);
        let function = self.function(frame, code, || Function {
            id: program.map(|program| format!("bpf+{program}")),
            name: name.map(str::to_owned),
            placeholder: None,
            inlined: false,
            module: Some(match &symbol.module {
                Some(module) => format!("[{module}]"),
                None => KERNEL.to_owned(),
            }),
            build_id: None,
            function_address: None,
            file: None,
            origin: frame.origin,
        });
        Some(Step {
            function,
            line: None,
            file: None,
        })
    }

    /// Of a frame in a file's code: the calls inlined there, then the
    /// function the machine code belongs to.
    fn native(&mut self, frame_id: usize, frame: &'a Frame) -> Vec<Step> {
        let symbols = self.symbols;
        let mapping = self.mapping(frame);
        let module = module(mapping);
        let inline = symbols.map_or(&[][..], |s| &s.inline[frame_id]);
        let mut chain = Vec::with_capacity(inline.len().max(1));
        for call in inline.iter().take(inline.len().saturating_sub(1)) {
            let (name, file, declared_at) = (
                call.function.as_deref(),
                call.decl_file.as_deref(),
                call.decl_line,
            );
            let code = Code::Inlined {
                name,
                file,
                line: declared_at,
            };
            let function = self.function(frame, code, || Function {
                id: module.zip(name).map(|(module, name)| {
                    let at = declared_at.map(|l| l.to_string()).unwrap_or_default();
                    let hash = fnv1a(&[name, file.unwrap_or_default(), &at]);
                    format!("{}+inline:{hash:016x}", module.as_str())
                }),
                name: name.map(str::to_owned),
                placeholder: None,
                inlined: true,
                module: mapping.map(|m| m.path.clone()),
                build_id: mapping.and_then(|m| m.build_id.clone()),
                function_address: None,
                file: file.map(str::to_owned),
                origin: frame.origin,
            });
            chain.push(Step {
                function,
                line: self.line(call.file.as_deref().zip(call.line)),
                file: self.file(call.file.as_deref()),
            });
        }
        let address = symbols.and_then(|s| s.function_addresses[frame_id]);
        let code = match address {
            Some(address) => Code::Start(Some(address)),
            None if frame.origin == Origin::Kernel => symbols
                .and_then(|_| self.recording.kernel_symbol(frame))
                .map_or(Code::Start(None), |symbol| Code::Unmapped(symbol.start)),
            None => Code::Start(None),
        };
        let frame_name = symbols.and_then(|s| s.names[frame_id].as_ref());
        let outer_file = inline.last().and_then(|outer| outer.decl_file.as_deref());
        let function = self.function(frame, code, || {
            let placeholder = match frame_name {
                Some(FrameName::Placeholder(label)) => Some(label.clone()),
                _ => None,
            };
            let boundary = placeholder.as_deref() != Some(ENTRY_POINT);
            Function {
                id: module
                    .zip(address)
                    .filter(|_| boundary)
                    .map(|(module, address)| format!("{}+0x{address:x}", module.as_str())),
                name: frame_name.and_then(FrameName::symbol).map(str::to_owned),
                placeholder,
                inlined: false,
                module: mapping.map(|m| m.path.clone()),
                build_id: mapping.and_then(|m| m.build_id.clone()),
                function_address: address,
                file: outer_file.map(str::to_owned),
                origin: frame.origin,
            }
        });
        if address.is_some() {
            let existing = &mut self.functions[function as usize];
            if existing.name.is_none()
                && let Some(sym) = frame_name.and_then(FrameName::symbol)
            {
                existing.name = Some(sym.to_owned());
                existing.placeholder = None;
                if existing.id.is_none() {
                    existing.id = module
                        .zip(address)
                        .map(|(module, address)| format!("{}+0x{address:x}", module.as_str()));
                }
                self.roles[function as usize] = role(existing, code);
            }
            if existing.file.is_none()
                && let Some(file) = outer_file
            {
                existing.file = Some(file.to_owned());
            }
        }
        chain.push(Step {
            function,
            line: self.line(inline.last().and_then(|o| o.file.as_deref().zip(o.line))),
            file: self.file(inline.last().and_then(|o| o.file.as_deref())),
        });
        chain
    }
}

fn module(mapping: Option<&Mapping>) -> Option<Module<'_>> {
    mapping.map(|m| match &m.build_id {
        Some(id) => Module::BuildId(id),
        None => Module::Path(&m.path),
    })
}

impl Functions {
    pub(crate) fn new<'a>(recording: &'a Recording, symbols: Option<&'a Symbols>) -> Self {
        let mut builder = Builder {
            recording,
            symbols,
            ids: HashMap::new(),
            functions: Vec::new(),
            roles: Vec::new(),
            starts: Vec::new(),
            line_ids: HashMap::new(),
            lines: Vec::new(),
            file_ids: HashMap::new(),
            files: Vec::new(),
        };
        let frames = recording.frames.iter().enumerate();
        let chains = frames
            .map(|(frame_id, frame)| builder.chain(frame_id, frame))
            .collect();
        Self {
            chains,
            interpreted: recording
                .frames
                .iter()
                .map(|frame| frame.interpreted.is_some())
                .collect(),
            functions: builder.functions,
            roles: builder.roles,
            starts: builder.starts,
            lines: builder.lines,
            files: builder.files,
            symbolized: symbols.is_some(),
        }
    }

    /// The functions of a stack and their lines, leaf first, with inlined
    /// calls expanded.
    pub(crate) fn steps<'a>(&'a self, stack: &'a [u32]) -> impl Iterator<Item = Step> + 'a {
        // A runtime that names its code in perf maps can run each call
        // through code of its own, so that a call shows twice: as the
        // interpreter's frame, and outward of it, past only the runtime's
        // code, as the frame the perf map names. It is one call.
        let mut interpreted: Option<u32> = None;
        stack
            .iter()
            .filter(move |&&frame| {
                let Some(function) = self.chains[frame as usize].last().map(|s| s.function) else {
                    return true;
                };
                if self.interpreted[frame as usize] {
                    interpreted = Some(function);
                    return true;
                }
                match self.roles[function as usize] {
                    Role::Runtime(_) => true,
                    Role::Program(_) if interpreted == Some(function) => {
                        interpreted = None;
                        false
                    }
                    _ => {
                        interpreted = None;
                        true
                    }
                }
            })
            .flat_map(|&frame| self.chains[frame as usize].iter().copied())
    }

    /// The functions of a stack, leaf first, with inlined calls expanded.
    pub(crate) fn expand<'a>(&'a self, stack: &'a [u32]) -> impl Iterator<Item = u32> + 'a {
        self.steps(stack).map(|step| step.function)
    }

    /// The function running at the top of a stack.
    pub(crate) fn leaf(&self, stack: &[u32]) -> u32 {
        self.chains[stack[0] as usize][0].function
    }

    /// The function a stack's self time counts for: its leaf, unless that is
    /// a runtime's own code (or a loader TLS thunk called by it), run for one
    /// of the program's functions the runtime compiled. Then it is the
    /// innermost such function, so an interpreter's time counts for the code it
    /// interprets. Native code and the kernel keep theirs.
    pub(crate) fn own(&self, stack: &[u32]) -> u32 {
        self.own_in(self.expand(stack), self.leaf(stack))
    }

    /// Fills `out` with the stack's steps (leaf first), trimmed above the
    /// outermost call to `root` when set, and returns the function self time
    /// counts for within the kept steps.
    pub(crate) fn steps_from(&self, stack: &[u32], root: Option<u32>, out: &mut Vec<Step>) -> u32 {
        out.clear();
        out.extend(self.steps(stack));
        if let Some(root) = root {
            let outermost = out
                .iter()
                .rposition(|step| step.function == root)
                .expect("root-filtered stack contains root");
            out.truncate(outermost + 1);
        }
        self.own_in(out.iter().map(|step| step.function), out[0].function)
    }

    fn own_in(&self, mut steps: impl Iterator<Item = u32>, leaf: u32) -> u32 {
        let mut runtime = None;
        if is_tls_thunk(&self.functions[leaf as usize]) {
            steps.next();
            let Some(caller) = steps.next() else {
                return leaf;
            };
            match self.roles[caller as usize] {
                Role::Program(_) => return caller,
                Role::Runtime(of) => runtime = Some(of),
                Role::Other => return leaf,
            }
        }
        for function in steps {
            match self.roles[function as usize] {
                Role::Program(of) if runtime.is_none_or(|r| r == of) => return function,
                Role::Runtime(of) if runtime.is_none_or(|r| r == of) => runtime = Some(of),
                _ => return leaf,
            }
        }
        leaf
    }

    /// Where a function starts or is declared in its file, where known.
    pub(crate) fn start(&self, id: u32) -> Option<Start> {
        self.starts[id as usize]
    }

    pub(crate) fn line(&self, id: u32) -> &SourceLine {
        &self.lines[id as usize]
    }

    /// Source file for a step: the function's declared or runtime file,
    /// falling back to the frame's line-info file where a binary has no
    /// declaration info (as on macOS without a dSYM).
    pub(crate) fn step_file(&self, step: Step) -> Option<&str> {
        self.get(step.function)
            .file
            .as_deref()
            .filter(|p| !p.is_empty())
            .or_else(|| step.file.map(|file| self.files[file as usize].as_str()))
    }

    /// Line-info file paths seen on frames of each function, for filtering
    /// function rows by file on binaries without declaration info.
    pub(crate) fn fallback_files(&self) -> Vec<Vec<&str>> {
        let mut by_fn: Vec<Vec<u32>> = vec![Vec::new(); self.functions.len()];
        for chain in &self.chains {
            for step in chain {
                if let Some(file) = step.file {
                    let files = &mut by_fn[step.function as usize];
                    if !files.contains(&file) {
                        files.push(file);
                    }
                }
            }
        }
        by_fn
            .into_iter()
            .map(|ids| {
                ids.into_iter()
                    .map(|id| self.files[id as usize].as_str())
                    .collect()
            })
            .collect()
    }

    /// The function with the id `wanted`, or the only one named `wanted`,
    /// or the only one a result's text shows as `wanted`: a reader of the
    /// text has no ids, and copies a function as it is written there.
    pub(crate) fn select(&self, wanted: &str) -> Result<u32, Error> {
        if !self.symbolized {
            return Err(Error::NotSymbolized);
        }
        let all = || (0..self.len() as u32).map(|id| (id, self.get(id)));
        if let Some((id, _)) = all().find(|(_, f)| f.id.as_deref() == Some(wanted)) {
            return Ok(id);
        }
        let mut named: Vec<_> = all()
            .filter(|(_, f)| f.name.as_deref() == Some(wanted))
            .collect();
        if named.is_empty() {
            named = all().filter(|(_, f)| f.shown() == wanted).collect();
        }
        match named[..] {
            [] => Err(Error::NotFound(wanted.to_owned())),
            [(id, _)] => Ok(id),
            _ => Err(Error::Ambiguous {
                name: wanted.to_owned(),
                ids: named
                    .iter()
                    .map(|(_, f)| f.id.clone().unwrap_or_else(|| "<no id>".into()))
                    .collect(),
            }),
        }
    }

    pub(crate) fn symbolized(&self) -> bool {
        self.symbolized
    }

    pub(crate) fn len(&self) -> usize {
        self.functions.len()
    }

    pub(crate) fn get(&self, id: u32) -> &Function {
        &self.functions[id as usize]
    }
}

fn is_tls_thunk(function: &Function) -> bool {
    function.origin == Origin::Binary
        && matches!(
            function.name.as_deref(),
            Some("_tlv_get_addr" | "tlv_get_addr" | "__tls_get_addr")
        )
}

fn role(function: &Function, code: Code) -> Role {
    let known = |name: &str| RUNTIMES.iter().find(|r| r.name() == name).map(|r| r.name());
    match code {
        Code::Jit(Jit::Function { runtime, .. })
        | Code::InterpretedNamed { runtime, .. }
        | Code::Unnamed(runtime) => known(runtime).map_or(Role::Other, Role::Program),
        Code::Jit(Jit::Named(name)) => match jit_code(name) {
            Some(JitCode {
                runtime,
                function: None,
            }) => Role::Runtime(runtime),
            _ => Role::Other,
        },
        _ if function.origin == Origin::Binary => function
            .module
            .as_deref()
            .and_then(|path| binary_runtime(path.rsplit('/').next().unwrap_or(path)))
            .map_or(Role::Other, Role::Runtime),
        _ => Role::Other,
    }
}

/// A function of code a runtime compiled. One of the program's functions is
/// in the runtime's module, as in `[python]`, and has an id from its name,
/// file and start, which stays the same from run to run. Code the map names
/// in another way keeps that name.
fn jit_function(name: &str, code: Option<JitCode>) -> Function {
    let (id, display, file) = match code {
        Some(JitCode {
            runtime,
            function: Some(function),
        }) => (
            program_id(
                runtime,
                function.name,
                function.start.and_then(Start::parse),
                function.file,
            ),
            function.name.unwrap_or("(anonymous)").to_owned(),
            Some(function.file.to_owned()),
        ),
        Some(JitCode { runtime, .. }) => (format!("jit+{runtime}+{name}"), name.to_owned(), None),
        None => (format!("jit:{name}"), name.to_owned(), None),
    };
    Function {
        id: Some(id),
        name: Some(display),
        placeholder: None,
        inlined: false,
        module: code.map(|code| format!("[{}]", code.runtime)),
        build_id: None,
        function_address: None,
        file,
        origin: Origin::Jit,
    }
}

fn interpreted_function(code: &InterpretedCode) -> Function {
    let named = code.name.as_deref().zip(code.file.as_deref());
    Function {
        id: named.map(|(name, file)| {
            let name = Some(name).filter(|name| !name.is_empty());
            program_id(&code.runtime, name, interpreted_start(code), file)
        }),
        name: code.name.as_deref().map(|name| match name {
            "" => "(anonymous)".to_owned(),
            name => name.to_owned(),
        }),
        placeholder: None,
        inlined: false,
        module: Some(format!("[{}]", code.runtime)),
        build_id: None,
        function_address: None,
        file: code.file.clone(),
        origin: Origin::Interpreted,
    }
}

/// Where interpreted code starts, if that tells functions of its runtime
/// apart.
fn interpreted_start(code: &InterpretedCode) -> Option<Start> {
    let line = code.first_line.filter(|&line| line > 0)?;
    starts_tell_apart(&code.runtime).then_some(Start {
        line,
        column: code.first_column,
    })
}

/// The id of one of the program's functions, which a runtime compiled or
/// interpreted.
fn program_id(runtime: &str, name: Option<&str>, start: Option<Start>, file: &str) -> String {
    let start = start.map(|start| escape(&start.to_string()));
    let named = match (name, start) {
        (Some(name), Some(start)) => format!("{}@{start}", escape(name)),
        (Some(name), None) => escape(name),
        (None, start) => format!("@{}", start.unwrap_or_default()),
    };
    format!("jit+{runtime}:{named}:{file}")
}

/// Escapes what ends a name in a JIT id, so that no two functions share one.
fn escape(name: &str) -> String {
    let mut escaped = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '%' => escaped.push_str("%25"),
            ':' => escaped.push_str("%3A"),
            '@' => escaped.push_str("%40"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// 64-bit FNV-1a over the parts, each ended by a zero byte. Part of the
/// inline id format, so it must not change.
pub(crate) fn fnv1a(parts: &[&str]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in parts.iter().flat_map(|part| part.bytes().chain([0])) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtimes::JitFunction;

    fn id(name: Option<&str>, file: &str, start: Option<&str>) -> String {
        let code = JitCode {
            runtime: "node",
            function: Some(JitFunction { name, file, start }),
        };
        jit_function("", Some(code)).id.unwrap()
    }

    #[test]
    fn gives_every_jit_function_its_own_id() {
        assert_eq!(id(Some("hot"), "/a.js", None), "jit+node:hot:/a.js");
        assert_eq!(
            id(Some("hot"), "/a.js", Some("6:15")),
            "jit+node:hot@6%3A15:/a.js"
        );
        assert_ne!(
            id(Some("b:hot"), "/a.js", None),
            id(Some("hot"), "/a.js:b", None)
        );
        assert_eq!(id(None, "/a.js", Some("6:15")), "jit+node:@6%3A15:/a.js");
        assert_ne!(id(None, "/a.js", Some("6")), id(Some("@6"), "/a.js", None));
        assert_ne!(
            jit_function("Builtin:X", jit_code("Builtin:X")).id,
            id(Some("Builtin"), "X", None).into()
        );
        assert_ne!(
            jit_function("node+Builtin:X", None).id,
            jit_function("Builtin:X", jit_code("Builtin:X")).id
        );
    }

    #[test]
    fn keeps_named_fileless_interpreted_frames_apart_from_unread_ones() {
        use crate::recording::{KernelSymbols, Manifest, Platform, Recording, Target};
        use crate::symbols::Symbols;

        let manifest = Manifest::new(
            Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            Target {
                command: vec!["ruby".into()],
                launched: true,
                runtime_support: Some(Vec::new()),
                exit: None,
            },
            KernelSymbols::Saved,
        );
        let mut recording = Recording::new(manifest);
        recording.interpreted_code = vec![
            InterpretedCode {
                pid: 1,
                runtime: "ruby".into(),
                address: 0x100,
                name: Some("eval_a".into()),
                file: None,
                first_line: Some(1),
                first_column: None,
            },
            InterpretedCode {
                pid: 1,
                runtime: "ruby".into(),
                address: 0x200,
                name: Some("eval_b".into()),
                file: None,
                first_line: Some(1),
                first_column: None,
            },
            InterpretedCode {
                pid: 1,
                runtime: "ruby".into(),
                address: 0x300,
                name: None,
                file: None,
                first_line: None,
                first_column: None,
            },
        ];
        recording.frames = (0..3)
            .map(|code| Frame {
                origin: Origin::Interpreted,
                address: 0,
                mapping: None,
                file_offset: None,
                return_address: false,
                interpreted: Some(crate::recording::Interpreted { code, line: None }),
            })
            .collect();
        let symbols = Symbols {
            names: vec![None; 3],
            function_addresses: vec![None; 3],
            inline: vec![Vec::new(); 3],
            sources: Vec::new(),
        };
        let functions = Functions::new(&recording, Some(&symbols));
        let ids: Vec<u32> = (0..3).map(|f| functions.leaf(&[f])).collect();
        assert_eq!(functions.len(), 3);
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[0], ids[2]);
        assert_ne!(ids[1], ids[2]);
        assert_eq!(functions.get(ids[0]).name.as_deref(), Some("eval_a"));
        assert_eq!(functions.get(ids[1]).name.as_deref(), Some("eval_b"));
        assert_eq!(functions.get(ids[2]).name, None);
    }

    #[test]
    fn upgrades_placeholder_and_missing_file_when_later_frame_has_debug_info() {
        use crate::recording::{KernelSymbols, Manifest, Mapping, Platform, Recording, Target};
        use crate::symbols::{InlineFrame, Symbols};

        let manifest = Manifest::new(
            Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            Target {
                command: vec!["app".into()],
                launched: true,
                runtime_support: Some(Vec::new()),
                exit: None,
            },
            KernelSymbols::Saved,
        );
        let mut recording = Recording::new(manifest);
        recording.mappings.push(Mapping {
            pid: Some(1),
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            path: "/bin/app".into(),
            build_id: Some("aa".into()),
            time_ns: None,
        });
        recording.frames = vec![
            Frame {
                origin: Origin::Binary,
                address: 0x1100,
                mapping: Some(0),
                file_offset: Some(0x100),
                return_address: false,
                interpreted: None,
            },
            Frame {
                origin: Origin::Binary,
                address: 0x1104,
                mapping: Some(0),
                file_offset: Some(0x104),
                return_address: false,
                interpreted: None,
            },
        ];
        let symbols = Symbols {
            names: vec![
                Some(FrameName::Placeholder("fun_100".into())),
                Some(FrameName::Symbol("work".into())),
            ],
            function_addresses: vec![Some(0x100), Some(0x100)],
            inline: vec![
                Vec::new(),
                vec![InlineFrame {
                    function: Some("work".into()),
                    file: Some("src/work.c".into()),
                    line: Some(12),
                    decl_file: Some("src/work.c".into()),
                    decl_line: Some(10),
                }],
            ],
            sources: Vec::new(),
        };
        let functions = Functions::new(&recording, Some(&symbols));
        let id0 = functions.leaf(&[0]);
        let id1 = functions.leaf(&[1]);
        assert_eq!(id0, id1);
        let function = functions.get(id0);
        assert_eq!(function.name.as_deref(), Some("work"));
        assert_eq!(function.placeholder, None);
        assert_eq!(function.file.as_deref(), Some("src/work.c"));
    }

    #[test]
    fn keeps_mapped_kernel_symbols_without_function_address_apart() {
        use crate::recording::{
            KernelSymbol, KernelSymbols, Manifest, Mapping, Platform, Recording, Target,
        };
        use crate::symbols::Symbols;

        let manifest = Manifest::new(
            Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            Target {
                command: vec!["app".into()],
                launched: true,
                runtime_support: Some(Vec::new()),
                exit: None,
            },
            KernelSymbols::Saved,
        );
        let mut recording = Recording::new(manifest);
        recording.mappings.push(Mapping {
            pid: None,
            start: 0xffff_8000_0000_0000,
            end: 0xffff_8002_0000_0000,
            file_offset: 0,
            path: "[kernel]".into(),
            build_id: None,
            time_ns: None,
        });
        recording.kernel_symbols = vec![
            KernelSymbol {
                start: 0xffff_8001_0000_1000,
                end: 0xffff_8001_0000_2000,
                name: "kfn_a".into(),
                module: None,
            },
            KernelSymbol {
                start: 0xffff_8001_0000_2000,
                end: 0xffff_8001_0000_3000,
                name: "kfn_b".into(),
                module: None,
            },
        ];
        recording.frames = vec![
            Frame {
                origin: Origin::Kernel,
                address: 0xffff_8001_0000_1010,
                mapping: Some(0),
                file_offset: None,
                return_address: false,
                interpreted: None,
            },
            Frame {
                origin: Origin::Kernel,
                address: 0xffff_8001_0000_2010,
                mapping: Some(0),
                file_offset: None,
                return_address: false,
                interpreted: None,
            },
        ];
        let symbols = Symbols {
            names: vec![
                Some(FrameName::Symbol("kfn_a".into())),
                Some(FrameName::Symbol("kfn_b".into())),
            ],
            function_addresses: vec![None, None],
            inline: vec![Vec::new(); 2],
            sources: Vec::new(),
        };
        let functions = Functions::new(&recording, Some(&symbols));
        let id0 = functions.leaf(&[0]);
        let id1 = functions.leaf(&[1]);
        assert_ne!(id0, id1);
        assert_eq!(functions.get(id0).name.as_deref(), Some("kfn_a"));
        assert_eq!(functions.get(id1).name.as_deref(), Some("kfn_b"));
    }

    #[test]
    fn attributes_runtime_tls_thunks_to_the_interpreted_function() {
        use crate::recording::{
            Interpreted, InterpretedCode, KernelSymbols, Manifest, Mapping, Platform, Recording,
            Target,
        };
        use crate::symbols::Symbols;

        let manifest = Manifest::new(
            Platform {
                os: "macos".into(),
                arch: "aarch64".into(),
            },
            Target {
                command: vec!["python3.14".into()],
                launched: true,
                runtime_support: None,
                exit: None,
            },
            KernelSymbols::Saved,
        );
        let mut recording = Recording::new(manifest);
        recording.mappings = vec![
            Mapping {
                pid: Some(1),
                start: 0x1000,
                end: 0x2000,
                file_offset: 0,
                path: "/usr/lib/system/libdyld.dylib".into(),
                build_id: Some("dyld".into()),
                time_ns: None,
            },
            Mapping {
                pid: Some(1),
                start: 0x3000,
                end: 0x4000,
                file_offset: 0,
                path: "/opt/homebrew/Frameworks/Python.framework/Versions/3.14/Python".into(),
                build_id: Some("py".into()),
                time_ns: None,
            },
            Mapping {
                pid: Some(1),
                start: 0x5000,
                end: 0x6000,
                file_offset: 0,
                path: "/usr/lib/libz.1.dylib".into(),
                build_id: Some("zlib".into()),
                time_ns: None,
            },
        ];
        recording.interpreted_code.push(InterpretedCode {
            pid: 1,
            runtime: "python".into(),
            address: 0x9000,
            name: Some("hot".into()),
            file: Some("jit.py".into()),
            first_line: Some(11),
            first_column: None,
        });
        recording.frames = vec![
            Frame {
                origin: Origin::Binary,
                address: 0x1100,
                mapping: Some(0),
                file_offset: Some(0x100),
                return_address: false,
                interpreted: None,
            },
            Frame {
                origin: Origin::Binary,
                address: 0x3200,
                mapping: Some(1),
                file_offset: Some(0x200),
                return_address: true,
                interpreted: None,
            },
            Frame {
                origin: Origin::Interpreted,
                address: 0,
                mapping: None,
                file_offset: None,
                return_address: false,
                interpreted: Some(Interpreted {
                    code: 0,
                    line: Some(14),
                }),
            },
            Frame {
                origin: Origin::Binary,
                address: 0x5300,
                mapping: Some(2),
                file_offset: Some(0x300),
                return_address: true,
                interpreted: None,
            },
        ];
        let symbols = Symbols {
            names: vec![
                Some(FrameName::Symbol("_tlv_get_addr".into())),
                Some(FrameName::Symbol("_PyObject_Malloc".into())),
                None,
                Some(FrameName::Symbol("deflate".into())),
            ],
            function_addresses: vec![Some(0x100), Some(0x200), None, Some(0x300)],
            inline: vec![Vec::new(); 4],
            sources: Vec::new(),
        };
        let functions = Functions::new(&recording, Some(&symbols));
        // Runtime allocator -> loader TLS thunk counts for the Python function.
        let own_runtime = functions.own(&[0, 1, 2]);
        assert_eq!(functions.get(own_runtime).name.as_deref(), Some("hot"));
        // Native C library -> loader TLS thunk keeps its own leaf frame.
        let own_native = functions.own(&[0, 3, 2]);
        assert_eq!(
            functions.get(own_native).name.as_deref(),
            Some("_tlv_get_addr")
        );
    }
}
