use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::path::Path;

use serde::Serialize;

use crate::coverage::{Coverage, Names, SymbolCoverage};
use crate::filter::{self, Filter, Selection};
use crate::functions::{self, Function, Functions, SourceLine, Step};
use crate::metric::{self, Metric, StackAmounts, Unit, stack_amounts, waker_amounts};
use crate::recording::{self, Origin, Recording, RegionKind, Signal, ThreadState, Waker};
use crate::regions;
use crate::symbols::Symbols;
use crate::syscalls::{self, InSyscall};
pub use crate::syscalls::{CallsWindow, Counted, Latency};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    Function,
    /// Function and source line, from debug info.
    Line,
    /// Source file, from debug info or the runtime, falling back to the
    /// module where a function has none.
    File,
    /// Binary or library, or the kernel or one of its modules.
    Module,
    /// The syscall the thread was in, from the kernel functions on its
    /// stack.
    Syscall,
    /// The region of memory a page fault was in: its kind, and its file or
    /// name.
    Region,
    /// What ended each wait off CPU: the thread or interrupt that woke it.
    Waker,
    /// The functions on the stacks of the wakeups that ended each wait, the
    /// kernel's from `try_to_wake_up` and the waking thread's.
    WakerFunction,
}

impl GroupBy {
    fn has_total(self) -> bool {
        matches!(
            self,
            GroupBy::Function
                | GroupBy::Line
                | GroupBy::File
                | GroupBy::Module
                | GroupBy::WakerFunction
        )
    }

    fn supports_root(self) -> bool {
        matches!(
            self,
            GroupBy::Function | GroupBy::Line | GroupBy::File | GroupBy::Module
        )
    }

    fn has_file(self) -> bool {
        matches!(
            self,
            GroupBy::Function | GroupBy::Line | GroupBy::File | GroupBy::WakerFunction
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    #[default]
    #[serde(rename = "self")]
    Self_,
    Total,
}

#[derive(Debug, Clone)]
pub struct Query {
    pub group_by: GroupBy,
    pub metric: Metric,
    pub sort: Sort,
    /// A function id, or a name only one function has, to root stack tallying
    /// at. Stacks without it are left out, and callers above its outermost
    /// call are not tallied.
    pub root: Option<String>,
    /// Glob patterns (`*` and `?`) filtering which rows are returned by module.
    /// Patterns without `/` match the module name (or the full path when
    /// starting with `*` or containing `:`); relative patterns with `/` match
    /// the full path or any suffix at a `/` boundary. Does not change `value`
    /// or shares.
    pub modules: Vec<String>,
    /// Glob patterns (`*` and `?`) filtering which rows are returned by source
    /// file. Patterns without `/` match the file name (or the full normalized
    /// path when starting with `*` or containing `:`); relative patterns with
    /// `/` match the full path or any suffix at a `/` boundary. Does not
    /// change `value` or shares.
    pub files: Vec<String>,
    pub top: usize,
    pub filter: Filter,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueryResult {
    pub group_by: GroupBy,
    pub metric: Metric,
    /// How the rows are ordered, for groupings with self and total amounts.
    /// `None` for single-column groupings.
    pub sort: Option<Sort>,
    /// What `value` and the rows' amounts count.
    pub unit: Unit,
    pub filter: Filter,
    /// The function stack tallying was rooted at, if any.
    pub root: Option<Function>,
    /// Share of the filtered observations whose stacks contained `root`.
    /// `None` without `root`.
    pub root_share: Option<f64>,
    /// Row-filter module patterns applied to `rows`. Empty if none.
    pub modules: Vec<String>,
    /// Row-filter file patterns applied to `rows`. Empty if none.
    pub files: Vec<String>,
    /// CPU samples, or page-fault samples, that passed the filter (and
    /// contain `root`, if set), if the metric counts them.
    pub samples: u64,
    /// Off-CPU intervals that passed the filter (and contain `root`, if set),
    /// if the metric counts them.
    pub off_cpu_intervals: u64,
    /// The metric's amount that passed (under `root`, if set). Row shares are
    /// of this.
    pub value: u64,
    pub rows: Rows,
    /// Rows cut by `top`.
    pub rows_omitted: usize,
    /// Grouped by syscall with a time filter, the window the rows' `calls`
    /// were counted in, which can be wider. `None` otherwise.
    pub calls_window: Option<CallsWindow>,
    pub coverage: QueryCoverage,
}

/// The rows of one grouping.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum Rows {
    /// Grouped by function or line. Sorted by self amount, then total (or
    /// reversed when sorted by total).
    Functions(Vec<FunctionRow>),
    /// Grouped by source file, falling back to module.
    Files(Vec<FileRow>),
    /// Sorted by self amount, then total (or reversed when sorted by total).
    Modules(Vec<ModuleRow>),
    /// Sorted by amount.
    Syscalls(Vec<SyscallRow>),
    /// Sorted by amount.
    Regions(Vec<RegionRow>),
    /// Sorted by amount.
    Wakers(Vec<WakerRow>),
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionRow {
    #[serde(flatten)]
    pub function: Function,
    /// Grouped by line, the line in the function. `None` there for code
    /// without line info, and always `None` grouped by function.
    pub line: Option<SourceLine>,
    /// The amount with this row as the leaf. A runtime's own code, as its
    /// interpreter or builtins, run for one of the program's functions it
    /// compiled, counts for that function instead.
    #[serde(rename = "self")]
    pub self_: u64,
    pub self_share: f64,
    /// The amount with this row anywhere on the stack, counted once per
    /// sample or interval even when it recurses. For a caller's line, the
    /// line of the call.
    pub total: u64,
    pub total_share: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRow {
    /// Source file path from debug info or the runtime. `None` for code
    /// without a source file, which is grouped by its module.
    pub file: Option<String>,
    pub module: Option<String>,
    pub build_id: Option<String>,
    /// Set for module fallback rows (`file` is `None`). `None` for source
    /// files, which merge interpreted and JIT frames of the same file.
    pub origin: Option<Origin>,
    /// The amount running code in this file, counted as for functions.
    #[serde(rename = "self")]
    pub self_: u64,
    pub self_share: f64,
    /// The amount with this file anywhere on the stack, counted once per
    /// sample or interval.
    pub total: u64,
    pub total_share: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModuleRow {
    /// Path of the file the code was mapped from, the first one seen when
    /// copies of one binary ran from several paths. `[kernel]` for the
    /// kernel, and a kernel module's name in brackets, as in `[ext4]` or
    /// `[bpf]`. `None` for code outside every known mapping.
    pub module: Option<String>,
    pub build_id: Option<String>,
    pub origin: Origin,
    /// The amount running the module's code, counted as for functions.
    #[serde(rename = "self")]
    pub self_: u64,
    pub self_share: f64,
    /// The amount with the module anywhere on the stack.
    pub total: u64,
    pub total_share: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyscallRow {
    /// Whether the amount was in a syscall. `None` when the stack does not
    /// show it: its kernel functions have no names, it may have been cut
    /// short, or it has none and the CPU was not in user mode, as when
    /// running a virtual machine's guest code. Time without a stack is
    /// `None` too.
    pub in_syscall: Option<bool>,
    /// The name in the syscall's kernel function, as `read` in
    /// `__x64_sys_read`. `None` outside syscalls, and in a syscall whose
    /// function is not on the stack, as on its way back to user space.
    pub syscall: Option<String>,
    /// Time in uhr's own eBPF programs, which run as syscalls enter and
    /// leave the kernel. Their stacks don't show which syscall.
    pub own_programs: bool,
    pub value: u64,
    pub share: f64,
    /// The calls uhr's eBPF programs counted, for a named syscall. `None`
    /// without them, or with a filter by mode or stack: they count each
    /// thread's calls by the name it had then and the interval of time they
    /// returned in, which a time filter keeps whole, as `calls_window` says.
    /// A recording from before uhr kept the names, or counted by interval,
    /// has none with a filter by thread name, or by time, either.
    pub calls: Option<Counted>,
}

/// The page faults in one kind of region, of one file or name.
#[derive(Debug, Clone, Serialize)]
pub struct RegionRow {
    /// `None` for faults where no region recorded was then: one moved or
    /// grown with mremap, which the kernel doesn't report, or one whose
    /// report perf lost, or none at all.
    pub kind: Option<RegionKind>,
    /// The file mapped, or the region's name, as `[anon:name]`. `None` for
    /// memory that maps no file and has no name, all of which is one row.
    pub path: Option<String>,
    pub value: u64,
    pub share: f64,
}

/// The waits off CPU one waker ended, or that no wakeup recorded ended, in
/// one state.
#[derive(Debug, Clone, Serialize)]
pub struct WakerRow {
    /// `blocked` for waits a wakeup ended. Without one, `runnable` for a
    /// preempted thread, which needed none, `blocked` where the wakeup was
    /// not recorded, and `unknown` for one off CPU already when an attached
    /// capture started.
    pub state: ThreadState,
    /// `None` without a wakeup.
    pub woken_by: Option<WokenBy>,
    /// The waking thread, the target's or another process's, by the name it
    /// had then. `None` unless `woken_by` is `thread`.
    pub waker_pid: Option<u32>,
    pub waker_tid: Option<u32>,
    pub waker_name: Option<String>,
    /// Off-CPU intervals.
    pub intervals: u64,
    /// Their time off CPU, until they ran again.
    pub value: u64,
    pub share: f64,
    /// Of `value`, the time from the wakeup until the thread ran, waiting
    /// for a CPU. `None` without a wakeup.
    pub wakeup_latency_ns: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WokenBy {
    Thread,
    /// An interrupt, such as a timer's or a device's, or the kernel's work
    /// deferred from one.
    Interrupt,
}

/// The stack shares are of the stacks the amount is weighed by: the ones
/// threads went off CPU or were sampled at, or grouped by waker function,
/// those of the wakeups that ended their waits.
#[derive(Debug, Clone, Serialize)]
pub struct QueryCoverage {
    /// Share of the amount whose leaf frame has a name. Placeholders don't
    /// count. `None` without any amount.
    pub named_share: Option<f64>,
    /// Share of the amount whose leaf frame has no name, by origin.
    pub unnamed_by_origin: BTreeMap<Origin, f64>,
    /// Share of the amount with no stack: CPU or off-CPU time whose stack
    /// was not recorded, or grouped by waker function, off-CPU time that no
    /// wakeup with a stack ended. It is in no row.
    pub no_stack_share: f64,
    /// Share of the amount in uhr's own eBPF programs, which the target's
    /// threads run at their syscalls. `None` without them.
    pub own_programs_share: Option<f64>,
    #[serde(flatten)]
    pub symbols: SymbolCoverage,
    #[serde(flatten)]
    pub recording: Coverage,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Recording(#[from] recording::Error),
    #[error(transparent)]
    Filter(#[from] filter::Error),
    #[error(transparent)]
    Function(#[from] functions::Error),
    #[error(transparent)]
    Metric(#[from] metric::Error),
    #[error("only page faults were in regions of memory: group them with --metric page-faults")]
    RegionsOfPageFaults,
    #[error(
        "the recording has no regions of memory: perf records them when it samples page faults. \
         Record without --no-page-faults"
    )]
    NoRegions,
    #[error("wakeups end only time off CPU: group by them with --metric off-cpu")]
    WakersOfOffCPU,
    #[error("the recording has no wakeups: {0}")]
    NoWakeups(String),
    #[error(
        "sorting by total applies only to groupings with self and total amounts: function, line, \
         file, module, and waker-function"
    )]
    SortByTotalUnsupported,
    #[error(
        "rooting at a function applies only to call-stack groupings: function, line, file, and \
         module"
    )]
    RootUnsupported,
    #[error(
        "filtering rows by module applies only to groupings with modules: function, line, file, \
         module, and waker-function"
    )]
    ModuleFilterUnsupported,
    #[error(
        "filtering rows by file applies only to groupings with source files: function, line, \
         file, and waker-function"
    )]
    FileFilterUnsupported,
}

pub fn query(dir: &Path, query: &Query) -> Result<QueryResult, Error> {
    let recording = Recording::read(dir)?;
    let symbols = Symbols::read(dir, &recording)?;
    run(&recording, symbols.as_ref(), query)
}

pub fn run(
    recording: &Recording,
    symbols: Option<&Symbols>,
    query: &Query,
) -> Result<QueryResult, Error> {
    query.metric.check(recording)?;
    let manifest = &recording.manifest;
    match query.group_by {
        GroupBy::Region if query.metric != Metric::PageFaults => {
            return Err(Error::RegionsOfPageFaults);
        }
        GroupBy::Region if !manifest.recorded(Signal::MemoryRegions) => {
            return Err(Error::NoRegions);
        }
        GroupBy::Waker | GroupBy::WakerFunction if query.metric != Metric::OffCPU => {
            return Err(Error::WakersOfOffCPU);
        }
        GroupBy::Waker | GroupBy::WakerFunction if !manifest.recorded(Signal::Wakeups) => {
            let missing = manifest.streams.iter().flat_map(|s| &s.missing_signals);
            let mut missing = missing.chain(&manifest.missing_signals);
            let reason = match missing.find(|m| m.signal == Signal::Wakeups) {
                Some(missing) => missing.reason.clone(),
                None => "uhr was not asked to see them. Record without --no-wakeups".into(),
            };
            return Err(Error::NoWakeups(reason));
        }
        _ if !query.group_by.has_total() && query.sort == Sort::Total => {
            return Err(Error::SortByTotalUnsupported);
        }
        _ if query.root.is_some() && !query.group_by.supports_root() => {
            return Err(Error::RootUnsupported);
        }
        _ if !query.modules.is_empty() && !query.group_by.has_total() => {
            return Err(Error::ModuleFilterUnsupported);
        }
        _ if !query.files.is_empty() && !query.group_by.has_file() => {
            return Err(Error::FileFilterUnsupported);
        }
        _ => {}
    }
    let functions = Functions::new(recording, symbols);
    let root = query
        .root
        .as_deref()
        .map(|root| functions.select(root))
        .transpose()?;
    let mut selected = query.metric.select(recording, &functions, &query.filter)?;
    let total_before_root = root.map(|_| stack_amounts(recording, &selected, query.metric).total());
    if let Some(root) = root {
        selected.require_function(&functions, root);
    }
    let amounts = match query.group_by {
        GroupBy::WakerFunction => waker_amounts(recording, &selected),
        _ => stack_amounts(recording, &selected, query.metric),
    };
    let value = amounts.total();
    let root_share = total_before_root.map(|total| metric::share(value, total));
    let share = |amount: u64| metric::share(amount, value);
    let mut calls_window = None;
    let mut rows = match query.group_by {
        GroupBy::Function | GroupBy::Line => Rows::Functions(function_rows(
            recording,
            &functions,
            query,
            root,
            &amounts.by_stack,
            &share,
        )),
        GroupBy::File => Rows::Files(file_rows(
            recording,
            &functions,
            query,
            root,
            &amounts.by_stack,
            &share,
        )),
        GroupBy::Module => Rows::Modules(module_rows(
            recording,
            &functions,
            query,
            root,
            &amounts.by_stack,
            &share,
        )),
        GroupBy::Syscall => {
            let counted = syscalls::counted(recording, &query.filter);
            calls_window = counted.as_ref().and_then(|c| c.window);
            Rows::Syscalls(syscall_rows(
                recording,
                &functions,
                &amounts,
                counted.map(|c| c.by_syscall),
                &share,
            ))
        }
        GroupBy::Region => Rows::Regions(region_rows(recording, &selected, &share)),
        GroupBy::Waker => Rows::Wakers(waker_rows(&selected, &share)),
        GroupBy::WakerFunction => Rows::Functions(function_rows(
            recording,
            &functions,
            query,
            None,
            &amounts.by_stack,
            &share,
        )),
    };
    let rows_omitted = rows.truncate(query.top);

    let mut names = Names::default();
    for (stack, &weight) in recording.stacks.iter().zip(&amounts.by_stack) {
        names.add(&functions, [functions.leaf(stack)], weight);
    }
    let (named_share, unnamed_by_origin) = names.shares(value);

    let coverage = QueryCoverage {
        named_share,
        unnamed_by_origin,
        no_stack_share: share(amounts.no_stack),
        own_programs_share: recording.in_own_programs().map(|own| {
            share(
                own.iter()
                    .zip(&amounts.by_stack)
                    .filter(|&(&own, _)| own)
                    .map(|(_, &amount)| amount)
                    .sum(),
            )
        }),
        symbols: SymbolCoverage::of(recording, symbols),
        recording: Coverage::of(recording),
    };

    Ok(QueryResult {
        group_by: query.group_by,
        metric: query.metric,
        sort: query.group_by.has_total().then_some(query.sort),
        unit: query.metric.unit(),
        filter: query.filter.clone(),
        root: root.map(|root| functions.get(root).clone()),
        root_share,
        modules: query.modules.clone(),
        files: query.files.clone(),
        samples: amounts.samples,
        off_cpu_intervals: amounts.off_cpu_intervals,
        value,
        rows,
        rows_omitted,
        calls_window,
        coverage,
    })
}

impl Rows {
    pub fn is_empty(&self) -> bool {
        match self {
            Rows::Functions(rows) => rows.is_empty(),
            Rows::Files(rows) => rows.is_empty(),
            Rows::Modules(rows) => rows.is_empty(),
            Rows::Syscalls(rows) => rows.is_empty(),
            Rows::Regions(rows) => rows.is_empty(),
            Rows::Wakers(rows) => rows.is_empty(),
        }
    }

    /// Keeps the first `top` rows, and returns how many it cut.
    fn truncate(&mut self, top: usize) -> usize {
        match self {
            Rows::Functions(rows) => truncate(rows, top),
            Rows::Files(rows) => truncate(rows, top),
            Rows::Modules(rows) => truncate(rows, top),
            Rows::Syscalls(rows) => truncate(rows, top),
            Rows::Regions(rows) => truncate(rows, top),
            Rows::Wakers(rows) => truncate(rows, top),
        }
    }
}

fn truncate<T>(rows: &mut Vec<T>, top: usize) -> usize {
    let cut = rows.len().saturating_sub(top);
    rows.truncate(top);
    cut
}

fn order_amounts(sort: Sort, self_: u64, total: u64) -> (u64, u64) {
    match sort {
        Sort::Self_ => (self_, total),
        Sort::Total => (total, self_),
    }
}

fn matches_path_glob(pattern: &str, text: &str) -> bool {
    if !pattern.contains('/') {
        let base = text.rsplit('/').next().unwrap_or(text);
        if filter::matches_glob(pattern, base) {
            return true;
        }
        return (pattern.starts_with('*') || pattern.contains(':'))
            && filter::matches_glob(pattern, text);
    }
    if filter::matches_glob(pattern, text) {
        return true;
    }
    if pattern.starts_with('/') {
        return false;
    }
    text.match_indices('/')
        .any(|(at, _)| filter::matches_glob(pattern, &text[at + 1..]))
}

fn matches_module(patterns: &[String], module: Option<&str>, origin: Option<Origin>) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let Some(target) = module.or_else(|| origin.map(Origin::as_str)) else {
        return false;
    };
    patterns.iter().any(|p| matches_path_glob(p, target))
}

fn matches_file(patterns: &[String], file: Option<&str>) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let Some(file) = file.filter(|f| !f.is_empty()) else {
        return false;
    };
    let normalized = normalize_path(file);
    patterns.iter().any(|p| matches_path_glob(p, &normalized))
}

fn function_rows(
    recording: &Recording,
    functions: &Functions,
    query: &Query,
    root: Option<u32>,
    by_stack: &[u64],
    share: &impl Fn(u64) -> f64,
) -> Vec<FunctionRow> {
    let by_line = query.group_by == GroupBy::Line;
    let modules = &query.modules;
    let files = &query.files;
    let fallback_files = (!by_line && !files.is_empty()).then(|| functions.fallback_files());
    let keep = |id: u32, line: Option<u32>| -> bool {
        let function = functions.get(id);
        if !matches_module(modules, function.module.as_deref(), Some(function.origin)) {
            return false;
        }
        if files.is_empty() {
            return true;
        }
        if by_line {
            let file = line
                .map(|line| functions.line(line).file.as_str())
                .or(function.file.as_deref());
            return matches_file(files, file);
        }
        if let Some(file) = function.file.as_deref().filter(|f| !f.is_empty()) {
            return matches_file(files, Some(file));
        }
        fallback_files.as_ref().is_some_and(|by_fn| {
            by_fn[id as usize]
                .iter()
                .any(|&f| matches_file(files, Some(f)))
        })
    };
    let row = |function: u32, line: Option<u32>, (self_, total): (u64, u64)| FunctionRow {
        function: functions.get(function).clone(),
        line: line.map(|line| functions.line(line).clone()),
        self_,
        self_share: share(self_),
        total,
        total_share: share(total),
    };
    let mut steps = Vec::new();
    let mut rows: Vec<FunctionRow> = if by_line {
        tally(recording, by_stack, |stack, keys| {
            let own = functions.steps_from(stack, root, &mut steps);
            keys.extend(steps.iter().map(|step| (step.function, step.line)));
            *keys
                .iter()
                .find(|&&(function, _)| function == own)
                .expect("the function a stack counts for is on it")
        })
        .into_iter()
        .filter(|&((function, line), _)| keep(function, line))
        .map(|((function, line), amounts)| row(function, line, amounts))
        .collect()
    } else {
        tally(recording, by_stack, |stack, keys| {
            let own = functions.steps_from(stack, root, &mut steps);
            keys.extend(steps.iter().map(|step| step.function));
            own
        })
        .into_iter()
        .filter(|&(function, _)| keep(function, None))
        .map(|(function, amounts)| row(function, None, amounts))
        .collect()
    };
    rows.sort_by(|a, b| {
        order_amounts(query.sort, b.self_, b.total)
            .cmp(&order_amounts(query.sort, a.self_, a.total))
            .then_with(|| a.function.name.cmp(&b.function.name))
            .then_with(|| a.function.placeholder.cmp(&b.function.placeholder))
            .then_with(|| a.function.module.cmp(&b.function.module))
            .then_with(|| a.function.build_id.cmp(&b.function.build_id))
            .then_with(|| {
                a.function
                    .function_address
                    .cmp(&b.function.function_address)
            })
            .then_with(|| a.function.id.cmp(&b.function.id))
            .then_with(|| {
                let place = |row: &FunctionRow| row.line.as_ref().map(|l| (l.file.clone(), l.line));
                place(a).cmp(&place(b))
            })
    });
    rows
}

/// Resolves `.`, `..`, and redundant `/` segments lexically so debug-info
/// paths like `src/../inc/h.h` and `src/x/../../inc/h.h` share a row, leaving
/// runtime specifiers and URLs untouched.
fn normalize_path(path: &str) -> Cow<'_, str> {
    if path.starts_with("node:") || path.starts_with("bun:") || path.contains("://") {
        return Cow::Borrowed(path);
    }
    let (absolute, rest) = match path.strip_prefix('/') {
        Some(rest) => (true, rest),
        None => (false, path),
    };
    if rest.is_empty()
        || !rest
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Cow::Borrowed(path);
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&last) if last != ".." => {
                    parts.pop();
                }
                _ if !absolute => parts.push(".."),
                _ => {}
            },
            _ => parts.push(part),
        }
    }
    if absolute {
        if parts.is_empty() {
            Cow::Borrowed("/")
        } else {
            Cow::Owned(format!("/{}", parts.join("/")))
        }
    } else if parts.is_empty() {
        Cow::Borrowed(".")
    } else {
        Cow::Owned(parts.join("/"))
    }
}

/// Source files are told apart by normalized path within a module (merging
/// interpreted and JIT frames of one file, and falling back to line-info files
/// when a binary has no declaration info); code without a source file falls
/// back to its module, as `module_rows` groups it.
fn file_rows(
    recording: &Recording,
    functions: &Functions,
    query: &Query,
    root: Option<u32>,
    by_stack: &[u64],
    share: &impl Fn(u64) -> f64,
) -> Vec<FileRow> {
    type FileKey<'a> = (Option<Cow<'a, str>>, Option<Origin>, Option<&'a str>);
    let mut ids: HashMap<FileKey<'_>, u32> = HashMap::new();
    let mut entries: Vec<(Option<String>, &Function)> = Vec::new();
    let mut by_step: HashMap<(u32, Option<u32>), u32> = HashMap::new();
    let mut entry_of = |step: Step| -> u32 {
        *by_step
            .entry((step.function, step.file))
            .or_insert_with(|| {
                let function = functions.get(step.function);
                let file = functions.step_file(step).map(normalize_path);
                let module = function.build_id.as_deref().or(function.module.as_deref());
                // Interpreted and JIT frames for the same file and runtime share a row.
                let origin = file.is_none().then_some(function.origin);
                let key = (file.clone(), origin, module);
                *ids.entry(key).or_insert_with(|| {
                    entries.push((file.map(Cow::into_owned), function));
                    entries.len() as u32 - 1
                })
            })
    };
    let mut steps = Vec::new();
    let mut rows: Vec<FileRow> = tally(recording, by_stack, |stack, keys| {
        let own_function = functions.steps_from(stack, root, &mut steps);
        let mut own = None;
        for &step in &steps {
            let entry = entry_of(step);
            if own.is_none() && step.function == own_function {
                own = Some(entry);
            }
            keys.push(entry);
        }
        own.expect("the function a stack counts for is on it")
    })
    .into_iter()
    .filter_map(|(entry, (self_, total))| {
        let (file, function) = &entries[entry as usize];
        let origin = file.is_none().then_some(function.origin);
        if !matches_module(&query.modules, function.module.as_deref(), origin)
            || !matches_file(&query.files, file.as_deref())
        {
            return None;
        }
        Some(FileRow {
            file: file.clone(),
            module: function.module.clone(),
            build_id: function.build_id.clone(),
            origin,
            self_,
            self_share: share(self_),
            total,
            total_share: share(total),
        })
    })
    .collect();
    rows.sort_by(|a, b| {
        order_amounts(query.sort, b.self_, b.total)
            .cmp(&order_amounts(query.sort, a.self_, a.total))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.module.cmp(&b.module))
            .then_with(|| a.build_id.cmp(&b.build_id))
            .then_with(|| a.origin.cmp(&b.origin))
    });
    rows
}

/// Modules are told apart by build-id, or by path without one, as
/// functions are.
fn module_rows(
    recording: &Recording,
    functions: &Functions,
    query: &Query,
    root: Option<u32>,
    by_stack: &[u64],
    share: &impl Fn(u64) -> f64,
) -> Vec<ModuleRow> {
    let mut ids = HashMap::new();
    let mut entries: Vec<&Function> = Vec::new();
    let module_of: Vec<u32> = (0..functions.len() as u32)
        .map(|id| {
            let function = functions.get(id);
            let key = (
                function.origin,
                function.build_id.as_deref().or(function.module.as_deref()),
            );
            *ids.entry(key).or_insert_with(|| {
                entries.push(function);
                entries.len() as u32 - 1
            })
        })
        .collect();
    let mut steps = Vec::new();
    let mut rows: Vec<ModuleRow> = tally(recording, by_stack, |stack, keys| {
        let own = functions.steps_from(stack, root, &mut steps);
        keys.extend(steps.iter().map(|step| module_of[step.function as usize]));
        module_of[own as usize]
    })
    .into_iter()
    .filter_map(|(module, (self_, total))| {
        let function = entries[module as usize];
        if !matches_module(
            &query.modules,
            function.module.as_deref(),
            Some(function.origin),
        ) {
            return None;
        }
        Some(ModuleRow {
            module: function.module.clone(),
            build_id: function.build_id.clone(),
            origin: function.origin,
            self_,
            self_share: share(self_),
            total,
            total_share: share(total),
        })
    })
    .collect();
    rows.sort_by(|a, b| {
        order_amounts(query.sort, b.self_, b.total)
            .cmp(&order_amounts(query.sort, a.self_, a.total))
            .then_with(|| a.module.cmp(&b.module))
            .then_with(|| a.build_id.cmp(&b.build_id))
            .then_with(|| a.origin.cmp(&b.origin))
    });
    rows
}

fn syscall_rows(
    recording: &Recording,
    functions: &Functions,
    amounts: &StackAmounts,
    mut counted: Option<BTreeMap<String, Counted>>,
    share: &impl Fn(u64) -> f64,
) -> Vec<SyscallRow> {
    let in_syscall = syscalls::of_stacks(recording, functions);
    let by_user_frames = syscalls::by_user_frames(recording);
    let skipped = recording.skipped_syscalls();
    let mut by_syscall: HashMap<InSyscall, u64> = HashMap::new();
    let mut add = |syscall, weight| {
        if weight > 0 {
            *by_syscall.entry(syscall).or_default() += weight;
        }
    };
    for (stack, &weight) in amounts.by_stack.iter().enumerate() {
        let user = amounts.user[stack];
        match in_syscall[stack] {
            Some(syscall) if by_user_frames => {
                add(InSyscall::Outside, user);
                add(syscall, weight - user);
            }
            Some(syscall) => add(syscall, weight),
            None => {
                add(InSyscall::Outside, user);
                add(InSyscall::Unknown, weight - user);
            }
        }
    }
    add(InSyscall::Unknown, amounts.no_stack);
    let mut rows: Vec<SyscallRow> = by_syscall
        .into_iter()
        .map(|(syscall, value)| {
            let own_programs = syscall == InSyscall::OwnPrograms;
            let (in_syscall, syscall) = match syscall {
                InSyscall::Named(name) => (Some(true), Some(name.to_owned())),
                InSyscall::OwnPrograms | InSyscall::Unnamed => (Some(true), None),
                InSyscall::Outside => (Some(false), None),
                InSyscall::Unknown => (None, None),
            };
            // Counted, a syscall with no calls has zero of them, unless
            // uhr was asked not to count it.
            let calls = syscall.as_ref().and_then(|name| {
                let counted = counted.as_mut()?;
                let skipped = skipped.contains(&name.as_str());
                (!skipped).then(|| counted.remove(name).unwrap_or_default())
            });
            SyscallRow {
                in_syscall,
                own_programs,
                syscall,
                value,
                share: share(value),
                calls,
            }
        })
        .collect();
    // Syscalls too quick to be in any stack.
    rows.extend(
        counted
            .into_iter()
            .flatten()
            .map(|(name, calls)| SyscallRow {
                in_syscall: Some(true),
                own_programs: false,
                syscall: Some(name),
                value: 0,
                share: 0.0,
                calls: Some(calls),
            }),
    );
    let calls = |row: &SyscallRow| row.calls.as_ref().map(|c| c.calls);
    rows.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then_with(|| calls(b).cmp(&calls(a)))
            .then_with(|| a.syscall.cmp(&b.syscall))
            .then_with(|| a.in_syscall.cmp(&b.in_syscall))
            .then_with(|| a.own_programs.cmp(&b.own_programs))
    });
    rows
}

/// The page faults that passed, by the kind and file of the region each
/// was in.
fn region_rows(
    recording: &Recording,
    selected: &Selection,
    share: &impl Fn(u64) -> f64,
) -> Vec<RegionRow> {
    let in_regions = regions::of_faults(recording);
    let mut faults: HashMap<(Option<RegionKind>, Option<&str>), u64> = HashMap::new();
    for (at, sample) in selected.page_faults() {
        let region = in_regions[at].map(|row| &recording.regions[row as usize]);
        let key = region.map_or((None, None), |r| (Some(r.kind), r.path.as_deref()));
        *faults.entry(key).or_default() += sample.faults;
    }
    let mut rows: Vec<RegionRow> = faults
        .into_iter()
        .map(|((kind, path), value)| RegionRow {
            kind,
            path: path.map(str::to_owned),
            value,
            share: share(value),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.path.cmp(&b.path))
    });
    rows
}

#[derive(Default)]
struct Waits {
    intervals: u64,
    ns: u64,
    latency_ns: u64,
}

/// The off-CPU time that passed, by what ended each wait.
fn waker_rows(selected: &Selection, share: &impl Fn(u64) -> f64) -> Vec<WakerRow> {
    type Key<'a> = (ThreadState, Option<WokenBy>, Option<(u32, u32, &'a str)>);
    let mut by_waker: HashMap<Key, Waits> = HashMap::new();
    for cut in selected.off_cpu() {
        let wakeup = cut.interval.wakeup.as_ref();
        let (woken_by, thread) = match wakeup.map(|w| &w.waker) {
            Some(Waker::Thread { pid, tid, name }) => {
                (Some(WokenBy::Thread), Some((*pid, *tid, name.as_str())))
            }
            Some(Waker::Interrupt) => (Some(WokenBy::Interrupt), None),
            None => (None, None),
        };
        let waits = by_waker
            .entry((cut.interval.state, woken_by, thread))
            .or_default();
        waits.intervals += 1;
        waits.ns += cut.ns();
        if let Some(woken_ns) = cut.woken_ns() {
            waits.latency_ns += cut.end_ns - woken_ns;
        }
    }
    let mut rows: Vec<WakerRow> = by_waker
        .into_iter()
        .map(|((state, woken_by, thread), waits)| WakerRow {
            state,
            woken_by,
            waker_pid: thread.map(|t| t.0),
            waker_tid: thread.map(|t| t.1),
            waker_name: thread.map(|t| t.2.to_owned()),
            intervals: waits.intervals,
            value: waits.ns,
            share: share(waits.ns),
            wakeup_latency_ns: woken_by.map(|_| waits.latency_ns),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then_with(|| a.state.as_str().cmp(b.state.as_str()))
            .then_with(|| a.woken_by.cmp(&b.woken_by))
            .then_with(|| (a.waker_pid, a.waker_tid).cmp(&(b.waker_pid, b.waker_tid)))
            .then_with(|| a.waker_name.cmp(&b.waker_name))
    });
    rows
}

/// The self and total amount of each key. `keys` lists the keys of a
/// stack, leaf first, and returns the one its self amount counts for. A
/// stack's amount counts once for each key, however often the key repeats
/// on it.
fn tally<K: Copy + Eq + Hash>(
    recording: &Recording,
    by_stack: &[u64],
    mut keys: impl FnMut(&[u32], &mut Vec<K>) -> K,
) -> HashMap<K, (u64, u64)> {
    let mut amounts: HashMap<K, (u64, u64)> = HashMap::new();
    let mut stack_keys = Vec::new();
    let mut seen = HashSet::new();
    for (stack, &weight) in recording.stacks.iter().zip(by_stack) {
        if weight == 0 {
            continue;
        }
        stack_keys.clear();
        let own = keys(stack, &mut stack_keys);
        amounts.entry(own).or_default().0 += weight;
        seen.clear();
        for &key in &stack_keys {
            if seen.insert(key) {
                amounts.entry(key).or_default().1 += weight;
            }
        }
    }
    amounts
}

#[cfg(test)]
mod tests {
    use super::matches_path_glob;

    #[test]
    fn path_globs_distinguish_filenames_from_directories() {
        // Without `/`: matches basename, not parent directories (even for relative paths).
        assert!(matches_path_glob("lib*", "/usr/lib/libsystem_c.dylib"));
        assert!(!matches_path_glob("lib*", "/usr/lib/dyld"));
        assert!(!matches_path_glob("lib*", "lib/dyld"));
        assert!(matches_path_glob("index*", "/a/lib/index.js"));
        assert!(!matches_path_glob("index*", "/a/index-tools/run.js"));
        assert!(!matches_path_glob("index*", "index-tools/run.js"));
        // Leading `*` or `:` still matches the full path / specifier.
        assert!(matches_path_glob("*index*", "/a/index-tools/run.js"));
        assert!(matches_path_glob("*.ts", "/repo/src/jcs.ts"));
        assert!(matches_path_glob("node:*", "node:internal/timers"));
        // Relative pattern with `/`: matches full path or `/` segment suffix.
        assert!(matches_path_glob("lib/index.js", "/a/lib/index.js"));
        assert!(matches_path_glob("lib/index.js", "lib/index.js"));
        assert!(!matches_path_glob("lib/index.js", "/a/mylib/index.js"));
        assert!(matches_path_glob("src/*", "/repo/src/blobs/jcs.ts"));
        // Leading `/`: anchored to the full path.
        assert!(matches_path_glob("/usr/lib/*", "/usr/lib/dyld"));
        assert!(!matches_path_glob("/lib/index.js", "/a/lib/index.js"));
    }
}
