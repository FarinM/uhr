//! The short readable form of results, beside their JSON.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;

use crate::call_paths::{CallPaths, Node, Omitted};
use crate::coverage::{Coverage, SymbolCoverage};
use crate::doctor::{Report, Status};
use crate::export;
use crate::filter::Filter;
use crate::flamegraph::FlameGraph;
use crate::functions::Function;
use crate::metric::{self, Metric, Unit};
use crate::overview::{CPUTime, Memory, MemoryUsage, Overview};
use crate::query::{
    FileRow, FunctionRow, GroupBy, Latency, ModuleRow, QueryResult, RegionRow, Rows, Sort,
    SyscallRow, WakerRow, WokenBy,
};
use crate::recording::{Exit, Origin, RegionKind, ThreadState};

pub fn write_report(out: &mut impl Write, report: &Report) -> io::Result<()> {
    for check in &report.checks {
        let status = match check.status {
            Status::Ok => "ok",
            Status::Limited => "limited",
            Status::Blocked => "blocked",
        };
        writeln!(out, "{status:<8} {}", check.detail)?;
        if let Some(fix) = &check.fix {
            writeln!(out, "{:<8} fix: {fix}", "")?;
        }
    }
    for note in &report.notes {
        writeln!(out, "{:<8} {note}", "note")?;
    }
    Ok(())
}

pub fn write_overview(out: &mut impl Write, result: &Overview) -> io::Result<()> {
    let exit = match &result.exit {
        Some(Exit::Code(code)) => format!("exited with code {code}"),
        Some(Exit::Signal(signal)) => format!("killed by signal {signal}"),
        Some(Exit::Unknown(reason)) => format!("exit status unknown: {reason}"),
        None => "still running when the recording stopped".into(),
    };
    let command = match &result.command[..] {
        [] => "(no command line)".to_owned(),
        command => command.join(" "),
    };
    writeln!(out, "{command}, {exit}")?;
    let window = &result.window;
    let times = result.times_of_day.as_ref();
    write!(out, "{} recorded", seconds(result.recording_duration_ns))?;
    match (times, &result.times_of_day_unknown) {
        (Some(times), _) => write!(out, " from {}", times.recording_start)?,
        (None, Some(unknown)) => write!(out, " (times of day unknown: {unknown})")?,
        (None, None) => {}
    }
    if !result.filter.is_empty() {
        write!(
            out,
            ", showing {} to {}",
            seconds(window.start_ns),
            seconds(window.end_ns),
        )?;
        if let Some(times) = times {
            write!(out, " ({} to {})", times.window_start, times.window_end)?;
        }
        write!(out, ", filter: {}", describe_filter(&result.filter))?;
    }
    writeln!(out)?;
    let cpu = &result.cpu;
    write!(
        out,
        "{} samples, {} of CPU time",
        cpu.samples,
        seconds(cpu.cpu_ns)
    )?;
    if let Some(utilization) = result.cpu_utilization {
        write!(out, ", {utilization:.2} CPUs busy on average")?;
    }
    writeln!(out)?;
    match cpu.kernel_cpu_ns {
        Some(kernel) => writeln!(
            out,
            "  user {}, kernel {}",
            seconds(cpu.user_cpu_ns),
            seconds(kernel)
        ),
        None => writeln!(
            out,
            "  user {}, kernel not sampled",
            seconds(cpu.user_cpu_ns)
        ),
    }?;
    if cpu.unknown_mode_cpu_ns > 0 {
        writeln!(out, "  unknown mode {}", seconds(cpu.unknown_mode_cpu_ns))?;
    }
    match &result.off_cpu {
        Some(off_cpu) => {
            let unknown = match off_cpu.unknown_state_ns {
                0 => String::new(),
                ns => format!(", unknown {}", seconds(ns)),
            };
            let woken = match off_cpu.wakeup_latency_ns {
                Some(ns) => format!(" ({} of it once woken)", seconds(ns)),
                None => String::new(),
            };
            writeln!(
                out,
                "off CPU {}, summed over threads: runnable {}{woken}, blocked {}{unknown}",
                seconds(off_cpu.runnable_ns + off_cpu.blocked_ns + off_cpu.unknown_state_ns),
                seconds(off_cpu.runnable_ns),
                seconds(off_cpu.blocked_ns)
            )
        }
        None => writeln!(out, "off CPU: not recorded"),
    }?;

    writeln!(out, "\nprocesses")?;
    writeln!(
        out,
        "{:>9} {:>7} {:>6} {:>8} {:>9}  name",
        "cpu", "kernel", "cpus", "threads", "pid"
    )?;
    for process in &result.processes {
        writeln!(
            out,
            "{:>9} {:>7} {:>6} {:>8} {:>9}  {}",
            seconds(process.cpu.cpu_ns),
            kernel_share(&process.cpu),
            process
                .cpu_utilization
                .map_or("-".into(), |u| format!("{u:.2}")),
            process.threads,
            process.pid,
            process.name.as_deref().unwrap_or("<unnamed>"),
        )?;
    }
    if result.processes_omitted > 0 {
        writeln!(
            out,
            "({} more processes, raise --top to see them)",
            result.processes_omitted
        )?;
    }

    writeln!(out, "\nthreads")?;
    // Off CPU since before an attached capture, runnable or blocked.
    let unknown = result
        .threads
        .iter()
        .any(|t| t.unknown_state_share.is_some_and(|s| s > 0.0));
    let unknown_column = |cell: String| {
        if unknown {
            format!(" {cell:>7}")
        } else {
            String::new()
        }
    };
    let percent = |share: Option<f64>| share.map_or("-".into(), |s| format!("{:.1}%", s * 100.0));
    writeln!(
        out,
        "{:>9} {:>7} {:>7} {:>8} {:>7}{} {:>9} {:>9}  name",
        "cpu",
        "kernel",
        "on cpu",
        "runnable",
        "blocked",
        unknown_column("unknown".into()),
        "alive",
        "tid"
    )?;
    for thread in &result.threads {
        writeln!(
            out,
            "{:>9} {:>7} {:>7} {:>8} {:>7}{} {:>9} {:>9}  {}",
            seconds(thread.cpu.cpu_ns),
            kernel_share(&thread.cpu),
            percent(thread.on_cpu_share),
            percent(thread.runnable_share),
            percent(thread.blocked_share),
            unknown_column(percent(thread.unknown_state_share)),
            seconds(thread.alive_ns),
            thread.tid,
            thread.names.last().map_or("<unnamed>", String::as_str),
        )?;
    }
    if result.threads_omitted > 0 {
        writeln!(
            out,
            "({} more threads, raise --top to see them)",
            result.threads_omitted
        )?;
    }
    if let Some(memory) = &result.memory {
        write_memory(out, memory)?;
    }

    writeln!(out, "\ncoverage")?;
    write_coverage(out, &result.coverage, CoverageDetail::Full)
}

fn write_memory(out: &mut impl Write, memory: &Memory) -> io::Result<()> {
    writeln!(
        out,
        "\nmemory, read every {} ms: resident at the last reading, its change since the first, \
         the most of any reading, and the kernel's peak",
        memory.interval_ns / 1_000_000
    )?;
    // Only macOS counts a footprint.
    let footprints = memory
        .processes
        .iter()
        .any(|p| p.last.footprint_bytes.is_some());
    let footprint = |usage: &MemoryUsage| match (footprints, usage.footprint_bytes) {
        (false, _) => String::new(),
        (true, Some(footprint)) => format!(" {:>10}", bytes(footprint)),
        (true, None) => format!(" {:>10}", "-"),
    };
    writeln!(
        out,
        "{:>10} {:>11} {:>10} {:>10}{} {:>10} {:>10} {:>10} {:>10} {:>9}  name",
        "rss",
        "change",
        "max",
        "peak",
        if footprints {
            format!(" {:>10}", "footprint")
        } else {
            String::new()
        },
        "anon",
        "file",
        "shmem",
        "swap",
        "pid"
    )?;
    for process in &memory.processes {
        let (first, last) = (&process.first, &process.last);
        let change = match last.rss_bytes.checked_sub(first.rss_bytes) {
            Some(grown) => format!("+{}", bytes(grown)),
            None => format!("-{}", bytes(first.rss_bytes - last.rss_bytes)),
        };
        writeln!(
            out,
            "{:>10} {:>11} {:>10} {:>10}{} {:>10} {:>10} {:>10} {:>10} {:>9}  {}",
            bytes(last.rss_bytes),
            change,
            bytes(process.max.rss_bytes),
            bytes(last.peak_rss_bytes),
            footprint(last),
            bytes(last.rss_anon_bytes),
            bytes(last.rss_file_bytes),
            bytes(last.rss_shmem_bytes),
            bytes(last.swap_bytes),
            process.pid,
            process.name.as_deref().unwrap_or("<unnamed>"),
        )?;
    }
    if memory.processes_omitted > 0 {
        writeln!(
            out,
            "({} more processes, raise --top to see them)",
            memory.processes_omitted
        )?;
    }
    let by_kind: Vec<_> = memory
        .processes
        .iter()
        .filter_map(|process| Some((process, process.regions.as_ref()?)))
        .collect();
    if !by_kind.is_empty() {
        writeln!(
            out,
            "\nresident by kind of region, and name a process gave it, as read last, less often for large processes"
        )?;
    }
    for (process, regions) in by_kind {
        let kinds: Vec<String> = regions
            .kinds
            .iter()
            .filter(|k| k.rss_bytes > 0)
            .map(|k| match &k.name {
                Some(name) => format!("{} {name} {}", k.kind.as_str(), bytes(k.rss_bytes)),
                None => format!("{} {}", k.kind.as_str(), bytes(k.rss_bytes)),
            })
            .collect();
        writeln!(
            out,
            "{:>9}  {} at {}: {}",
            process.pid,
            process.name.as_deref().unwrap_or("<unnamed>"),
            seconds(regions.time_ns),
            kinds.join(", ")
        )?;
    }
    Ok(())
}

/// The share of a row's CPU time spent in the kernel.
fn kernel_share(cpu: &CPUTime) -> String {
    match cpu.kernel_cpu_ns {
        None => "?".into(),
        Some(_) if cpu.cpu_ns == 0 => "-".into(),
        Some(kernel) => format!("{:.1}%", kernel as f64 / cpu.cpu_ns as f64 * 100.0),
    }
}

pub fn write_export(
    out: &mut impl Write,
    report: &export::Report,
    output: &Path,
) -> io::Result<()> {
    writeln!(
        out,
        "wrote {}: {} threads, {} CPU samples ({})",
        output.display(),
        report.threads,
        report.samples,
        seconds(report.cpu_ns)
    )?;
    writeln!(
        out,
        "  {} off-CPU intervals, {} page-fault samples, {} memory readings",
        report.observations.off_cpu_intervals,
        report.observations.page_fault_samples,
        report.observations.memory_readings
    )?;
    writeln!(out, "open the file at https://profiler.firefox.com/")?;
    if !report.filter.is_empty() {
        writeln!(out, "filter: {}", describe_filter(&report.filter))?;
    }
    writeln!(out, "\ncoverage")?;
    writeln!(
        out,
        "  CPU time with an unnamed frame: {}",
        seconds(report.unnamed_cpu_ns)
    )?;
    write_symbol_coverage(out, &report.symbols)?;
    write_coverage(out, &report.coverage, CoverageDetail::Compact)?;
    for limitation in &report.limitations {
        writeln!(out, "  {limitation}")?;
    }
    Ok(())
}

pub fn write_flamegraph(out: &mut impl Write, graph: &FlameGraph, output: &Path) -> io::Result<()> {
    writeln!(
        out,
        "wrote {}: {}, {:.1}% of it in {} stacks",
        output.display(),
        describe_amount(
            graph.metric,
            graph.samples,
            graph.off_cpu_intervals,
            graph.value
        ),
        graph.graphed_share * 100.0,
        graph.stacks
    )?;
    if let Some(root) = &graph.root {
        writeln!(out, "from {}  {}", root.shown(), function_location(root))?;
    }
    if !graph.filter.is_empty() {
        writeln!(out, "filter: {}", describe_filter(&graph.filter))?;
    }
    let coverage = &graph.coverage;
    let named = coverage.named_share.map(|share| {
        format!(
            "graphed {} with every frame named: {:.1}%",
            counted(graph.unit),
            share * 100.0
        )
    });
    write_stack_coverage(
        out,
        StackCoverage {
            named,
            unnamed_by_origin: &coverage.unnamed_by_origin,
            without: Vec::from_iter(no_stack(graph.metric, coverage.no_stack_share)),
            symbols: &coverage.symbols,
            recording: &coverage.recording,
        },
    )
}

pub fn write_call_paths(out: &mut impl Write, result: &CallPaths) -> io::Result<()> {
    let percent = |amount: u64| metric::share(amount, result.value) * 100.0;
    writeln!(
        out,
        "{}  {}",
        result.function.shown(),
        function_location(&result.function)
    )?;
    writeln!(
        out,
        "{}. On the stack for {:.1}% of it, its own for {:.1}%",
        describe_amount(
            result.metric,
            result.samples,
            result.off_cpu_intervals,
            result.value
        ),
        result.total_share * 100.0,
        result.self_share * 100.0
    )?;
    if !result.filter.is_empty() {
        writeln!(out, "filter: {}", describe_filter(&result.filter))?;
    }

    writeln!(out, "\ncallers")?;
    write_nodes(out, &result.callers, &result.callers_omitted, 0, &percent)?;
    if result.no_caller > 0 {
        writeln!(
            out,
            "{:>6.1}%  (no caller: where the thread started, or the stack was cut short)",
            percent(result.no_caller)
        )?;
    }
    writeln!(out, "\ncallees")?;
    write_nodes(out, &result.callees, &result.callees_omitted, 0, &percent)?;

    let coverage = &result.coverage;
    let named = match coverage.named_share {
        Some(share) => format!(
            "function {} with every frame named, within the depth: {:.1}%",
            counted(result.unit),
            share * 100.0
        ),
        None => format!(
            "named frames: unknown, no {} in the function",
            counted(result.unit)
        ),
    };
    write_stack_coverage(
        out,
        StackCoverage {
            named: Some(named),
            unnamed_by_origin: &coverage.unnamed_by_origin,
            without: Vec::from_iter(no_stack(result.metric, coverage.no_stack_share)),
            symbols: &coverage.symbols,
            recording: &coverage.recording,
        },
    )
}

fn write_nodes(
    out: &mut impl Write,
    nodes: &[Node],
    omitted: &Omitted,
    level: usize,
    percent: &dyn Fn(u64) -> f64,
) -> io::Result<()> {
    let indent = "  ".repeat(level);
    if level == 0 && nodes.is_empty() && omitted.nodes == 0 {
        writeln!(out, "  none")?;
    }
    for node in nodes {
        let leaf = match node.self_ {
            Some(amount) if amount > 0 => format!("  (leaf {:.1}%)", percent(amount)),
            _ => String::new(),
        };
        writeln!(
            out,
            "{:>6.1}%  {indent}{}  {}{leaf}",
            percent(node.value),
            node.function.shown(),
            function_location(&node.function)
        )?;
        write_nodes(out, &node.children, &node.omitted, level + 1, percent)?;
    }
    if omitted.nodes > 0 {
        writeln!(
            out,
            "{:>6.1}%  {indent}({} more)",
            percent(omitted.value),
            omitted.nodes
        )?;
    }
    Ok(())
}

pub fn write_query(out: &mut impl Write, result: &QueryResult) -> io::Result<()> {
    let by = match result.group_by {
        GroupBy::Function => "function",
        GroupBy::Line => "line",
        GroupBy::File => "file",
        GroupBy::Module => "module",
        GroupBy::Syscall => "syscall",
        GroupBy::Region => "region",
        GroupBy::Waker => "waker",
        GroupBy::WakerFunction => "waker function",
    };
    let sorted = match result.sort {
        Some(Sort::Total) => ", sorted by total",
        Some(Sort::Self_) | None => "",
    };
    writeln!(
        out,
        "{}, by {by}{sorted}\n",
        describe_amount(
            result.metric,
            result.samples,
            result.off_cpu_intervals,
            result.value
        )
    )?;
    if let Some(root) = &result.root {
        let share = result.root_share.unwrap_or(0.0) * 100.0;
        writeln!(
            out,
            "from {}  {} ({share:.1}% of {})",
            root.shown(),
            function_location(root),
            counted(result.unit)
        )?;
    }
    if !result.filter.is_empty() {
        writeln!(out, "filter: {}", describe_filter(&result.filter))?;
    }
    let row_filter = describe_row_filter(&result.modules, &result.files);
    if !row_filter.is_empty() {
        writeln!(out, "showing rows: {row_filter}")?;
    }
    if result.root.is_some() || !result.filter.is_empty() || !row_filter.is_empty() {
        writeln!(out)?;
    }
    match &result.rows {
        Rows::Functions(rows) => {
            write_function_rows(out, by, result.group_by == GroupBy::Line, rows)?;
        }
        Rows::Files(rows) => write_file_rows(out, rows)?,
        Rows::Modules(rows) => write_module_rows(out, rows)?,
        Rows::Syscalls(rows) => write_syscall_rows(out, rows, result.unit)?,
        Rows::Regions(rows) => write_region_rows(out, rows)?,
        Rows::Wakers(rows) => write_waker_rows(out, rows)?,
    }
    if !row_filter.is_empty() && result.rows.is_empty() {
        writeln!(out, "(no rows matched)")?;
    }
    if let Some(window) = &result.calls_window {
        writeln!(
            out,
            "(calls: counted from {} to {}, in whole intervals of about {})",
            seconds(window.start_ns),
            seconds(window.end_ns),
            duration(window.interval_ns)
        )?;
    }
    if result.rows_omitted > 0 {
        writeln!(
            out,
            "({} more rows, raise --top to see them)",
            result.rows_omitted
        )?;
    }

    let coverage = &result.coverage;
    let named = match coverage.named_share {
        Some(share) => format!(
            "{} with a named leaf frame: {:.1}%",
            counted(result.unit),
            share * 100.0
        ),
        None => format!(
            "{0} with a named leaf frame: unknown, no {0}",
            counted(result.unit)
        ),
    };
    let no_stack = match result.group_by {
        GroupBy::WakerFunction if coverage.no_stack_share > 0.0 => Some(format!(
            "off-CPU time no wakeup with a stack ended: {:.1}% (see --group-by waker)",
            coverage.no_stack_share * 100.0
        )),
        GroupBy::WakerFunction => None,
        _ => no_stack(result.metric, coverage.no_stack_share),
    };
    let own_programs = coverage.own_programs_share.map(|share| {
        format!(
            "{} in uhr's eBPF programs: {:.1}%",
            counted(result.unit),
            share * 100.0
        )
    });
    write_stack_coverage(
        out,
        StackCoverage {
            named: Some(named),
            unnamed_by_origin: &coverage.unnamed_by_origin,
            without: no_stack.into_iter().chain(own_programs).collect(),
            symbols: &coverage.symbols,
            recording: &coverage.recording,
        },
    )
}

/// `by` heads the rows, which have their lines if `with_lines`.
fn write_function_rows(
    out: &mut impl Write,
    by: &str,
    with_lines: bool,
    rows: &[FunctionRow],
) -> io::Result<()> {
    writeln!(out, "{:>7} {:>7}  {by}", "self", "total")?;
    for row in rows {
        let (line, location) = match (with_lines, &row.line) {
            (true, Some(line)) => {
                let file = basename(&line.file);
                (
                    format!("  {file}:{}", line.line),
                    module_name(&row.function).to_owned(),
                )
            }
            (true, None) => ("  (no line)".into(), function_location(&row.function)),
            (false, _) => (String::new(), function_location(&row.function)),
        };
        writeln!(
            out,
            "{:>6.1}% {:>6.1}%  {}{line}  {location}",
            row.self_share * 100.0,
            row.total_share * 100.0,
            row.function.shown(),
        )?;
    }
    Ok(())
}

fn write_file_rows(out: &mut impl Write, rows: &[FileRow]) -> io::Result<()> {
    writeln!(out, "{:>7} {:>7}  file", "self", "total")?;
    for row in rows {
        let module = row
            .module
            .as_deref()
            .map(basename)
            .or_else(|| row.origin.map(Origin::as_str));
        let file = row.file.as_deref().unwrap_or("(no file)");
        match module {
            Some(module) => writeln!(
                out,
                "{:>6.1}% {:>6.1}%  {file}  {module}",
                row.self_share * 100.0,
                row.total_share * 100.0,
            )?,
            None => writeln!(
                out,
                "{:>6.1}% {:>6.1}%  {file}",
                row.self_share * 100.0,
                row.total_share * 100.0,
            )?,
        }
    }
    Ok(())
}

fn write_module_rows(out: &mut impl Write, rows: &[ModuleRow]) -> io::Result<()> {
    writeln!(out, "{:>7} {:>7}  module", "self", "total")?;
    for row in rows {
        writeln!(
            out,
            "{:>6.1}% {:>6.1}%  {}",
            row.self_share * 100.0,
            row.total_share * 100.0,
            row.module.as_deref().unwrap_or(row.origin.as_str()),
        )?;
    }
    Ok(())
}

fn write_region_rows(out: &mut impl Write, rows: &[RegionRow]) -> io::Result<()> {
    writeln!(out, "{:>7}  region", "faults")?;
    for row in rows {
        let kind = row
            .kind
            .map_or("(unknown: no region recorded held it)", RegionKind::as_str);
        let path = row.path.as_ref().map(|p| format!("  {p}"));
        writeln!(
            out,
            "{:>6.1}%  {kind}{}",
            row.share * 100.0,
            path.unwrap_or_default()
        )?;
    }
    Ok(())
}

fn write_waker_rows(out: &mut impl Write, rows: &[WakerRow]) -> io::Result<()> {
    writeln!(
        out,
        "{:>7} {:>9} {:>9} {:>9} {:>9}  waker",
        "time", "intervals", "latency", "pid", "tid"
    )?;
    for row in rows {
        let latency = row.wakeup_latency_ns.map(duration).unwrap_or_default();
        let id = |id: Option<u32>| id.map(|id| id.to_string()).unwrap_or_default();
        let waker = match (row.woken_by, row.state) {
            (Some(WokenBy::Thread), _) => row.waker_name.as_deref().unwrap_or("<unnamed>"),
            (Some(WokenBy::Interrupt), _) => "(interrupt)",
            (None, ThreadState::Runnable) => "(preempted, not woken)",
            (None, ThreadState::Blocked) => "(blocked, wakeup not recorded)",
            (None, ThreadState::Unknown) => "(unknown: off CPU when the capture attached)",
        };
        writeln!(
            out,
            "{:>6.1}% {:>9} {latency:>9} {:>9} {:>9}  {waker}",
            row.share * 100.0,
            row.intervals,
            id(row.waker_pid),
            id(row.waker_tid),
        )?;
    }
    if rows.iter().any(|row| row.wakeup_latency_ns.is_some()) {
        writeln!(
            out,
            "(latency: of the time, how long woken threads waited for a CPU)"
        )?;
    }
    Ok(())
}

fn write_syscall_rows(out: &mut impl Write, rows: &[SyscallRow], unit: Unit) -> io::Result<()> {
    let what = counted(unit);
    let calls = rows.iter().any(|row| row.calls.is_some());
    if calls {
        writeln!(
            out,
            "{:>7} {:>9} {:>10} {:>9} {:>9}  syscall",
            what, "calls", "in calls", "median", "p99"
        )?;
    } else {
        writeln!(out, "{what:>7}  syscall")?;
    }
    for row in rows {
        let syscall = match (row.in_syscall, &row.syscall) {
            _ if row.own_programs => "(uhr's eBPF programs)",
            (_, Some(name)) => name,
            (Some(true), None) => "(in a syscall, unknown which)",
            (Some(false), None) => "(not in a syscall)",
            (None, None) => "(unknown)",
        };
        write!(out, "{:>6.1}%", row.share * 100.0)?;
        match &row.calls {
            Some(calls) => {
                let mut called = calls.calls.to_string();
                if calls.unfinished > 0 {
                    called = format!("{called}+{}", calls.unfinished);
                }
                write!(
                    out,
                    " {called:>9} {:>10} {:>9} {:>9}",
                    duration(calls.time_ns + calls.unfinished_ns),
                    calls.median.map(latency).unwrap_or_default(),
                    calls.p99.map(latency).unwrap_or_default(),
                )?;
            }
            None if calls => write!(out, " {:>9} {:>10} {:>9} {:>9}", "", "", "", "")?,
            None => {}
        }
        writeln!(out, "  {syscall}")?;
    }
    if rows
        .iter()
        .any(|row| row.calls.as_ref().is_some_and(|c| c.unfinished > 0))
    {
        writeln!(
            out,
            "(+n: calls still running when the capture ended, in the time)"
        )?;
    }
    Ok(())
}

/// The range a call time is in, by its end: `<2.0us`, or `>=34.4s` for the
/// last one, which has none.
fn latency(latency: Latency) -> String {
    match latency.below_ns {
        Some(below) => format!("<{}", duration(below)),
        None => format!(">={}", duration(latency.at_least_ns)),
    }
}

fn duration(ns: u64) -> String {
    let ns = ns as f64;
    match ns {
        _ if ns < 1e3 => format!("{ns:.0}ns"),
        _ if ns < 1e6 => format!("{:.1}us", ns / 1e3),
        _ if ns < 1e9 => format!("{:.1}ms", ns / 1e6),
        _ => format!("{:.1}s", ns / 1e9),
    }
}

fn describe_amount(metric: Metric, samples: u64, intervals: u64, value: u64) -> String {
    let seconds = value as f64 / 1e9;
    match metric {
        Metric::OnCPU => format!("{samples} samples, {seconds:.2} s of CPU time"),
        Metric::OffCPU => format!("{intervals} off-CPU intervals, {seconds:.2} s off CPU"),
        Metric::Wall => format!(
            "{samples} samples and {intervals} off-CPU intervals, {seconds:.2} s of thread time"
        ),
        Metric::PageFaults => format!("{samples} page-fault samples, {value} page faults"),
    }
}

/// What a result's amounts are of, in its coverage.
fn counted(unit: Unit) -> &'static str {
    match unit {
        Unit::Ns => "time",
        Unit::Faults => "faults",
    }
}

/// What a result weighed by stacks says of how well its own are covered,
/// each a line, before what holds for any result of the recording.
struct StackCoverage<'a> {
    /// How much has names, as the result counts that.
    named: Option<String>,
    unnamed_by_origin: &'a BTreeMap<Origin, f64>,
    /// How much has no stack, and what else the rows leave out.
    without: Vec<String>,
    symbols: &'a SymbolCoverage,
    recording: &'a Coverage,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CoverageDetail {
    /// Full recording-wide coverage (`overview`).
    Full,
    /// Result-specific coverage and anomalies, with recording-wide prose
    /// summarized (`query`, `call-paths`, `flamegraph`, `export`).
    Compact,
}

fn write_stack_coverage(out: &mut impl Write, coverage: StackCoverage) -> io::Result<()> {
    writeln!(out, "\ncoverage")?;
    if let Some(named) = coverage.named {
        writeln!(out, "  {named}")?;
    }
    for (origin, share) in coverage.unnamed_by_origin {
        writeln!(out, "  unnamed {}: {:.1}%", origin.as_str(), share * 100.0)?;
    }
    for line in coverage.without {
        writeln!(out, "  {line}")?;
    }
    write_symbol_coverage(out, coverage.symbols)?;
    write_coverage(out, coverage.recording, CoverageDetail::Compact)
}

fn no_stack(metric: Metric, share: f64) -> Option<String> {
    let what = match metric {
        Metric::OnCPU => "CPU time",
        Metric::OffCPU => "off-CPU time",
        Metric::Wall | Metric::PageFaults => "time",
    };
    (share > 0.0).then(|| format!("{what} without a stack: {:.1}%", share * 100.0))
}

fn write_symbol_coverage(out: &mut impl Write, coverage: &SymbolCoverage) -> io::Result<()> {
    if !coverage.symbolized {
        writeln!(out, "  not symbolized: run `uhr symbolize`")?;
    }
    if let Some(summary) = format_without_debug_info(&coverage.without_debug_info) {
        writeln!(
            out,
            "  no debug info, inlined calls not expanded: {summary}"
        )?;
    }
    for source in &coverage.symbol_problems {
        let detail = source.detail.as_deref().map(|d| format!(": {d}"));
        writeln!(
            out,
            "  symbols {} {}{}",
            source.status.as_str(),
            source.path,
            detail.unwrap_or_default()
        )?;
    }
    Ok(())
}

fn is_system_library(path: &str) -> bool {
    const SYSTEM_PREFIXES: &[&str] = &["/System/", "/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"];
    SYSTEM_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn format_without_debug_info(paths: &[String]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let (system, user): (Vec<&str>, Vec<&str>) = paths
        .iter()
        .map(String::as_str)
        .partition(|path| is_system_library(path));
    if user.len() == 1 && system.is_empty() {
        return Some(user[0].to_owned());
    }
    let system_label = |n: usize| match n {
        1 => "1 system library".to_owned(),
        n => format!("{n} system libraries"),
    };
    if user.is_empty() {
        return Some(system_label(system.len()));
    }
    const MAX_NAMED: usize = 5;
    let shown: Vec<&str> = user
        .iter()
        .take(MAX_NAMED)
        .map(|path| path.rsplit('/').next().unwrap_or(path))
        .collect();
    let mut extras = Vec::new();
    let omitted_user = user.len().saturating_sub(MAX_NAMED);
    if omitted_user > 0 {
        extras.push(format!("+{omitted_user} more"));
    }
    if !system.is_empty() {
        extras.push(format!("+{}", system_label(system.len())));
    }
    if extras.is_empty() {
        Some(shown.join(", "))
    } else {
        Some(format!("{} ({})", shown.join(", "), extras.join(", ")))
    }
}

fn write_coverage(
    out: &mut impl Write,
    coverage: &Coverage,
    detail: CoverageDetail,
) -> io::Result<()> {
    let full = detail == CoverageDetail::Full;
    if full || coverage.lost_events > 0 {
        writeln!(out, "  lost events: {}", coverage.lost_events)?;
    }
    if let Some(throttled) = coverage.throttle_events
        && (full || throttled > 0)
    {
        writeln!(out, "  throttle events: {throttled}")?;
    }
    if full || coverage.stacks_at_stack_limit > 0 {
        writeln!(
            out,
            "  stacks at the depth limit: {}",
            coverage.stacks_at_stack_limit
        )?;
    }
    if let Some(cut) = coverage.stacks_cut_at_stack_copy
        && (full || cut > 0)
    {
        writeln!(out, "  stacks cut at the stack copy: {cut}")?;
    }
    if let Some(skipped) = coverage.stacks_not_unwound.filter(|&n| n > 0) {
        writeln!(out, "  stacks of 32-bit code, not unwound: {skipped}")?;
    }
    if full {
        for missing in &coverage.missing_signals {
            writeln!(
                out,
                "  missing {}: {}",
                missing.signal.as_str(),
                missing.reason
            )?;
        }
        for (stream, ns) in &coverage.overhead_ns {
            writeln!(
                out,
                "  profiler overhead of stream {stream}: {} of CPU time",
                seconds(*ns)
            )?;
        }
    } else if !coverage.missing_signals.is_empty() {
        let mut names = Vec::new();
        for missing in &coverage.missing_signals {
            let name = missing.signal.as_str();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        writeln!(
            out,
            "  missing signals: {} (`overview` explains why)",
            names.join(", ")
        )?;
    }
    for unknown in &coverage.unknown {
        writeln!(out, "  unknown: {unknown}")?;
    }
    if full {
        for bias in &coverage.known_biases {
            writeln!(out, "  bias: {bias}")?;
        }
    } else if !coverage.known_biases.is_empty() {
        writeln!(
            out,
            "  known biases: {}, of how the recording was made. `overview` lists them",
            coverage.known_biases.len()
        )?;
    }
    Ok(())
}

pub fn describe_filter(filter: &Filter) -> String {
    let mut parts = Vec::new();
    parts.extend(filter.pids.iter().map(|pid| format!("pid {pid}")));
    parts.extend(filter.tids.iter().map(|tid| format!("tid {tid}")));
    parts.extend(
        filter
            .thread_names
            .iter()
            .map(|name| format!("thread {name}")),
    );
    parts.extend(
        filter
            .modes
            .iter()
            .map(|mode| format!("mode {}", mode.as_str())),
    );
    parts.extend(
        filter
            .under
            .iter()
            .map(|function| format!("under {function}")),
    );
    parts.extend(
        filter
            .syscalls
            .iter()
            .map(|syscall| format!("syscall {syscall}")),
    );
    parts.extend(
        filter
            .regions
            .iter()
            .map(|region| format!("region {}", region.as_str())),
    );
    if let Some(from) = filter.from_ns {
        parts.push(format!("from {}", seconds(from)));
    }
    if let Some(to) = filter.to_ns {
        parts.push(format!("to {}", seconds(to)));
    }
    parts.join(", ")
}

fn describe_row_filter(modules: &[String], files: &[String]) -> String {
    let mut parts = Vec::new();
    parts.extend(modules.iter().map(|m| format!("module {m}")));
    parts.extend(files.iter().map(|f| format!("file {f}")));
    parts.join(", ")
}

fn seconds(ns: u64) -> String {
    format!("{:.3}s", ns as f64 / 1e9)
}

fn bytes(n: u64) -> String {
    let units = ["KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", units[unit])
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn module_name(function: &Function) -> &str {
    function
        .module
        .as_deref()
        .map(basename)
        .unwrap_or_else(|| function.origin.as_str())
}

/// Last two path segments for filesystem paths, keeping runtime builtin
/// specifiers like `node:internal/timers` intact.
fn short_file(path: &str) -> &str {
    if path.starts_with("node:") || path.starts_with("bun:") {
        return path;
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return path;
    }
    let mut slashes = trimmed.rmatch_indices('/');
    let _ = slashes.next();
    match slashes.next() {
        Some((at, _)) => &trimmed[at + 1..],
        None => trimmed.strip_prefix('/').unwrap_or(trimmed),
    }
}

fn function_location(function: &Function) -> String {
    let module = module_name(function);
    if matches!(function.origin, Origin::Interpreted | Origin::Jit)
        && let Some(file) = function.file.as_deref().filter(|f| !f.is_empty())
    {
        return format!("{} {module}", short_file(file));
    }
    module.to_owned()
}
