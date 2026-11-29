//! What a recording saw threads do: CPU samples, page-fault samples, time
//! off CPU and syscalls.

use serde::Serialize;

use super::table::{Column, Rows, Table};
use super::{Recording, Result, check_id};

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
