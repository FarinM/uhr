mod common;

use uhr_core::filter::{self, Filter};
use uhr_core::overview::{
    Error, Memory, MemoryRow, MemoryUsage, OffCPUTime, Overview, ThreadRow, Window, run,
};
use uhr_core::recording::*;

use common::{coverage, frame, name, sample, stacks};

fn thread(tid: u32, start_ns: Option<u64>, end_ns: Option<u64>) -> Thread {
    Thread {
        pid: 1,
        tid,
        parent_pid: start_ns.map(|_| 1),
        parent_tid: start_ns.map(|_| 1),
        start_ns,
        end_ns,
        main: tid == 1,
    }
}

fn stream(kernel: bool) -> Stream {
    let kernel_signals = [Signal::KernelCPUSamples, Signal::KernelStacks];
    let mut signals = vec![Signal::UserCPUSamples, Signal::UserStacks];
    let mut missing_signals = Vec::new();
    if kernel {
        signals.extend(kernel_signals);
    } else {
        missing_signals.extend(kernel_signals.map(|signal| MissingSignal {
            signal,
            reason: "excluded".into(),
        }));
    }
    Stream {
        id: "perf".into(),
        collector: Collector::Perf {
            version: "6.8".into(),
            sampling: Some(Sampling {
                event: "cpu-clock".into(),
                frequency_hz: 1000,
                requested_frequency_hz: 1000,
            }),
            page_faults: None,
            context_switches: false,
        },
        signals,
        missing_signals,
        coverage: coverage(StackCoverage {
            samples: 7,
            ..stacks()
        }),
    }
}

/// From 1000 to 11000: main thread 1, worker 2 renamed from "app" right
/// after it started, thread id 3 used twice, and thread 7 of process 7 that
/// only appears in a sample.
fn recording() -> Recording {
    let manifest = Manifest {
        start_ns: Some(1_000),
        end_ns: Some(11_000),
        streams: vec![stream(true)],
        ..Manifest::new(
            Platform {
                os: "linux".into(),
                arch: "x86_64".into(),
            },
            Target {
                command: vec!["app".into(), "--fast".into()],
                launched: true,
                runtime_support: Some(Vec::new()),
                exit: Some(Exit::Code(0)),
            },
            KernelSymbols::Saved,
        )
    };
    Recording {
        threads: vec![
            thread(1, None, Some(11_000)),
            thread(2, Some(2_000), Some(6_000)),
            thread(3, Some(3_000), Some(4_000)),
            thread(3, Some(8_000), None),
        ],
        thread_names: vec![
            name(1, None, "app"),
            name(2, Some(2_000), "app"),
            name(2, Some(2_100), "worker"),
            name(3, Some(3_000), "app"),
            name(3, Some(8_000), "app"),
        ],
        frames: vec![frame(Origin::Unresolved, 0x10)],
        stacks: vec![vec![0]],
        samples: vec![
            sample(1, 1, 1_500, Mode::User, 100),
            sample(1, 2, 3_000, Mode::User, 1_000),
            sample(1, 2, 4_000, Mode::Kernel, 1_000),
            sample(1, 2, 5_000, Mode::User, 1_000),
            sample(1, 3, 3_500, Mode::User, 500),
            sample(1, 3, 9_000, Mode::User, 2_000),
            sample(7, 7, 10_000, Mode::Unknown, 100),
        ],
        ..Recording::new(manifest)
    }
}

/// Adds context switches: main thread 1 blocked from 2000 to 10000, worker
/// 2 preempted from 3500 to 3900 and blocked from 4200 to 4800, and the
/// second thread 3 blocked from 8500 to 8800.
fn with_off_cpu(mut recording: Recording) -> Recording {
    let stream = &mut recording.manifest.streams[0];
    stream
        .signals
        .extend([Signal::OffCPUTime, Signal::OffCPUStacks]);
    let interval = |tid, start_ns, end_ns, state, stack| OffCPUInterval {
        start_ns,
        end_ns,
        pid: 1,
        tid,
        state,
        stack,
        wakeup: None,
    };
    recording.off_cpu = vec![
        interval(1, 2_000, 10_000, ThreadState::Blocked, Some(0)),
        interval(2, 3_500, 3_900, ThreadState::Runnable, None),
        interval(2, 4_200, 4_800, ThreadState::Blocked, Some(0)),
        interval(3, 8_500, 8_800, ThreadState::Blocked, Some(0)),
    ];
    recording
}

/// Adds wakeups to `with_off_cpu`'s: the main thread 1 woken at 9000 by
/// the worker 2, and the second thread 3 at 8600 by an interrupt. The
/// worker's wakeup was not recorded.
fn with_wakeups(recording: Recording) -> Recording {
    let mut recording = with_off_cpu(recording);
    recording.manifest.streams[0].signals.push(Signal::Wakeups);
    let wakeup = |time_ns, waker| {
        Some(Wakeup {
            time_ns,
            waker,
            stack: None,
        })
    };
    let worker = Waker::Thread {
        pid: 1,
        tid: 2,
        name: "worker".into(),
    };
    recording.off_cpu[0].wakeup = wakeup(9_000, worker);
    recording.off_cpu[3].wakeup = wakeup(8_600, Waker::Interrupt);
    recording
}

fn off_cpu(intervals: u64, runnable_ns: u64, blocked_ns: u64) -> Option<OffCPUTime> {
    Some(OffCPUTime {
        intervals,
        runnable_ns,
        wakeup_latency_ns: None,
        blocked_ns,
        unknown_state_ns: 0,
    })
}

/// As `off_cpu`, with `woken_ns` of the runnable time after wakeups.
fn woken(intervals: u64, runnable_ns: u64, woken_ns: u64, blocked_ns: u64) -> Option<OffCPUTime> {
    Some(OffCPUTime {
        wakeup_latency_ns: Some(woken_ns),
        ..off_cpu(intervals, runnable_ns, blocked_ns).unwrap()
    })
}

fn overview(recording: &Recording, filter: Filter) -> Overview {
    run(recording, None, &filter, 10).unwrap()
}

fn find(overview: &Overview, tid: u32, start_ns: Option<u64>) -> &ThreadRow {
    overview
        .threads
        .iter()
        .find(|t| t.tid == tid && t.start_ns == start_ns)
        .unwrap_or_else(|| panic!("no thread {tid} started at {start_ns:?}"))
}

#[test]
fn breaks_cpu_time_down_by_mode() {
    let result = overview(&recording(), Filter::default());
    assert_eq!(result.command, ["app", "--fast"]);
    assert_eq!(result.exit, Some(Exit::Code(0)));
    assert_eq!(result.recording_start_ns, Some(1_000));
    assert_eq!(result.recording_duration_ns, 10_000);
    assert_eq!(
        result.window,
        Window {
            start_ns: 0,
            end_ns: 10_000
        }
    );
    let cpu = &result.cpu;
    assert_eq!(cpu.samples, 7);
    assert_eq!(cpu.cpu_ns, 5_700);
    assert_eq!(cpu.user_cpu_ns, 4_600);
    assert_eq!(cpu.kernel_cpu_ns, Some(1_000));
    assert_eq!(cpu.unknown_mode_cpu_ns, 100);
    assert_eq!(result.cpu_utilization, Some(0.57));
}

#[test]
fn compares_each_thread_lifetime_with_its_cpu_time() {
    let result = overview(&recording(), Filter::default());
    let order: Vec<_> = result.threads.iter().map(|t| (t.pid, t.tid)).collect();
    assert_eq!(order, [(1, 2), (1, 3), (1, 3), (1, 1), (7, 7)]);
    let rows: u64 = result.threads.iter().map(|t| t.cpu.cpu_ns).sum();
    assert_eq!(rows, result.cpu.cpu_ns);

    let worker = find(&result, 2, Some(1_000));
    assert_eq!(worker.names, ["app", "worker"]);
    assert_eq!(worker.end_ns, Some(5_000));
    assert_eq!(worker.alive_ns, 4_000);
    assert_eq!(
        (worker.cpu.user_cpu_ns, worker.cpu.kernel_cpu_ns),
        (2_000, Some(1_000))
    );
    assert_eq!(worker.on_cpu_share, Some(0.75));

    let main = find(&result, 1, None);
    assert_eq!(main.alive_ns, 10_000);
    assert_eq!(main.on_cpu_share, Some(0.01));
}

#[test]
fn gives_each_lifetime_of_a_reused_thread_id_its_own_samples() {
    let result = overview(&recording(), Filter::default());
    let first = find(&result, 3, Some(2_000));
    assert_eq!((first.cpu.cpu_ns, first.alive_ns), (500, 1_000));
    let second = find(&result, 3, Some(7_000));
    assert_eq!(second.end_ns, None);
    assert_eq!((second.cpu.cpu_ns, second.alive_ns), (2_000, 3_000));
}

#[test]
fn keeps_samples_of_threads_missing_from_the_thread_table() {
    let result = overview(&recording(), Filter::default());
    let unknown = find(&result, 7, None);
    assert!(unknown.names.is_empty());
    assert_eq!(unknown.cpu.unknown_mode_cpu_ns, 100);
    assert_eq!(unknown.alive_ns, 10_000);
}

#[test]
fn rolls_threads_up_into_processes() {
    let result = overview(&recording(), Filter::default());
    let pids: Vec<_> = result.processes.iter().map(|p| p.pid).collect();
    assert_eq!(pids, [1, 7]);
    let app = &result.processes[0];
    assert_eq!(app.name.as_deref(), Some("app"));
    assert_eq!(app.threads, 4);
    assert_eq!(app.cpu.cpu_ns, 5_600);
    assert_eq!(app.alive_ns, 10_000);
    assert_eq!(app.cpu_utilization, Some(0.56));
    assert_eq!(result.processes[1].name, None);
}

#[test]
fn a_time_range_narrows_the_window_and_lifetimes() {
    let filter = Filter {
        from_ns: Some(4_500),
        to_ns: Some(9_500),
        ..Filter::default()
    };
    let result = overview(&recording(), filter);
    assert_eq!(
        result.window,
        Window {
            start_ns: 4_500,
            end_ns: 9_500
        }
    );
    assert_eq!(result.cpu.cpu_ns, 2_100);
    assert_eq!(result.cpu_utilization, Some(0.42));
    assert_eq!(result.threads.len(), 4, "the first thread 3 ended before");
    assert_eq!(find(&result, 2, Some(1_000)).alive_ns, 500);
    assert_eq!(find(&result, 3, Some(7_000)).alive_ns, 2_500);
    assert_eq!(find(&result, 1, None).alive_ns, 5_000);
}

#[test]
fn tells_the_window_as_times_of_day() {
    let mut recording = recording();
    let noon = uhr_core::wall_clock::parse("2026-11-06T12:00:00Z").unwrap();
    let reading = |time_ns: u64| ClockReading {
        time_ns,
        realtime_ns: noon - 1_000 + time_ns as i64,
    };
    recording.manifest.wall_clock = Some(WallClock {
        start: reading(0),
        end: reading(12_000),
    });
    let filter = Filter {
        from_ns: Some(4_500),
        to_ns: Some(9_500),
        ..Filter::default()
    };
    let result = overview(&recording, filter);
    let times = result.times_of_day.unwrap();
    assert_eq!(times.recording_start, "2026-11-06T12:00:00.000000Z");
    assert_eq!(times.window_start, "2026-11-06T12:00:00.000004Z");
    assert_eq!(times.window_end, "2026-11-06T12:00:00.000009Z");
    assert_eq!(result.times_of_day_unknown, None);
}

#[test]
fn says_why_it_knows_no_times_of_day() {
    let result = overview(&recording(), Filter::default());
    assert_eq!(result.times_of_day, None);
    let unknown = result.times_of_day_unknown.unwrap();
    assert!(
        unknown.contains("before it read the system clock"),
        "{unknown}"
    );
}

#[test]
fn a_time_range_past_the_end_leaves_an_empty_window() {
    let filter = Filter {
        from_ns: Some(20_000),
        ..Filter::default()
    };
    let result = overview(&recording(), filter);
    assert_eq!(
        result.window,
        Window {
            start_ns: 10_000,
            end_ns: 10_000
        }
    );
    assert_eq!(result.cpu.cpu_ns, 0);
    assert_eq!(result.cpu_utilization, None);
    assert!(result.threads.is_empty());
    assert!(result.processes.is_empty());
}

#[test]
fn a_thread_filter_keeps_the_process_name() {
    let filter = Filter {
        thread_names: vec!["worker".into()],
        ..Filter::default()
    };
    let result = overview(&recording(), filter);
    assert_eq!(result.threads.len(), 1);
    assert_eq!(result.threads[0].tid, 2);
    assert_eq!(result.cpu.cpu_ns, 3_000);
    assert_eq!(result.processes.len(), 1);
    let process = &result.processes[0];
    assert_eq!(process.name.as_deref(), Some("app"));
    assert_eq!(process.threads, 4, "the process, not the filtered rows");
    assert_eq!(process.alive_ns, 10_000);
    assert_eq!(process.cpu.cpu_ns, 3_000);
}

#[test]
fn a_reused_pid_is_two_processes() {
    let mut recording = recording();
    let thread = |tid, start_ns, end_ns| Thread {
        pid: 9,
        tid,
        parent_pid: Some(1),
        parent_tid: Some(1),
        start_ns: Some(start_ns),
        end_ns: Some(end_ns),
        main: tid == 9,
    };
    recording.threads.extend([
        thread(9, 2_000, 4_000),
        thread(10, 2_500, 3_500),
        thread(9, 8_000, 10_000),
    ]);
    recording.thread_names.extend([
        ThreadName {
            pid: 9,
            tid: 9,
            time_ns: Some(2_000),
            name: "first".into(),
        },
        ThreadName {
            pid: 9,
            tid: 10,
            time_ns: Some(2_500),
            name: "first".into(),
        },
        ThreadName {
            pid: 9,
            tid: 9,
            time_ns: Some(8_000),
            name: "second".into(),
        },
    ]);
    recording.samples.extend([
        sample(9, 9, 3_000, Mode::User, 100),
        sample(9, 10, 3_000, Mode::User, 100),
        sample(9, 9, 9_000, Mode::User, 300),
    ]);

    let result = overview(&recording, Filter::default());
    let mut nines: Vec<_> = result.processes.iter().filter(|p| p.pid == 9).collect();
    nines.sort_by_key(|p| p.start_ns);
    let summary: Vec<_> = nines
        .iter()
        .map(|p| {
            (
                p.name.as_deref(),
                p.start_ns,
                p.end_ns,
                p.threads,
                p.alive_ns,
                p.cpu.cpu_ns,
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (Some("first"), Some(1_000), Some(3_000), 2, 2_000, 200),
            (Some("second"), Some(7_000), Some(9_000), 1, 2_000, 300),
        ]
    );
}

fn listed(result: &Overview) -> Vec<(u32, Option<u64>)> {
    let mut threads: Vec<_> = result.threads.iter().map(|t| (t.tid, t.start_ns)).collect();
    threads.sort();
    threads
}

#[test]
fn the_end_of_a_time_range_is_exclusive() {
    let recording = recording();
    let until = |to_ns| {
        let filter = Filter {
            to_ns: Some(to_ns),
            ..Filter::default()
        };
        listed(&overview(&recording, filter))
    };
    // Worker 2 starts at offset 1000.
    assert!(!until(1_000).contains(&(2, Some(1_000))));
    assert!(until(1_001).contains(&(2, Some(1_000))));

    // It is renamed to worker at offset 1100.
    let worker_until = |to_ns| {
        let filter = Filter {
            to_ns: Some(to_ns),
            thread_names: vec!["worker".into()],
            ..Filter::default()
        };
        overview(&recording, filter)
    };
    assert!(worker_until(1_100).threads.is_empty());
    assert_eq!(worker_until(1_101).threads.len(), 1);
}

#[test]
fn a_thread_counts_at_the_moment_it_exits() {
    let recording = recording();
    let from = |from_ns| {
        let filter = Filter {
            from_ns: Some(from_ns),
            ..Filter::default()
        };
        overview(&recording, filter)
    };
    // Worker 2 exits at offset 5000.
    let at_exit = from(5_000);
    let worker = find(&at_exit, 2, Some(1_000));
    assert_eq!(worker.alive_ns, 0);
    assert!(!listed(&from(5_001)).contains(&(2, Some(1_000))));
}

#[test]
fn without_a_time_range_the_window_keeps_the_end_of_the_capture() {
    let mut recording = recording();
    recording.threads.push(thread(4, Some(11_000), None));
    let all = overview(&recording, Filter::default());
    assert_eq!(find(&all, 4, Some(10_000)).alive_ns, 0);
    let filter = Filter {
        to_ns: Some(10_000),
        ..Filter::default()
    };
    assert!(!listed(&overview(&recording, filter)).contains(&(4, Some(10_000))));
}

#[test]
fn an_empty_window_lists_no_threads() {
    let empty = Filter {
        from_ns: Some(3_000),
        to_ns: Some(3_000),
        ..Filter::default()
    };
    let result = overview(&recording(), empty);
    assert!(result.threads.is_empty());
    assert!(result.processes.is_empty());
}

#[test]
fn a_thread_without_samples_is_still_listed() {
    let filter = Filter {
        tids: vec![1],
        modes: vec![Mode::Kernel],
        ..Filter::default()
    };
    let result = overview(&recording(), filter);
    assert_eq!(result.threads.len(), 1);
    assert_eq!(result.threads[0].cpu.cpu_ns, 0);
    assert_eq!(result.threads[0].on_cpu_share, Some(0.0));
}

#[test]
fn kernel_time_is_unknown_when_the_kernel_was_not_sampled() {
    let mut recording = recording();
    recording.manifest.streams = vec![stream(false)];
    recording.samples.retain(|s| s.mode != Mode::Kernel);
    let result = overview(&recording, Filter::default());
    assert_eq!(result.cpu.kernel_cpu_ns, None);
    assert!(result.threads.iter().all(|t| t.cpu.kernel_cpu_ns.is_none()));
    assert!(
        result
            .coverage
            .unknown
            .iter()
            .any(|u| u.starts_with("CPU time in the kernel")),
        "{:?}",
        result.coverage.unknown
    );
}

#[test]
fn splits_off_cpu_time_into_runnable_and_blocked() {
    let result = overview(&with_off_cpu(recording()), Filter::default());
    assert_eq!(result.off_cpu, off_cpu(4, 400, 8_900));
    let worker = find(&result, 2, Some(1_000));
    assert_eq!(worker.off_cpu, off_cpu(2, 400, 600));
    assert_eq!(
        (worker.runnable_share, worker.blocked_share),
        (Some(0.1), Some(0.15))
    );
    assert_eq!(find(&result, 1, None).blocked_share, Some(0.8));
    assert_eq!(find(&result, 3, Some(2_000)).off_cpu, off_cpu(0, 0, 0));
    assert_eq!(find(&result, 3, Some(7_000)).off_cpu, off_cpu(1, 0, 300));
    assert_eq!(result.processes[0].off_cpu, off_cpu(4, 400, 8_900));
    assert_eq!(result.processes[1].off_cpu, off_cpu(0, 0, 0));
    assert!(
        !result
            .coverage
            .unknown
            .iter()
            .any(|u| u.starts_with("why threads were off CPU")),
        "{:?}",
        result.coverage.unknown
    );
}

#[test]
fn cuts_off_cpu_time_to_the_time_range() {
    let filter = Filter {
        from_ns: Some(4_500),
        to_ns: Some(9_500),
        ..Filter::default()
    };
    let result = overview(&with_off_cpu(recording()), filter);
    assert_eq!(result.off_cpu, off_cpu(2, 0, 4_800));
    assert_eq!(find(&result, 1, None).blocked_share, Some(0.9));
}

#[test]
fn a_blocked_thread_once_woken_waits_for_a_cpu() {
    let recording = with_wakeups(recording());
    let result = overview(&recording, Filter::default());
    assert_eq!(result.off_cpu, woken(4, 1_600, 1_200, 7_700));
    let main = find(&result, 1, None);
    assert_eq!(main.off_cpu, woken(1, 1_000, 1_000, 7_000));
    assert_eq!(
        (main.runnable_share, main.blocked_share),
        (Some(0.1), Some(0.7))
    );
    assert_eq!(find(&result, 2, Some(1_000)).off_cpu, woken(2, 400, 0, 600));

    let range = |from_ns, to_ns| Filter {
        from_ns: Some(from_ns),
        to_ns: Some(to_ns),
        ..Filter::default()
    };
    let result = overview(&recording, range(4_500, 8_500));
    assert_eq!(result.off_cpu, woken(2, 700, 700, 3_600));
    // It ends before the main thread was woken.
    let result = overview(&recording, range(4_500, 7_000));
    assert_eq!(result.off_cpu, woken(1, 0, 0, 2_500));
}

#[test]
fn matches_off_cpu_time_by_thread() {
    let recording = with_off_cpu(recording());
    let worker = Filter {
        thread_names: vec!["worker".into()],
        ..Filter::default()
    };
    assert_eq!(overview(&recording, worker).off_cpu, off_cpu(2, 400, 600));
    let main = Filter {
        tids: vec![1],
        ..Filter::default()
    };
    assert_eq!(overview(&recording, main).off_cpu, off_cpu(1, 0, 8_000));
}

#[test]
fn off_cpu_time_takes_the_name_its_thread_went_off_cpu_with() {
    let mut recording = with_off_cpu(recording());
    recording.thread_names.push(name(1, Some(5_000), "renamed"));
    let renamed = Filter {
        thread_names: vec!["renamed".into()],
        ..Filter::default()
    };
    assert_eq!(
        overview(&recording, renamed.clone()).off_cpu,
        off_cpu(0, 0, 0)
    );
    let later = Filter {
        from_ns: Some(5_000),
        ..renamed
    };
    assert_eq!(overview(&recording, later).off_cpu, off_cpu(0, 0, 0));
}

#[test]
fn off_cpu_time_has_no_mode() {
    let filter = Filter {
        modes: vec![Mode::Kernel],
        ..Filter::default()
    };
    let result = overview(&with_off_cpu(recording()), filter);
    assert_eq!(result.off_cpu, off_cpu(0, 0, 0));
}

#[test]
fn off_cpu_time_is_unknown_without_context_switches() {
    let result = overview(&recording(), Filter::default());
    assert_eq!(result.off_cpu, None);
    assert!(
        result
            .threads
            .iter()
            .all(|t| t.off_cpu.is_none() && t.blocked_share.is_none())
    );
    assert!(
        result
            .coverage
            .unknown
            .iter()
            .any(|u| u.starts_with("why threads were off CPU")),
        "{:?}",
        result.coverage.unknown
    );
}

#[test]
fn reports_cut_rows() {
    let result = run(&recording(), None, &Filter::default(), 2).unwrap();
    assert_eq!(result.threads.len(), 2);
    assert_eq!(result.threads_omitted, 3);
    assert_eq!(result.processes.len(), 2);
    assert_eq!(result.processes_omitted, 0);
}

/// Adds memory read by procfs: process 1 growing to its most at 3000, then
/// shrinking; process 7 small; and pid 9 used by two processes, one before
/// 5000 and one after.
fn with_memory(mut recording: Recording) -> Recording {
    recording.manifest.streams.push(Stream {
        id: "procfs".into(),
        collector: Collector::Procfs { interval_ns: 1_000 },
        signals: vec![Signal::ResidentMemory],
        missing_signals: Vec::new(),
        coverage: StreamCoverage {
            lost_events: 0,
            stacks: None,
            overhead_ns: Some(10),
            known_biases: Vec::new(),
        },
    });
    for (start_ns, end_ns) in [(Some(2_000), Some(4_000)), (Some(6_000), None)] {
        recording.threads.push(Thread {
            pid: 9,
            tid: 9,
            parent_pid: Some(1),
            parent_tid: Some(1),
            start_ns,
            end_ns,
            main: true,
        });
    }
    let reading = |time_ns, pid, rss_anon_bytes, peak_rss_bytes| MemoryReading {
        time_ns,
        pid,
        rss_anon_bytes,
        rss_file_bytes: 10,
        rss_shmem_bytes: 1,
        swap_bytes: 0,
        peak_rss_bytes,
        footprint_bytes: None,
    };
    recording.memory = vec![
        reading(1_000, 1, 100, 111),
        reading(3_000, 9, 20, 31),
        reading(3_000, 1, 400, 411),
        reading(6_000, 1, 300, 450),
        reading(7_000, 9, 30, 41),
        reading(10_000, 1, 250, 450),
        reading(10_000, 7, 50, 61),
    ];
    recording
}

fn memory_of(memory: &Memory, pid: u32) -> Vec<&MemoryRow> {
    memory.processes.iter().filter(|p| p.pid == pid).collect()
}

#[test]
fn reads_each_process_memory_at_its_first_last_and_largest_reading() {
    let result = overview(&with_memory(recording()), Filter::default());
    let memory = result.memory.unwrap();
    assert_eq!(memory.interval_ns, 1_000);
    let order: Vec<u32> = memory.processes.iter().map(|p| p.pid).collect();
    assert_eq!(order, [1, 7, 9, 9]);
    let app = memory_of(&memory, 1)[0];
    assert_eq!(app.name.as_deref(), Some("app"));
    assert_eq!(app.readings, 4);
    assert_eq!((app.first.time_ns, app.first.rss_bytes), (0, 111));
    assert_eq!((app.max.time_ns, app.max.rss_bytes), (2_000, 411));
    assert_eq!(
        app.last,
        MemoryUsage {
            time_ns: 9_000,
            rss_bytes: 261,
            rss_anon_bytes: 250,
            rss_file_bytes: 10,
            rss_shmem_bytes: 1,
            swap_bytes: 0,
            peak_rss_bytes: 450,
            footprint_bytes: None,
        }
    );
    assert!(
        result
            .coverage
            .unknown
            .iter()
            .any(|u| u.starts_with("which code uses the memory")),
        "{:?}",
        result.coverage.unknown
    );
}

#[test]
fn gives_each_process_with_a_reused_pid_its_own_memory() {
    let memory = overview(&with_memory(recording()), Filter::default())
        .memory
        .unwrap();
    let reused: Vec<(u64, u64)> = memory_of(&memory, 9)
        .iter()
        .map(|p| (p.readings, p.last.rss_anon_bytes))
        .collect();
    assert_eq!(reused, [(1, 30), (1, 20)]);
}

#[test]
fn keeps_the_memory_readings_of_the_processes_and_time_range() {
    let filter = Filter {
        pids: vec![1],
        from_ns: Some(2_000),
        to_ns: Some(9_000),
        ..Filter::default()
    };
    let memory = overview(&with_memory(recording()), filter).memory.unwrap();
    assert_eq!(memory.processes.len(), 1);
    let app = &memory.processes[0];
    assert_eq!(app.readings, 2);
    assert_eq!((app.first.time_ns, app.last.time_ns), (2_000, 5_000));
}

#[test]
fn cuts_memory_rows_at_top() {
    let result = run(&with_memory(recording()), None, &Filter::default(), 2).unwrap();
    let memory = result.memory.unwrap();
    assert_eq!(memory.processes.len(), 2);
    assert_eq!(memory.processes_omitted, 2);
}

#[test]
fn leaves_memory_out_for_a_filter_by_thread() {
    let filter = Filter {
        tids: vec![2],
        ..Filter::default()
    };
    let result = overview(&with_memory(recording()), filter);
    assert!(result.memory.is_none());
    assert!(
        result
            .coverage
            .unknown
            .iter()
            .any(|u| u.contains("read per process")),
        "{:?}",
        result.coverage.unknown
    );
}

#[test]
fn says_when_memory_was_not_read() {
    let result = overview(&recording(), Filter::default());
    assert!(result.memory.is_none());
    assert!(
        result
            .coverage
            .unknown
            .contains(&"memory use: it was not read".to_owned()),
        "{:?}",
        result.coverage.unknown
    );
}

/// Adds readings of process 1's memory by kind of region and name, at 2000
/// and 9000.
fn with_region_memory(mut recording: Recording) -> Recording {
    let reading = |time_ns, kind, name: Option<&str>, rss_bytes| RegionMemory {
        time_ns,
        pid: 1,
        kind,
        name: name.map(str::to_owned),
        rss_bytes,
        swap_bytes: 0,
    };
    recording.region_memory = vec![
        reading(2_000, RegionKind::Heap, None, 50),
        reading(2_000, RegionKind::Code, None, 20),
        reading(9_000, RegionKind::Anonymous, None, 80),
        reading(9_000, RegionKind::Anonymous, Some("[anon:zend_alloc]"), 90),
        reading(9_000, RegionKind::Heap, None, 150),
    ];
    recording
}

#[test]
fn gives_the_last_reading_of_memory_by_kind_of_region_and_name() {
    let recording = with_region_memory(with_memory(recording()));
    let memory = overview(&recording, Filter::default()).memory.unwrap();
    let regions = memory_of(&memory, 1)[0].regions.clone().unwrap();
    assert_eq!(regions.time_ns, 8_000);
    let kinds: Vec<(RegionKind, Option<&str>, u64)> = regions
        .kinds
        .iter()
        .map(|k| (k.kind, k.name.as_deref(), k.rss_bytes))
        .collect();
    assert_eq!(
        kinds,
        [
            (RegionKind::Heap, None, 150),
            (RegionKind::Anonymous, Some("[anon:zend_alloc]"), 90),
            (RegionKind::Anonymous, None, 80)
        ]
    );
    assert!(memory_of(&memory, 7)[0].regions.is_none());

    let filter = Filter {
        to_ns: Some(5_000),
        ..Filter::default()
    };
    let memory = overview(&recording, filter).memory.unwrap();
    let regions = memory_of(&memory, 1)[0].regions.clone().unwrap();
    assert_eq!(regions.time_ns, 1_000);
}

#[test]
fn takes_no_filter_by_region() {
    let filter = Filter {
        regions: vec![RegionKind::Heap],
        ..Filter::default()
    };
    match run(&with_memory(recording()), None, &filter, 10) {
        Err(Error::Filter(filter::Error::RegionsOfPageFaults)) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn does_not_leak_names_from_an_earlier_thread_lifetime_into_the_window() {
    let mut rec = recording();
    rec.threads.push(Thread {
        pid: 1,
        tid: 50,
        parent_pid: Some(1),
        parent_tid: Some(1),
        start_ns: Some(1_000),
        end_ns: Some(3_000),
        main: false,
    });
    rec.threads.push(Thread {
        pid: 1,
        tid: 50,
        parent_pid: Some(1),
        parent_tid: Some(1),
        start_ns: Some(5_000),
        end_ns: Some(9_000),
        main: false,
    });
    rec.thread_names.push(ThreadName {
        pid: 1,
        tid: 50,
        time_ns: Some(1_500),
        name: "old-worker".into(),
    });
    let filter = Filter {
        from_ns: Some(5_000),
        to_ns: Some(8_000),
        ..Filter::default()
    };
    let result = overview(&rec, filter);
    let reused = result.threads.iter().find(|t| t.tid == 50).unwrap();
    assert!(reused.names.is_empty(), "{:?}", reused.names);
}

#[test]
fn does_not_attach_an_earlier_untracked_thread_to_a_later_reused_pid() {
    let mut rec = recording();
    // PID 42 has only a late main thread starting at 6_000, while an earlier
    // sample on PID 42 / TID 43 has no thread row (synthetic start_ns = None).
    rec.threads.push(Thread {
        pid: 42,
        tid: 42,
        parent_pid: Some(1),
        parent_tid: Some(1),
        start_ns: Some(6_000),
        end_ns: Some(9_000),
        main: true,
    });
    rec.thread_names.push(ThreadName {
        pid: 42,
        tid: 42,
        time_ns: Some(6_000),
        name: "later".into(),
    });
    rec.samples.push(Sample {
        time_ns: 2_000,
        pid: 42,
        tid: 43,
        cpu: Some(0),
        mode: Mode::User,
        stack: None,
        cpu_ns: 500,
    });
    let result = overview(&rec, Filter::default());
    let pid42: Vec<_> = result.processes.iter().filter(|p| p.pid == 42).collect();
    assert_eq!(pid42.len(), 2);
}
