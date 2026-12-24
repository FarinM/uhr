mod common;

use uhr_core::call_paths;
use uhr_core::filter::{self, Filter};
use uhr_core::functions;
use uhr_core::metric::{self, Metric, Unit};
use uhr_core::query::{
    Error, FunctionRow, GroupBy, Latency, ModuleRow, Query, QueryResult, RegionRow, Rows, Sort,
    SyscallRow, WakerRow, WokenBy, run,
};
use uhr_core::recording::*;
use uhr_core::symbols::{FrameName, InlineFrame, Source, SourceStatus, Symbols};
use uhr_core::text;

use common::{coverage, manifest, stacks};

fn frame(address: u64, mapping: Option<u32>) -> Frame {
    Frame {
        origin: if mapping.is_some() {
            Origin::Binary
        } else {
            Origin::Kernel
        },
        address,
        mapping,
        file_offset: mapping.map(|_| address),
        return_address: false,
        interpreted: None,
    }
}

fn sample(stack: u32, cpu_ns: u64) -> Sample {
    Sample {
        time_ns: 1,
        pid: 1,
        tid: 1,
        cpu: None,
        mode: Mode::User,
        stack: Some(stack),
        cpu_ns,
    }
}

/// Frames: 0 = leaf, 1 = recurse, 2 = recurse (another address), 3 = main,
/// 4 = a placeholder in the binary, 5 = kernel.
fn recording() -> Recording {
    let manifest = manifest();
    Recording {
        mappings: vec![Mapping {
            pid: Some(1),
            start: 0,
            end: 0x1000,
            file_offset: 0,
            path: "/bin/app".into(),
            build_id: None,
            time_ns: None,
        }],
        frames: vec![
            frame(0x10, Some(0)),
            frame(0x20, Some(0)),
            frame(0x24, Some(0)),
            frame(0x30, Some(0)),
            frame(0x40, Some(0)),
            frame(0xffff_0000, None),
        ],
        stacks: vec![vec![0, 1, 2, 3], vec![4, 3], vec![5, 3]],
        samples: vec![sample(0, 6), sample(0, 2), sample(1, 1), sample(2, 1)],
        ..Recording::new(manifest)
    }
}

fn symbols() -> Symbols {
    let name = |n: &str| Some(FrameName::Symbol(n.to_owned()));
    Symbols {
        function_addresses: vec![
            Some(0x10),
            Some(0x20),
            Some(0x20),
            Some(0x30),
            Some(0x40),
            None,
        ],
        names: vec![
            name("leaf"),
            name("recurse"),
            name("recurse"),
            name("main"),
            Some(FrameName::Placeholder("fun_40".into())),
            None,
        ],
        inline: vec![Vec::new(); 6],
        sources: vec![Source {
            path: "[kernel]".into(),
            build_id: None,
            status: SourceStatus::Unsupported,
            detail: None,
        }],
    }
}

fn function_rows(result: &QueryResult) -> &[FunctionRow] {
    let Rows::Functions(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    rows
}

fn query(top: usize) -> Query {
    Query {
        group_by: GroupBy::Function,
        sort: Sort::Self_,
        root: None,
        modules: Vec::new(),
        files: Vec::new(),
        top,
        metric: Metric::OnCPU,
        filter: Filter::default(),
    }
}

#[test]
fn shares_self_and_total_time() {
    let result = run(&recording(), Some(&symbols()), &query(10)).unwrap();
    assert_eq!(result.value, 10);
    let row = |name: Option<&str>, origin: Origin| {
        function_rows(&result)
            .iter()
            .find(|r| r.function.name.as_deref() == name && r.function.origin == origin)
            .unwrap()
    };

    let leaf = row(Some("leaf"), Origin::Binary);
    assert_eq!(leaf.function.id.as_deref(), Some("/bin/app+0x10"));
    assert_eq!((leaf.self_, leaf.total), (8, 8));
    assert_eq!(leaf.self_share, 0.8);

    let recurse = row(Some("recurse"), Origin::Binary);
    assert_eq!(
        (recurse.self_, recurse.total),
        (0, 8),
        "recursion counts once"
    );

    let main = row(Some("main"), Origin::Binary);
    assert_eq!((main.self_, main.total), (0, 10));

    let placeholder = row(None, Origin::Binary);
    assert_eq!(placeholder.function.placeholder.as_deref(), Some("fun_40"));
    assert_eq!(placeholder.function.module.as_deref(), Some("/bin/app"));
    assert_eq!(placeholder.self_, 1);

    assert_eq!(
        function_rows(&result)[0].function.name.as_deref(),
        Some("leaf")
    );

    let kernel = row(None, Origin::Kernel);
    assert_eq!(
        kernel.function.id, None,
        "no function address to name it by"
    );
}

#[test]
fn reports_named_share_and_symbol_problems() {
    let result = run(&recording(), Some(&symbols()), &query(10)).unwrap();
    let coverage = &result.coverage;
    assert_eq!(coverage.named_share, Some(0.8));
    assert_eq!(coverage.unnamed_by_origin[&Origin::Binary], 0.1);
    assert_eq!(coverage.unnamed_by_origin[&Origin::Kernel], 0.1);
    assert!(coverage.symbols.symbolized);
    assert_eq!(coverage.symbols.symbol_problems.len(), 1);
}

#[test]
fn keeps_cpu_time_without_a_stack_in_no_row() {
    let mut recording = recording();
    recording.samples.push(Sample {
        stack: None,
        ..sample(0, 10)
    });
    let result = run(&recording, Some(&symbols()), &query(10)).unwrap();
    assert_eq!(result.value, 20);
    assert_eq!(result.coverage.no_stack_share, 0.5);
    let main = function_rows(&result)
        .iter()
        .find(|r| r.function.name.as_deref() == Some("main"))
        .unwrap();
    assert_eq!((main.total, main.total_share), (10, 0.5));
    let mut text = Vec::new();
    text::write_query(&mut text, &result).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("CPU time without a stack: 50.0%"), "{text}");
    // It is under no function.
    let result = run(&recording, Some(&symbols()), &under(&["main"])).unwrap();
    assert_eq!(result.value, 10);
}

#[test]
fn reports_cut_rows() {
    let result = run(&recording(), Some(&symbols()), &query(2)).unwrap();
    assert_eq!(function_rows(&result).len(), 2);
    assert_eq!(result.rows_omitted, 3);
}

#[test]
fn works_without_symbols() {
    let result = run(&recording(), None, &query(10)).unwrap();
    assert!(!result.coverage.symbols.symbolized);
    assert_eq!(result.coverage.named_share, Some(0.0));
    assert!(
        function_rows(&result)
            .iter()
            .all(|r| r.function.name.is_none())
    );
    assert!(
        function_rows(&result)
            .iter()
            .all(|r| r.function.id.is_none())
    );
}

#[test]
fn has_no_named_share_without_samples() {
    let mut recording = recording();
    recording.samples.clear();
    let result = run(&recording, Some(&symbols()), &query(10)).unwrap();
    assert!(function_rows(&result).is_empty());
    assert_eq!(result.coverage.named_share, None);
}

fn perf_stream() -> Stream {
    Stream {
        id: "perf".into(),
        collector: Collector::Perf {
            version: "6.8".into(),
            sampling: Some(Sampling {
                event: "cpu-clock".into(),
                frequency_hz: 999,
                requested_frequency_hz: 999,
            }),
            page_faults: None,
            context_switches: false,
        },
        signals: vec![Signal::UserCPUSamples],
        missing_signals: Vec::new(),
        coverage: coverage(StackCoverage {
            samples: 4,
            throttle_events: Some(3),
            ..stacks()
        }),
    }
}

#[test]
fn reports_throttling() {
    let mut recording = recording();
    recording.manifest.streams.push(perf_stream());
    let result = run(&recording, Some(&symbols()), &query(10)).unwrap();
    assert_eq!(result.coverage.recording.throttle_events, Some(3));

    // A stream that can't see them makes the total unknown.
    let mut unseen = perf_stream();
    unseen.id = "ebpf".into();
    unseen.coverage.stacks.as_mut().unwrap().throttle_events = None;
    recording.manifest.streams.push(unseen);
    let result = run(&recording, Some(&symbols()), &query(10)).unwrap();
    let coverage = &result.coverage.recording;
    assert_eq!(coverage.throttle_events, None);
    assert!(
        coverage
            .unknown
            .iter()
            .any(|u| u == "throttling of stream ebpf's sampling"),
        "{:?}",
        coverage.unknown
    );
}

#[test]
fn says_kernel_time_is_left_out_when_it_was_not_sampled() {
    let mut recording = recording();
    let mut stream = perf_stream();
    stream.missing_signals.push(MissingSignal {
        signal: Signal::KernelCPUSamples,
        reason: "excluded".into(),
    });
    recording.manifest.streams.push(stream);
    let result = run(&recording, Some(&symbols()), &query(10)).unwrap();
    assert!(
        result
            .coverage
            .recording
            .unknown
            .iter()
            .any(|u| u.starts_with("CPU time in the kernel")),
        "{:?}",
        result.coverage.recording.unknown
    );

    recording.manifest.streams = vec![perf_stream()];
    let result = run(&recording, Some(&symbols()), &query(10)).unwrap();
    assert!(
        !result
            .coverage
            .recording
            .unknown
            .iter()
            .any(|u| u.starts_with("CPU time in the kernel"))
    );
}

#[test]
fn separates_distinct_functions_with_the_same_name() {
    let mut recording = recording();
    recording.frames = vec![frame(0x10, Some(0)), frame(0x20, Some(0))];
    recording.stacks = vec![vec![0, 1], vec![1]];
    recording.samples = vec![sample(0, 6), sample(1, 4)];
    let symbols = Symbols {
        names: vec![Some(FrameName::Symbol("worker".into())); 2],
        function_addresses: vec![Some(0x10), Some(0x20)],
        inline: vec![Vec::new(); 2],
        sources: Vec::new(),
    };

    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(function_rows(&result).len(), 2);
    assert_eq!(
        function_rows(&result)[0].function.name.as_deref(),
        Some("worker")
    );
    assert_eq!(
        function_rows(&result)[1].function.name.as_deref(),
        Some("worker")
    );
    assert_eq!(
        function_rows(&result)[0].function.function_address,
        Some(0x10)
    );
    assert_eq!(
        function_rows(&result)[1].function.function_address,
        Some(0x20)
    );
    assert_eq!(
        (
            function_rows(&result)[0].self_,
            function_rows(&result)[0].total
        ),
        (6, 6)
    );
    assert_eq!(
        (
            function_rows(&result)[1].self_,
            function_rows(&result)[1].total
        ),
        (4, 10)
    );
}

#[test]
fn keeps_kernel_code_outside_mappings_apart() {
    const EGRESS: &str = "bpf_prog_6deef7357e7b4530_sd_fw_egress";
    const INGRESS: &str = "bpf_prog_ee0e253c78993a24_sd_fw_ingress";
    const TRAMPOLINE: &str = "bpf_trampoline_6442";
    let mut recording = recording();
    // The egress program twice, as when it is loaded again.
    let addresses = [0xc0009010, 0xc000b010, 0xc000a010, 0xc000c010, 0xc0020000];
    recording.frames = addresses.map(|a| frame(a, None)).to_vec();
    recording.stacks = (0..5).map(|frame| vec![frame]).collect();
    recording.samples = [1, 8, 2, 16, 4]
        .into_iter()
        .enumerate()
        .map(|(stack, cpu_ns)| sample(stack as u32, cpu_ns))
        .collect();
    let symbol = |start, name: &str| KernelSymbol {
        start,
        end: start + 0x800,
        name: name.into(),
        module: Some("bpf".into()),
    };
    recording.kernel_symbols = vec![
        symbol(0xc0009000, EGRESS),
        symbol(0xc000a000, INGRESS),
        symbol(0xc000b000, EGRESS),
        symbol(0xc000c000, TRAMPOLINE),
    ];
    let name = |n: &str| Some(FrameName::Symbol(n.into()));
    let symbols = Symbols {
        names: vec![
            name(EGRESS),
            name(EGRESS),
            name(INGRESS),
            name(TRAMPOLINE),
            None,
        ],
        function_addresses: vec![None; 5],
        inline: vec![Vec::new(); 5],
        sources: Vec::new(),
    };

    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    let rows: Vec<_> = function_rows(&result)
        .iter()
        .map(|r| {
            let f = &r.function;
            (
                f.name.as_deref(),
                f.id.as_deref(),
                f.module.as_deref(),
                r.self_,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (Some(TRAMPOLINE), None, Some("[bpf]"), 16),
            (
                Some(EGRESS),
                Some("bpf+6deef7357e7b4530_sd_fw_egress"),
                Some("[bpf]"),
                9
            ),
            (None, None, None, 4),
            (
                Some(INGRESS),
                Some("bpf+ee0e253c78993a24_sd_fw_ingress"),
                Some("[bpf]"),
                2
            ),
        ]
    );
    assert_eq!(result.coverage.named_share, Some(27.0 / 31.0));
    for wanted in [INGRESS, "bpf+ee0e253c78993a24_sd_fw_ingress"] {
        let under = run(&recording, Some(&symbols), &under(&[wanted])).unwrap();
        assert_eq!(under.value, 2, "{wanted}");
    }
}

/// 6 of 18 in uhr's own program, and 2 in another with other instructions.
fn with_own_programs() -> (Recording, Symbols) {
    const OWN: &str = "bpf_prog_8782325c7cb17f7f_sys_enter";
    const OTHER: &str = "bpf_prog_c8b47a902f1cc68b_sd_devices";
    let (mut recording, mut symbols) = (recording(), symbols());
    let mut perf = perf_stream();
    perf.signals.push(Signal::KernelStacks);
    recording.manifest.streams.push(perf);
    recording.manifest.streams.push(Stream {
        id: "ebpf".into(),
        collector: Collector::Ebpf {
            programs: vec!["8782325c7cb17f7f".into()],
            sampling: None,
            page_faults: None,
            call_interval_ns: None,
            skipped_syscalls: Vec::new(),
        },
        signals: vec![Signal::SyscallCalls],
        missing_signals: Vec::new(),
        coverage: StreamCoverage {
            lost_events: 0,
            stacks: None,
            overhead_ns: Some(6),
            known_biases: Vec::new(),
        },
    });
    let symbol = |start, name: &str| KernelSymbol {
        start,
        end: start + 0x800,
        name: name.into(),
        module: Some("bpf".into()),
    };
    recording.kernel_symbols = vec![symbol(0xc0001000, OWN), symbol(0xc0002000, OTHER)];
    for (address, name, cpu_ns) in [(0xc0001010, OWN, 6), (0xc0002010, OTHER, 2)] {
        recording.frames.push(frame(address, None));
        recording
            .stacks
            .push(vec![recording.frames.len() as u32 - 1, 5, 3]);
        recording
            .samples
            .push(sample(recording.stacks.len() as u32 - 1, cpu_ns));
        symbols.names.push(Some(FrameName::Symbol(name.into())));
        symbols.function_addresses.push(None);
        symbols.inline.push(Vec::new());
    }
    (recording, symbols)
}

#[test]
fn tells_the_time_in_uhrs_own_programs_apart() {
    let (mut recording, symbols) = with_own_programs();
    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(result.coverage.own_programs_share, Some(6.0 / 18.0));
    let overhead = &result.coverage.recording.overhead_ns;
    assert_eq!(overhead.get("ebpf"), Some(&6));
    assert!(
        result
            .coverage
            .recording
            .unknown
            .iter()
            .all(|u| u != "profiler overhead of stream ebpf"),
        "{:?}",
        result.coverage.recording.unknown
    );

    // The kernel's frames have to be named, and sampled, to find them.
    recording.manifest.kernel_symbols = KernelSymbols::Unavailable {
        reason: "hidden".into(),
    };
    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(result.coverage.own_programs_share, None);
    let (mut recording, symbols) = with_own_programs();
    recording.manifest.streams[0].signals.pop();
    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(result.coverage.own_programs_share, None);

    let (mut recording, symbols) = with_own_programs();
    recording.manifest.streams.pop();
    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(result.coverage.own_programs_share, None);
}

#[test]
fn gives_the_time_in_uhrs_own_programs_a_syscall_row() {
    let (recording, symbols) = with_own_programs();
    let query = Query {
        group_by: GroupBy::Syscall,
        ..query(10)
    };
    let result = run(&recording, Some(&symbols), &query).unwrap();
    let Rows::Syscalls(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    let rows: Vec<_> = rows
        .iter()
        .map(|r| (r.in_syscall, r.syscall.as_deref(), r.own_programs, r.value))
        .collect();
    assert_eq!(
        rows,
        [
            (Some(false), None, false, 9),
            (Some(true), None, true, 6),
            (None, None, false, 3),
        ]
    );
}

#[test]
fn merges_the_same_function_across_mappings_and_counts_recursion_once() {
    let mut recording = recording();
    recording.mappings[0].build_id = Some("abcd".into());
    let mut remapped = recording.mappings[0].clone();
    remapped.start = 0x2000;
    remapped.end = 0x3000;
    recording.mappings.push(remapped);
    recording.frames = vec![frame(0x10, Some(0)), frame(0x2010, Some(1))];
    recording.stacks = vec![vec![0, 1], vec![1]];
    recording.samples = vec![sample(0, 4), sample(1, 6)];
    let symbols = Symbols {
        names: vec![
            Some(FrameName::Symbol("worker".into())),
            Some(FrameName::Symbol("worker_alias".into())),
        ],
        function_addresses: vec![Some(0x10); 2],
        inline: vec![Vec::new(); 2],
        sources: Vec::new(),
    };

    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(function_rows(&result).len(), 1);
    let row = &function_rows(&result)[0];
    assert_eq!((row.self_, row.total), (10, 10));
    assert_eq!(row.function.function_address, Some(0x10));
    assert_eq!(row.function.build_id.as_deref(), Some("abcd"));
    assert_eq!(row.function.id.as_deref(), Some("abcd+0x10"));
    assert_eq!(result.coverage.named_share, Some(1.0));
}

#[test]
fn separates_builds_at_the_same_path_and_function_address() {
    let mut recording = recording();
    recording.mappings[0].build_id = Some("abcd".into());
    let mut rebuilt = recording.mappings[0].clone();
    rebuilt.build_id = Some("ef01".into());
    recording.mappings.push(rebuilt);
    recording.frames = vec![frame(0x10, Some(0)), frame(0x10, Some(1))];
    recording.stacks = vec![vec![0], vec![1]];
    recording.samples = vec![sample(0, 6), sample(1, 4)];
    let symbols = Symbols {
        names: vec![Some(FrameName::Placeholder("fun_10".into())); 2],
        function_addresses: vec![Some(0x10); 2],
        inline: vec![Vec::new(); 2],
        sources: Vec::new(),
    };

    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(function_rows(&result).len(), 2);
    assert_eq!(
        function_rows(&result)[0].function.build_id.as_deref(),
        Some("abcd")
    );
    assert_eq!(
        function_rows(&result)[1].function.build_id.as_deref(),
        Some("ef01")
    );
    assert_eq!(function_rows(&result)[0].self_, 6);
    assert_eq!(function_rows(&result)[1].self_, 4);
    assert!(
        function_rows(&result)
            .iter()
            .all(|row| row.function.function_address == Some(0x10))
    );
    assert_eq!(result.coverage.named_share, Some(0.0));
}

#[test]
fn combines_copies_of_one_binary_at_different_paths() {
    let mut recording = recording();
    recording.mappings[0].build_id = Some("abcd".into());
    let mut copy = recording.mappings[0].clone();
    copy.path = "/opt/app".into();
    copy.start = 0x2000;
    copy.end = 0x3000;
    recording.mappings.push(copy);
    recording.frames = vec![frame(0x10, Some(0)), frame(0x2010, Some(1))];
    recording.stacks = vec![vec![0], vec![1]];
    recording.samples = vec![sample(0, 4), sample(1, 6)];
    let symbols = Symbols {
        names: vec![Some(FrameName::Symbol("worker".into())); 2],
        function_addresses: vec![Some(0x10); 2],
        inline: vec![Vec::new(); 2],
        sources: Vec::new(),
    };

    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    assert_eq!(function_rows(&result).len(), 1, "one function, one id");
    let row = &function_rows(&result)[0];
    assert_eq!(row.function.id.as_deref(), Some("abcd+0x10"));
    assert_eq!(row.function.module.as_deref(), Some("/bin/app"));
    assert_eq!(row.self_, 10);
}

#[test]
fn the_entry_point_range_of_a_stripped_binary_has_no_id() {
    let mut recording = recording();
    recording.frames = vec![frame(0x10, Some(0)), frame(0x40, Some(0))];
    recording.stacks = vec![vec![0], vec![1]];
    recording.samples = vec![sample(0, 4), sample(1, 6)];
    let symbols = Symbols {
        names: vec![
            Some(FrameName::Placeholder("EntryPoint".into())),
            Some(FrameName::Placeholder("fun_40".into())),
        ],
        function_addresses: vec![Some(0x10), Some(0x40)],
        inline: vec![Vec::new(); 2],
        sources: Vec::new(),
    };

    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    let id = |placeholder: &str| {
        let row = function_rows(&result)
            .iter()
            .find(|r| r.function.placeholder.as_deref() == Some(placeholder))
            .unwrap();
        row.function.id.clone()
    };
    assert_eq!(id("EntryPoint"), None, "the range is not one function");
    assert_eq!(id("fun_40").as_deref(), Some("/bin/app+0x40"));
}

fn under(functions: &[&str]) -> Query {
    let mut query = query(10);
    query.filter.under = functions.iter().map(|f| f.to_string()).collect();
    query
}

#[test]
fn keeps_only_samples_under_a_function() {
    let cpu_ns = |functions: &[&str]| {
        run(&recording(), Some(&symbols()), &under(functions))
            .unwrap()
            .value
    };
    assert_eq!(cpu_ns(&["main"]), 10);
    assert_eq!(cpu_ns(&["recurse"]), 8);
    // By its id, as the placeholder has no name.
    assert_eq!(cpu_ns(&["leaf", "/bin/app+0x40"]), 9);

    let result = run(&recording(), Some(&symbols()), &under(&["recurse"])).unwrap();
    assert_eq!(
        function_rows(&result)[0].function.name.as_deref(),
        Some("leaf")
    );
    assert_eq!(function_rows(&result)[0].self_share, 1.0);
}

#[test]
fn a_function_that_is_not_there_is_an_error() {
    let missing = run(&recording(), Some(&symbols()), &under(&["missing"]));
    assert!(matches!(
        missing,
        Err(Error::Filter(filter::Error::Function(
            functions::Error::NotFound(_)
        )))
    ));
    let unsymbolized = run(&recording(), None, &under(&["leaf"]));
    assert!(matches!(
        unsymbolized,
        Err(Error::Filter(filter::Error::Function(
            functions::Error::NotSymbolized
        )))
    ));
}

#[test]
fn picks_a_function_as_the_text_of_a_result_shows_it() {
    let mut twice = recording();
    twice.frames = vec![frame(0x10, Some(0)), frame(0x20, Some(0))];
    twice.stacks = vec![vec![0, 1], vec![1]];
    twice.samples = vec![sample(0, 6), sample(1, 4)];
    let workers = Symbols {
        names: vec![Some(FrameName::Symbol("worker".into())); 2],
        function_addresses: vec![Some(0x10), Some(0x20)],
        inline: vec![Vec::new(); 2],
        sources: Vec::new(),
    };
    let under_one = |function: &str| run(&twice, Some(&workers), &under(&[function]));
    assert!(matches!(
        under_one("worker"),
        Err(Error::Filter(filter::Error::Function(
            functions::Error::Ambiguous { .. }
        )))
    ));
    // Where each starts tells the two apart.
    assert_eq!(under_one("worker @0x10").unwrap().value, 6);
    assert_eq!(under_one("worker @0x20").unwrap().value, 10);

    // Each row, as the text shows its function, picks that function.
    let inlining = symbols_with_inlining();
    let result = run(&recording(), Some(&inlining), &query(10)).unwrap();
    for row in function_rows(&result) {
        let shown = row.function.shown();
        let picked = run(&recording(), Some(&inlining), &under(&[&shown])).unwrap();
        assert_eq!(picked.value, row.total, "{shown}");
    }
    let helper = run(&recording(), Some(&inlining), &under(&["helper (inlined)"]));
    assert_eq!(helper.unwrap().value, 8);

    // So does code without a name.
    let under_one = |function: &str| run(&recording(), Some(&symbols()), &under(&[function]));
    assert_eq!(
        under_one("fun_40 (no symbol) @0x40").unwrap().value,
        under_one("/bin/app+0x40").unwrap().value
    );

    // No function is written so: none starts there, and leaf is not inlined.
    for missing in ["worker @0x30", "leaf (inlined)", "leaf @0xzz"] {
        let result = run(&recording(), Some(&inlining), &under(&[missing]));
        assert!(
            matches!(
                result,
                Err(Error::Filter(filter::Error::Function(
                    functions::Error::NotFound(_)
                )))
            ),
            "{missing}"
        );
    }
}

/// Running `function` at `file:line`, declared at the start of `file`.
fn call(function: &str, file: &str, line: u32) -> InlineFrame {
    InlineFrame {
        function: Some(function.into()),
        file: Some(file.into()),
        line: Some(line),
        decl_file: Some(file.into()),
        decl_line: Some(1),
    }
}

/// The leaf frame runs `helper`, inlined into `leaf` from `/src/app.c`.
fn symbols_with_inlining() -> Symbols {
    let mut symbols = symbols();
    symbols.inline[0] = vec![
        call("helper", "/src/app.c", 5),
        call("leaf", "/src/app.c", 20),
    ];
    symbols.inline[1] = vec![call("recurse", "/src/app.c", 30)];
    symbols
}

fn row<'a>(result: &'a QueryResult, name: &str) -> &'a FunctionRow {
    function_rows(result)
        .iter()
        .find(|r| r.function.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no row for {name}"))
}

#[test]
fn credits_inlined_code_to_the_inlined_function() {
    let result = run(&recording(), Some(&symbols_with_inlining()), &query(10)).unwrap();
    let helper = row(&result, "helper");
    assert!(helper.function.inlined);
    assert_eq!(helper.function.function_address, None);
    assert_eq!(helper.function.file.as_deref(), Some("/src/app.c"));
    assert!(
        helper
            .function
            .id
            .as_deref()
            .unwrap()
            .starts_with("/bin/app+inline:")
    );
    assert_eq!((helper.self_, helper.total), (8, 8));

    let leaf = row(&result, "leaf");
    assert!(!leaf.function.inlined);
    assert_eq!((leaf.self_, leaf.total), (0, 8));
    assert_eq!(leaf.function.file.as_deref(), Some("/src/app.c"));
    assert_eq!(result.coverage.named_share, Some(0.8));
    assert!(result.coverage.symbols.without_debug_info.is_empty());
}

#[test]
fn an_inlined_function_is_one_function_per_declaration() {
    let mut symbols = symbols_with_inlining();
    // Inlined into the placeholder function too, running code a #line
    // directive puts in another file.
    symbols.inline[4] = vec![
        InlineFrame {
            file: Some("/src/generated.inc".into()),
            ..call("helper", "/src/app.c", 6)
        },
        call("fun_40", "/src/app.c", 40),
    ];
    let result = run(&recording(), Some(&symbols), &query(10)).unwrap();
    let helpers: Vec<_> = function_rows(&result)
        .iter()
        .filter(|r| r.function.name.as_deref() == Some("helper"))
        .collect();
    assert_eq!(helpers.len(), 1);
    assert_eq!(helpers[0].self_, 9);

    // A function of the same name declared elsewhere is another function,
    // as is one whose name differs only by a leading underscore.
    symbols.inline[4][0].decl_file = Some("/src/other.c".into());
    let result = run(&recording(), Some(&symbols), &query(10)).unwrap();
    let ids: Vec<_> = function_rows(&result)
        .iter()
        .filter(|r| r.function.name.as_deref() == Some("helper"))
        .map(|r| r.function.id.clone().unwrap())
        .collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);

    symbols.inline[4][0] = call("_helper", "/src/app.c", 6);
    let result = run(&recording(), Some(&symbols), &query(10)).unwrap();
    assert!(
        function_rows(&result)
            .iter()
            .any(|r| r.function.name.as_deref() == Some("_helper"))
    );
    assert!(
        function_rows(&result)
            .iter()
            .any(|r| r.function.name.as_deref() == Some("helper"))
    );
}

#[test]
fn filters_by_an_inlined_function_on_the_stack() {
    let mut query = under(&["helper"]);
    query.top = 10;
    let result = run(&recording(), Some(&symbols_with_inlining()), &query).unwrap();
    assert_eq!(result.value, 8);
}

#[test]
fn lists_files_without_debug_info() {
    let result = run(&recording(), Some(&symbols()), &query(10)).unwrap();
    assert_eq!(result.coverage.symbols.without_debug_info, ["/bin/app"]);
}

#[test]
fn groups_by_source_line() {
    let mut query = query(20);
    query.group_by = GroupBy::Line;
    let result = run(&recording(), Some(&symbols_with_inlining()), &query).unwrap();
    assert_eq!(result.group_by, GroupBy::Line);
    let at = |function: &str, line: Option<u32>| {
        function_rows(&result)
            .iter()
            .find(|r| {
                r.function.name.as_deref() == Some(function)
                    && r.line.as_ref().map(|l| l.line) == line
            })
            .unwrap_or_else(|| panic!("no row for {function} at {line:?}"))
    };
    let helper = at("helper", Some(5));
    assert_eq!(helper.line.as_ref().unwrap().file, "/src/app.c");
    assert_eq!((helper.self_, helper.total), (8, 8));
    // The leaf frame's caller is at the line of the call.
    assert_eq!(at("leaf", Some(20)).total, 8);
    assert_eq!(at("recurse", Some(30)).total, 8);
    // Code without line info keeps its time in a row with no line.
    assert_eq!(at("main", None).total, 10);
    let rows: u64 = function_rows(&result).iter().map(|r| r.self_).sum();
    assert_eq!(rows, result.value);

    let by_function = run(
        &recording(),
        Some(&symbols_with_inlining()),
        &self::query(10),
    )
    .unwrap();
    assert!(function_rows(&by_function).iter().all(|r| r.line.is_none()));
}

/// Context switches: blocked for 20 under leaf, preempted for 5 under the
/// placeholder, and blocked for 15 without a stack.
fn with_off_cpu(mut recording: Recording) -> Recording {
    let mut stream = perf_stream();
    stream
        .signals
        .extend([Signal::OffCPUTime, Signal::OffCPUStacks]);
    recording.manifest.streams.push(stream);
    let interval = |start_ns, end_ns, state, stack| OffCPUInterval {
        start_ns,
        end_ns,
        pid: 1,
        tid: 1,
        state,
        stack,
        wakeup: None,
    };
    recording.off_cpu = vec![
        interval(10, 30, ThreadState::Blocked, Some(0)),
        interval(40, 45, ThreadState::Runnable, Some(1)),
        interval(50, 65, ThreadState::Blocked, None),
    ];
    recording
}

fn by(metric: Metric) -> Query {
    Query {
        metric,
        ..query(10)
    }
}

fn times(result: &QueryResult, name: &str) -> (u64, u64) {
    let row = function_rows(result)
        .iter()
        .find(|r| r.function.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no row {name}"));
    (row.self_, row.total)
}

#[test]
fn weighs_stacks_by_the_metric() {
    let recording = with_off_cpu(recording());
    let run = |metric| run(&recording, Some(&symbols()), &by(metric)).unwrap();

    let cpu = run(Metric::OnCPU);
    assert_eq!((cpu.samples, cpu.off_cpu_intervals, cpu.value), (4, 0, 10));
    assert_eq!(times(&cpu, "leaf"), (8, 8));
    assert_eq!(cpu.coverage.no_stack_share, 0.0);

    let off = run(Metric::OffCPU);
    assert_eq!((off.samples, off.off_cpu_intervals, off.value), (0, 3, 40));
    assert_eq!(times(&off, "leaf"), (20, 20));
    assert_eq!(times(&off, "main"), (0, 25));
    assert_eq!(off.coverage.named_share, Some(0.5));
    assert_eq!(off.coverage.unnamed_by_origin[&Origin::Binary], 0.125);
    assert_eq!(off.coverage.no_stack_share, 0.375);

    let wall = run(Metric::Wall);
    assert_eq!(
        (wall.samples, wall.off_cpu_intervals, wall.value),
        (4, 3, 50)
    );
    assert_eq!(times(&wall, "leaf"), (28, 28));
    assert_eq!(times(&wall, "main"), (0, 35));
}

#[test]
fn off_cpu_time_without_a_stack_is_under_no_function() {
    let query = Query {
        filter: Filter {
            under: vec!["main".into()],
            ..Filter::default()
        },
        ..by(Metric::OffCPU)
    };
    let result = run(&with_off_cpu(recording()), Some(&symbols()), &query).unwrap();
    assert_eq!(result.value, 25);
    assert_eq!(result.coverage.no_stack_share, 0.0);
}

#[test]
fn needs_context_switches_for_off_cpu_time() {
    for metric in [Metric::OffCPU, Metric::Wall] {
        assert!(matches!(
            run(&recording(), Some(&symbols()), &by(metric)),
            Err(Error::Metric(metric::Error::NoContextSwitches))
        ));
    }
}

fn module_rows(result: &QueryResult) -> &[ModuleRow] {
    let Rows::Modules(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    rows
}

#[test]
fn groups_by_module() {
    let mut recording = recording();
    // One libc, mapped from two paths.
    let libc = |start, path: &str| Mapping {
        pid: Some(1),
        start,
        end: start + 0x1000,
        file_offset: 0,
        path: path.into(),
        build_id: Some("abcd".into()),
        time_ns: None,
    };
    recording.mappings.push(libc(0x1000, "/lib/libc.so.6"));
    recording.mappings.push(libc(0x2000, "/other/libc.so.6"));
    recording.frames.push(frame(0x1010, Some(1)));
    recording.frames.push(frame(0x2010, Some(2)));
    recording.stacks.push(vec![6, 7, 3]);
    recording.samples.push(sample(3, 4));
    let query = Query {
        group_by: GroupBy::Module,
        ..query(10)
    };
    let result = run(&recording, None, &query).unwrap();
    let rows: Vec<_> = module_rows(&result)
        .iter()
        .map(|r| (r.module.as_deref(), r.origin, r.self_, r.total))
        .collect();
    assert_eq!(
        rows,
        [
            (Some("/bin/app"), Origin::Binary, 9, 14),
            (Some("/lib/libc.so.6"), Origin::Binary, 4, 4),
            (None, Origin::Kernel, 1, 1),
        ]
    );
    assert_eq!(module_rows(&result)[1].build_id.as_deref(), Some("abcd"));
    assert_eq!(module_rows(&result)[1].self_share, 4.0 / 14.0);
}

/// Adds a sample on kernel functions of these names, leaf first, called
/// from main.
fn kernel_sample(
    recording: &mut Recording,
    symbols: &mut Symbols,
    names: &[Option<&str>],
    cpu_ns: u64,
) {
    let kernel = match recording.mappings.iter().position(|m| m.path == KERNEL) {
        Some(id) => id as u32,
        None => {
            recording.mappings.push(Mapping {
                pid: None,
                start: 0xffff_0000_0000,
                end: 0xffff_1000_0000,
                file_offset: 0,
                path: KERNEL.into(),
                build_id: None,
                time_ns: None,
            });
            recording.mappings.len() as u32 - 1
        }
    };
    let mut stack = Vec::new();
    for name in names {
        let address = 0xffff_0000_0000 + 0x100 * recording.frames.len() as u64;
        stack.push(recording.frames.len() as u32);
        recording.frames.push(Frame {
            origin: Origin::Kernel,
            address,
            mapping: Some(kernel),
            file_offset: None,
            return_address: false,
            interpreted: None,
        });
        symbols
            .function_addresses
            .push(name.map(|_| (address - 0xffff_0000_0000) as u32));
        symbols
            .names
            .push(name.map(|n| FrameName::Symbol(n.to_owned())));
        symbols.inline.push(Vec::new());
    }
    stack.push(3);
    recording.stacks.push(stack);
    recording.samples.push(Sample {
        mode: Mode::Kernel,
        ..sample(recording.stacks.len() as u32 - 1, cpu_ns)
    });
}

fn syscall_rows(result: &QueryResult) -> Vec<(Option<bool>, Option<&str>, u64)> {
    let Rows::Syscalls(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    rows.iter()
        .map(|r: &SyscallRow| (r.in_syscall, r.syscall.as_deref(), r.value))
        .collect()
}

/// User code for 9 and an unnamed kernel function for 1, then 20 in read,
/// 5 on the way out of a syscall, 4 in futex under an unnamed kernel
/// function, 2 in a page fault, 2 in a stack cut short before the kernel
/// entry, and 3 in a page fault at the depth limit of 4. Last, an
/// unresolved frame: 7 in neither user nor kernel mode, as guest code runs,
/// and 1 in user mode.
fn with_syscalls() -> (Recording, Symbols) {
    let (mut recording, mut symbols) = (recording(), symbols());
    let mut stream = perf_stream();
    stream.coverage.stacks.as_mut().unwrap().max_stack_depth = 4;
    recording.manifest.streams.push(stream);
    let entry = [
        Some("do_syscall_64"),
        Some("entry_SYSCALL_64_after_hwframe"),
    ];
    let mut kernel =
        |names: &[Option<&str>], cpu_ns| kernel_sample(&mut recording, &mut symbols, names, cpu_ns);
    kernel(
        &[&[Some("vfs_read"), Some("__x64_sys_read")][..], &entry].concat(),
        20,
    );
    kernel(
        &[
            &[Some("schedule"), Some("syscall_exit_to_user_mode")][..],
            &entry,
        ]
        .concat(),
        5,
    );
    kernel(
        &[
            &[None, Some("futex_wait"), Some("__x64_sys_futex")][..],
            &entry,
        ]
        .concat(),
        4,
    );
    kernel(&[Some("handle_mm_fault"), Some("asm_exc_page_fault")], 2);
    kernel(&[Some("vfs_read")], 2);
    kernel(
        &[
            Some("filemap_fault"),
            Some("handle_mm_fault"),
            Some("asm_exc_page_fault"),
        ],
        3,
    );

    recording.frames.push(Frame {
        origin: Origin::Unresolved,
        address: 0x5000,
        mapping: None,
        file_offset: None,
        return_address: false,
        interpreted: None,
    });
    symbols.function_addresses.push(None);
    symbols.names.push(None);
    symbols.inline.push(Vec::new());
    recording
        .stacks
        .push(vec![recording.frames.len() as u32 - 1]);
    let stack = recording.stacks.len() as u32 - 1;
    recording.samples.push(Sample {
        mode: Mode::Unknown,
        ..sample(stack, 7)
    });
    recording.samples.push(sample(stack, 1));
    (recording, symbols)
}

#[test]
fn groups_by_the_syscall_on_the_stack() {
    let (mut recording, symbols) = with_syscalls();
    let query = Query {
        group_by: GroupBy::Syscall,
        ..query(10)
    };
    let result = run(&recording, Some(&symbols), &query).unwrap();
    assert_eq!(
        syscall_rows(&result),
        [
            (Some(true), Some("read"), 20),
            (None, None, 13),
            (Some(false), None, 12),
            (Some(true), None, 5),
            (Some(true), Some("futex"), 4),
        ]
    );

    // Without names, any kernel function could be a syscall's.
    let unknown = [(None, None, 44), (Some(false), None, 10)];
    let result = run(&recording, None, &query).unwrap();
    assert_eq!(syscall_rows(&result), unknown);

    // Only Linux's functions are known.
    recording.manifest.platform.os = "freebsd".into();
    let result = run(&recording, Some(&symbols), &query).unwrap();
    assert_eq!(syscall_rows(&result), unknown);
}

#[test]
fn judges_the_depth_limit_by_native_frames() {
    let (mut recording, mut symbols) = with_syscalls();
    let fault = [Some("handle_mm_fault"), Some("asm_exc_page_fault")];
    kernel_sample(&mut recording, &mut symbols, &fault, 6);
    // Python deeper than the native limit, which handled the fault.
    recording.interpreted_code.push(InterpretedCode {
        pid: 1,
        runtime: "python".into(),
        address: 0x9000,
        name: Some("deep".into()),
        file: Some("/app/deep.py".into()),
        first_line: Some(1),
        first_column: None,
    });
    for depth in 0..3 {
        let id = recording.frames.len() as u32;
        recording.frames.push(Frame {
            origin: Origin::Interpreted,
            address: 0x9010 + depth,
            mapping: None,
            file_offset: None,
            return_address: false,
            interpreted: Some(Interpreted {
                code: 0,
                line: None,
            }),
        });
        symbols.function_addresses.push(None);
        symbols.names.push(Some(FrameName::Symbol("deep".into())));
        symbols.inline.push(Vec::new());
        recording.stacks.last_mut().unwrap().push(id);
    }
    let query = Query {
        group_by: GroupBy::Syscall,
        ..query(10)
    };
    let result = run(&recording, Some(&symbols), &query).unwrap();
    assert!(
        syscall_rows(&result).contains(&(Some(false), None, 18)),
        "{:?}",
        syscall_rows(&result)
    );
}

/// Threads go off CPU in the kernel, so a stack without kernel functions
/// lacks them.
#[test]
fn off_cpu_time_without_kernel_functions_is_in_an_unknown_syscall() {
    let query = Query {
        group_by: GroupBy::Syscall,
        ..by(Metric::OffCPU)
    };
    let result = run(&with_off_cpu(recording()), Some(&symbols()), &query).unwrap();
    assert_eq!(syscall_rows(&result), [(None, None, 40)]);
}

/// `with_syscalls`, with the calls uhr's eBPF programs counted: 3 and 1 in
/// read by threads 1 and 2, of which thread 2's was still running, none in
/// futex, and 1000 quick ones in getppid, which no stack is in.
fn with_counted_calls() -> (Recording, Symbols) {
    let (mut recording, symbols) = with_syscalls();
    recording.manifest.streams.push(Stream {
        id: "ebpf".into(),
        collector: Collector::Ebpf {
            programs: Vec::new(),
            sampling: None,
            page_faults: None,
            call_interval_ns: Some(1_000),
            skipped_syscalls: Vec::new(),
        },
        signals: vec![Signal::SyscallCalls],
        missing_signals: Vec::new(),
        coverage: StreamCoverage {
            lost_events: 0,
            stacks: None,
            overhead_ns: None,
            known_biases: Vec::new(),
        },
    });
    let calls = |tid, name: &str, calls, latency: Vec<u64>, unfinished_ns| SyscallCalls {
        pid: 1,
        tid,
        thread_name: Some(if tid == 1 { "main" } else { "worker-2" }.into()),
        number: 0,
        name: Some(name.into()),
        interval_start_ns: Some(0),
        calls,
        time_ns: calls * 10,
        latency,
        unfinished_ns,
    };
    recording.syscall_calls = vec![
        calls(1, "read", 3, vec![0, 3, 0], None),
        calls(2, "read", 1, vec![0, 0, 1], Some(50)),
        calls(1, "getppid", 1000, vec![1000, 0, 0], None),
    ];
    (recording, symbols)
}

fn counted_rows(result: &QueryResult) -> &[SyscallRow] {
    let Rows::Syscalls(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    rows
}

/// The syscall named `name` among `rows`.
fn counted<'a>(rows: &'a [SyscallRow], name: &str) -> &'a SyscallRow {
    let row = rows.iter().find(|r| r.syscall.as_deref() == Some(name));
    row.unwrap_or_else(|| panic!("no {name} in {rows:?}"))
}

fn by_syscall(filter: Filter) -> Query {
    Query {
        group_by: GroupBy::Syscall,
        filter,
        ..query(20)
    }
}

#[test]
fn joins_the_counted_calls_to_the_syscalls_on_stacks() {
    let (recording, symbols) = with_counted_calls();
    let result = run(&recording, Some(&symbols), &by_syscall(Filter::default())).unwrap();
    let rows = counted_rows(&result);
    let read = counted(rows, "read");
    let read = read.calls.as_ref().unwrap();
    assert_eq!((read.calls, read.time_ns), (4, 40));
    assert_eq!((read.unfinished, read.unfinished_ns), (1, 50));
    let range = |at_least_ns, below_ns| Latency {
        at_least_ns,
        below_ns,
    };
    assert_eq!(read.median, Some(range(2, Some(4))));
    assert_eq!(read.p99, Some(range(4, None)));
    let futex = counted(rows, "futex");
    assert_eq!(futex.calls.as_ref().unwrap().calls, 0);
    assert_eq!(rows.last().unwrap().syscall.as_deref(), Some("getppid"));
    assert_eq!(rows.last().unwrap().value, 0);
    assert!(
        rows.iter()
            .filter(|r| r.syscall.is_none())
            .all(|r| r.calls.is_none())
    );

    let thread_2 = Filter {
        tids: vec![2],
        ..Filter::default()
    };
    let result = run(&recording, Some(&symbols), &by_syscall(thread_2)).unwrap();
    let rows = counted_rows(&result);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].calls.as_ref().unwrap().calls, 1);

    let workers = Filter {
        thread_names: vec!["worker-*".into()],
        ..Filter::default()
    };
    let result = run(&recording, Some(&symbols), &by_syscall(workers)).unwrap();
    let read = counted_rows(&result);
    let read = counted(read, "read");
    assert_eq!(read.calls.as_ref().unwrap().calls, 1, "{read:?}");

    let getppid = Filter {
        syscalls: vec!["getppid".into()],
        ..Filter::default()
    };
    let result = run(&recording, Some(&symbols), &by_syscall(getppid)).unwrap();
    let rows = counted_rows(&result);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].calls.as_ref().unwrap().calls, 1000);
}

#[test]
fn counts_the_calls_of_a_renamed_thread_by_the_name_it_had() {
    let (mut recording, symbols) = with_counted_calls();
    let mut renamed = recording.syscall_calls[0].clone();
    renamed.thread_name = Some("worker-1".into());
    renamed.calls = 2;
    renamed.latency = vec![2, 0, 0];
    recording.syscall_calls.push(renamed);
    let by_name = |pattern: &str| {
        by_syscall(Filter {
            thread_names: vec![pattern.into()],
            syscalls: vec!["read".into()],
            ..Filter::default()
        })
    };
    let calls = |pattern| {
        let result = run(&recording, Some(&symbols), &by_name(pattern)).unwrap();
        let rows = counted_rows(&result);
        rows[0].calls.as_ref().map(|c| c.calls)
    };
    assert_eq!(calls("main"), Some(3));
    assert_eq!(calls("worker-1"), Some(2));
    assert_eq!(calls("worker-*"), Some(3));
}

/// Reads by thread 1 in each interval of 1000 ns of a capture from 500 to
/// 3700: 1 call in the first, then 2, 4 and 8.
fn with_counted_intervals() -> (Recording, Symbols) {
    let (mut recording, symbols) = with_counted_calls();
    recording.manifest.start_ns = Some(500);
    recording.manifest.end_ns = Some(3_700);
    let read = recording.syscall_calls[0].clone();
    recording.syscall_calls = (0..4)
        .map(|i| SyscallCalls {
            interval_start_ns: Some(i * 1_000),
            calls: 1 << i,
            time_ns: 10 << i,
            latency: vec![1 << i, 0, 0],
            ..read.clone()
        })
        .collect();
    (recording, symbols)
}

fn read_calls(recording: &Recording, symbols: &Symbols, filter: Filter) -> Option<u64> {
    let query = by_syscall(Filter {
        syscalls: vec!["read".into()],
        ..filter
    });
    let result = run(recording, Some(symbols), &query).unwrap();
    let rows = counted_rows(&result);
    rows.first()?.calls.as_ref().map(|c| c.calls)
}

fn calls_window(recording: &Recording, symbols: &Symbols, filter: Filter) -> Option<(u64, u64)> {
    let result = run(recording, Some(symbols), &by_syscall(filter)).unwrap();
    result.calls_window.map(|w| (w.start_ns, w.end_ns))
}

#[test]
fn counts_the_calls_of_the_intervals_a_time_range_touches() {
    let (recording, symbols) = with_counted_intervals();
    let range = |from_ns, to_ns| Filter {
        from_ns,
        to_ns,
        ..Filter::default()
    };
    assert_eq!(
        read_calls(&recording, &symbols, range(None, None)),
        Some(15)
    );
    assert_eq!(calls_window(&recording, &symbols, range(None, None)), None);

    // Up to 900 on the clock touches the first interval only.
    let first = range(None, Some(400));
    assert_eq!(read_calls(&recording, &symbols, first.clone()), Some(1));
    assert_eq!(
        calls_window(&recording, &symbols, first.clone()),
        Some((0, 500))
    );

    // The text says how long this recording's intervals last.
    let query = by_syscall(first);
    let mut text = Vec::new();
    text::write_query(&mut text, &run(&recording, Some(&symbols), &query).unwrap()).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("in whole intervals of about 1.0us"), "{text}");

    // 1100 to 2100 touches the second and third.
    let middle = range(Some(600), Some(1_600));
    assert_eq!(read_calls(&recording, &symbols, middle.clone()), Some(6));
    assert_eq!(
        calls_window(&recording, &symbols, middle),
        Some((500, 2_500))
    );

    // From 3600 on, the last, cut to the capture's end.
    let last = range(Some(3_100), None);
    assert_eq!(read_calls(&recording, &symbols, last.clone()), Some(8));
    assert_eq!(
        calls_window(&recording, &symbols, last),
        Some((2_500, 3_200))
    );

    // An interval that starts at the end of the range is not in it.
    let edge = range(None, Some(500));
    assert_eq!(read_calls(&recording, &symbols, edge), Some(1));
}

#[test]
fn counts_no_calls_in_an_empty_time_range() {
    let (recording, symbols) = with_counted_intervals();
    let range = |from_ns, to_ns| Filter {
        from_ns,
        to_ns,
        ..Filter::default()
    };
    let none = range(None, Some(0));
    assert_eq!(read_calls(&recording, &symbols, none.clone()), None);
    assert_eq!(calls_window(&recording, &symbols, none), Some((0, 0)));
    let reversed = range(Some(1_600), Some(600));
    assert_eq!(read_calls(&recording, &symbols, reversed.clone()), None);
    assert_eq!(
        calls_window(&recording, &symbols, reversed),
        Some((1_600, 1_600))
    );
}

#[test]
fn has_no_calls_by_time_where_they_were_not_counted_by_interval() {
    let time = Filter {
        to_ns: Some(400),
        ..Filter::default()
    };
    let (mut recording, symbols) = with_counted_intervals();
    for calls in &mut recording.syscall_calls {
        calls.interval_start_ns = None;
    }
    assert_eq!(read_calls(&recording, &symbols, time.clone()), None);
    assert_eq!(
        read_calls(&recording, &symbols, Filter::default()),
        Some(15)
    );

    let (mut recording, symbols) = with_counted_intervals();
    for stream in &mut recording.manifest.streams {
        if let Collector::Ebpf {
            call_interval_ns, ..
        } = &mut stream.collector
        {
            *call_interval_ns = None;
        }
    }
    assert_eq!(read_calls(&recording, &symbols, time), None);
}

#[test]
fn has_no_calls_by_thread_name_where_the_names_were_not_kept() {
    let (mut recording, symbols) = with_counted_calls();
    for calls in &mut recording.syscall_calls {
        calls.thread_name = None;
    }
    let query = by_syscall(Filter {
        thread_names: vec!["main".into()],
        ..Filter::default()
    });
    let result = run(&recording, Some(&symbols), &query).unwrap();
    assert!(counted_rows(&result).iter().all(|r| r.calls.is_none()));
}

#[test]
fn has_no_calls_of_a_syscall_uhr_was_asked_not_to_count() {
    let (mut recording, symbols) = with_counted_calls();
    let Collector::Ebpf {
        skipped_syscalls, ..
    } = &mut recording.manifest.streams.last_mut().unwrap().collector
    else {
        unreachable!()
    };
    skipped_syscalls.push("futex".into());
    let result = run(&recording, Some(&symbols), &by_syscall(Filter::default())).unwrap();
    let rows = counted_rows(&result);
    let futex = counted(rows, "futex");
    assert!(futex.value > 0 && futex.calls.is_none(), "{futex:?}");
    let read = counted(rows, "read");
    assert_eq!(read.calls.as_ref().unwrap().calls, 4);
}

fn in_syscalls(syscalls: &[&str], under: &[&str]) -> Query {
    Query {
        filter: Filter {
            syscalls: syscalls.iter().map(|&s| s.to_owned()).collect(),
            under: under.iter().map(|&f| f.to_owned()).collect(),
            ..Filter::default()
        },
        ..query(10)
    }
}

#[test]
fn filters_by_the_syscall_on_the_stack() {
    let (recording, symbols) = with_syscalls();
    let time_ns = |syscalls: &[&str], under: &[&str]| {
        run(&recording, Some(&symbols), &in_syscalls(syscalls, under))
            .unwrap()
            .value
    };
    assert_eq!(time_ns(&["read"], &[]), 20);
    assert_eq!(time_ns(&["read", "futex"], &[]), 24);
    assert_eq!(time_ns(&["futex"], &["futex_wait"]), 4);
    assert_eq!(time_ns(&["read"], &["futex_wait"]), 0);

    match run(&recording, Some(&symbols), &in_syscalls(&["futx"], &[])) {
        Err(Error::Filter(filter::Error::NoSuchSyscall { name, known })) => {
            assert_eq!(name, "futx");
            assert_eq!(known, ["futex", "read"]);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        run(&recording, None, &in_syscalls(&["read"], &[])),
        Err(Error::Filter(filter::Error::Function(
            functions::Error::NotSymbolized
        )))
    ));
    let mut unnamed = recording.clone();
    unnamed.manifest.kernel_symbols = KernelSymbols::Unavailable {
        reason: "kptr_restrict".into(),
    };
    assert!(matches!(
        run(&unnamed, Some(&symbols), &in_syscalls(&["read"], &[])),
        Err(Error::Filter(filter::Error::NoKernelNames(_)))
    ));
}

#[test]
fn off_cpu_time_without_a_stack_is_in_no_syscall() {
    let (mut recording, symbols) = with_syscalls();
    recording = with_off_cpu(recording);
    recording.off_cpu[1].stack = Some(3);
    let query = Query {
        metric: Metric::OffCPU,
        ..in_syscalls(&["read"], &[])
    };
    let result = run(&recording, Some(&symbols), &query).unwrap();
    assert_eq!((result.off_cpu_intervals, result.value), (1, 5));
}

/// Code runtimes compiled in two processes: `inner` in each, then one of
/// V8's builtins, and code no runtime uhr reads the names of. Each is
/// sampled for 1, called from main.
fn with_jit() -> (Recording, Symbols) {
    let (mut recording, mut symbols) = (recording(), symbols());
    let names = [
        (1, "py::inner:/app/spin.py"),
        (2, "py::inner:/app/spin.py"),
        (2, "Builtin:ArrayPrototypePush"),
        (2, "[OptimizedTier1] Program::Main()"),
    ];
    for (i, (pid, name)) in names.into_iter().enumerate() {
        let start = 0x7f00_0000_0000 + 0x1000 * i as u64;
        recording.mappings.push(Mapping {
            pid: Some(pid),
            start,
            end: start + 0x1000,
            file_offset: 0,
            path: "//anon".into(),
            build_id: None,
            time_ns: None,
        });
        recording.frames.push(Frame {
            origin: Origin::Jit,
            address: start + 0x10,
            mapping: Some(recording.mappings.len() as u32 - 1),
            file_offset: None,
            return_address: false,
            interpreted: None,
        });
        recording.jit_symbols.push(JitSymbol {
            pid,
            start,
            end: start + 0x20,
            name: name.into(),
        });
        symbols.function_addresses.push(None);
        symbols.names.push(Some(FrameName::Symbol(name.into())));
        symbols.inline.push(Vec::new());
        recording
            .stacks
            .push(vec![recording.frames.len() as u32 - 1, 3]);
        recording
            .samples
            .push(sample(recording.stacks.len() as u32 - 1, 1));
    }
    recording.jit_symbols.sort_by_key(|s| (s.pid, s.start));
    (recording, symbols)
}

#[test]
fn groups_code_runtimes_compiled_by_their_names() {
    let (recording, symbols) = with_jit();
    let result = run(&recording, Some(&symbols), &query(20)).unwrap();
    let jit: Vec<_> = function_rows(&result)
        .iter()
        .filter(|r| r.function.origin == Origin::Jit)
        .map(|r| {
            (
                r.function.name.as_deref().unwrap(),
                r.function.id.as_deref().unwrap(),
                r.function.module.as_deref(),
                r.function.file.as_deref(),
                r.self_,
            )
        })
        .collect();
    assert_eq!(
        jit,
        [
            (
                "inner",
                "jit+python:inner:/app/spin.py",
                Some("[python]"),
                Some("/app/spin.py"),
                2
            ),
            (
                "Builtin:ArrayPrototypePush",
                "jit+node+Builtin:ArrayPrototypePush",
                Some("[node]"),
                None,
                1
            ),
            (
                "[OptimizedTier1] Program::Main()",
                "jit:[OptimizedTier1] Program::Main()",
                None,
                None,
                1
            ),
        ]
    );
}

/// Adds to `with_jit` the interpreter's frames of another process: `inner`
/// at line 7, under `outer` at line 3, and code uhr could not read, each
/// sampled for 1.
fn with_interpreted() -> (Recording, Symbols) {
    let (mut recording, mut symbols) = with_jit();
    let code = [
        (Some("inner"), Some("/app/spin.py")),
        (Some("outer"), Some("/app/spin.py")),
        (None, None),
    ];
    for (address, (name, file)) in (0x5000..).step_by(0x1000).zip(code) {
        recording.interpreted_code.push(InterpretedCode {
            pid: 3,
            runtime: "python".into(),
            address,
            name: name.map(str::to_owned),
            file: file.map(str::to_owned),
            first_line: name.map(|_| 1),
            first_column: None,
        });
    }
    let mut frame = |code: u32, line: Option<u32>| {
        recording.frames.push(Frame {
            origin: Origin::Interpreted,
            address: 0x5000 + 0x1000 * u64::from(code) + 0x10,
            mapping: None,
            file_offset: None,
            return_address: false,
            interpreted: Some(Interpreted { code, line }),
        });
        let name = recording.interpreted_code[code as usize].name.clone();
        symbols.names.push(name.map(FrameName::Symbol));
        symbols.function_addresses.push(None);
        symbols.inline.push(Vec::new());
        recording.frames.len() as u32 - 1
    };
    let (inner, outer, unread) = (frame(0, Some(7)), frame(1, Some(3)), frame(2, None));
    for stack in [vec![inner, outer, 3], vec![unread, outer, 3]] {
        recording.stacks.push(stack);
        recording
            .samples
            .push(sample(recording.stacks.len() as u32 - 1, 1));
    }
    (recording, symbols)
}

#[test]
fn groups_interpreted_code_with_the_compiled_code_of_the_function() {
    let (recording, symbols) = with_interpreted();
    let result = run(&recording, Some(&symbols), &query(20)).unwrap();
    let row = |id: Option<&str>, name: Option<&str>| {
        let rows = function_rows(&result).iter();
        let mut rows =
            rows.filter(|r| r.function.id.as_deref() == id && r.function.name.as_deref() == name);
        let row = rows
            .next()
            .unwrap_or_else(|| panic!("no row {id:?} {name:?}"));
        assert!(rows.next().is_none(), "two rows {id:?} {name:?}");
        row
    };
    let inner = row(Some("jit+python:inner:/app/spin.py"), Some("inner"));
    assert_eq!((inner.self_, inner.total), (3, 3));
    assert_eq!(inner.function.module.as_deref(), Some("[python]"));
    let outer = row(Some("jit+python:outer:/app/spin.py"), Some("outer"));
    assert_eq!((outer.self_, outer.total), (0, 2));
    assert_eq!(outer.function.origin, Origin::Interpreted);
    let unread: Vec<_> = function_rows(&result)
        .iter()
        .filter(|r| r.function.origin == Origin::Interpreted && r.function.name.is_none())
        .map(|r| (r.function.id.as_deref(), r.self_))
        .collect();
    assert_eq!(unread, [(None, 1)]);

    let mut by_line = query(20);
    by_line.group_by = GroupBy::Line;
    let result = run(&recording, Some(&symbols), &by_line).unwrap();
    let at = |name: &str| {
        let rows = function_rows(&result).iter();
        let lines = rows.filter(|r| r.function.name.as_deref() == Some(name));
        lines
            .map(|r| r.line.as_ref().map(|l| (l.file.as_str(), l.line)))
            .collect::<Vec<_>>()
    };
    assert!(
        at("inner").contains(&Some(("/app/spin.py", 7))),
        "{:?}",
        at("inner")
    );
    assert_eq!(at("outer"), [Some(("/app/spin.py", 3))]);
}

/// Adds a frame in `mapping`, named `name` at the function `start`.
fn named_frame(
    recording: &mut Recording,
    symbols: &mut Symbols,
    frame: Frame,
    name: &str,
    start: Option<u32>,
) -> u32 {
    recording.frames.push(frame);
    symbols.function_addresses.push(start);
    symbols.names.push(Some(FrameName::Symbol(name.into())));
    symbols.inline.push(Vec::new());
    recording.frames.len() as u32 - 1
}

/// Python's interpreter running `inner` under `outer` for 5, native code
/// called from `inner` for 2, the interpreter outside Python code for 1,
/// and one of V8's builtins called from Python code for 1.
fn with_interpreter() -> (Recording, Symbols) {
    let (mut recording, mut symbols) = (recording(), symbols());
    let file = |path: &str, start: u64| Mapping {
        pid: Some(1),
        start,
        end: start + 0x1000,
        file_offset: 0,
        path: path.into(),
        build_id: None,
        time_ns: None,
    };
    recording
        .mappings
        .push(file("/usr/bin/python3.12", 0x10_000));
    recording
        .mappings
        .push(file("/usr/lib/libc.so.6", 0x20_000));
    recording.mappings.push(Mapping {
        path: "//anon".into(),
        ..file("", 0x30_000)
    });
    let (python, libc, anon) = (1, 2, 3);
    let binary = |address, mapping| Frame {
        origin: Origin::Binary,
        address,
        mapping: Some(mapping),
        file_offset: Some(address),
        return_address: false,
        interpreted: None,
    };
    let jit = |address| Frame {
        origin: Origin::Jit,
        address,
        mapping: Some(anon),
        file_offset: None,
        return_address: false,
        interpreted: None,
    };
    let mut add =
        |frame, name: &str, start| named_frame(&mut recording, &mut symbols, frame, name, start);
    let eval = add(
        binary(0x10_100, python),
        "_PyEval_EvalFrameDefault",
        Some(0x100),
    );
    let memchr = add(binary(0x20_100, libc), "memchr", Some(0x100));
    let inner = add(jit(0x30_010), "py::inner:/app/spin.py", None);
    let outer = add(jit(0x30_110), "py::outer:/app/spin.py", None);
    let builtin = add(jit(0x30_210), "Builtin:ArrayPrototypePush", None);
    for (start, name) in [
        (0x30_000, "py::inner:/app/spin.py"),
        (0x30_100, "py::outer:/app/spin.py"),
        (0x30_200, "Builtin:ArrayPrototypePush"),
    ] {
        recording.jit_symbols.push(JitSymbol {
            pid: 1,
            start,
            end: start + 0x20,
            name: name.into(),
        });
    }
    for (stack, cpu_ns) in [
        (vec![eval, inner, eval, outer, 3], 5),
        (vec![memchr, eval, inner, 3], 2),
        (vec![eval, 3], 1),
        (vec![builtin, inner, 3], 1),
    ] {
        recording.stacks.push(stack);
        recording
            .samples
            .push(sample(recording.stacks.len() as u32 - 1, cpu_ns));
    }
    recording
        .samples
        .retain(|s| s.stack.is_some_and(|stack| stack >= 3));
    (recording, symbols)
}

#[test]
fn counts_a_runtimes_own_code_for_the_function_it_runs() {
    let (recording, symbols) = with_interpreter();
    let result = run(&recording, Some(&symbols), &query(20)).unwrap();
    assert_eq!(times(&result, "inner"), (5, 8));
    assert_eq!(times(&result, "outer"), (0, 5));
    assert_eq!(times(&result, "_PyEval_EvalFrameDefault"), (1, 8));
    assert_eq!(times(&result, "memchr"), (2, 2));
    assert_eq!(times(&result, "Builtin:ArrayPrototypePush"), (1, 1));

    let by_module = Query {
        group_by: GroupBy::Module,
        ..query(20)
    };
    let result = run(&recording, Some(&symbols), &by_module).unwrap();
    let self_ns = |module: &str| {
        module_rows(&result)
            .iter()
            .find(|r| r.module.as_deref() == Some(module))
            .map(|r| r.self_)
    };
    assert_eq!(self_ns("[python]"), Some(5));
    assert_eq!(self_ns("/usr/bin/python3.12"), Some(1));
    assert_eq!(self_ns("/usr/lib/libc.so.6"), Some(2));
    assert_eq!(self_ns("[node]"), Some(1));

    let paths = call_paths::run(
        &recording,
        Some(&symbols),
        &call_paths::Query {
            function: "inner".into(),
            depth: 2,
            top: 5,
            metric: Metric::OnCPU,
            filter: Filter::default(),
        },
    )
    .unwrap();
    assert_eq!((paths.self_, paths.total), (5, 8));
}

/// Page faults one in every 64: two of them under `leaf`, from user code,
/// and one in the kernel.
fn with_page_faults(mut recording: Recording) -> Recording {
    recording.manifest.streams.push(Stream {
        id: "perf".into(),
        collector: Collector::Perf {
            version: "6.8".into(),
            sampling: None,
            page_faults: Some(FaultSampling {
                event: "page-faults".into(),
                period: 64,
            }),
            context_switches: false,
        },
        signals: vec![Signal::PageFaults],
        missing_signals: Vec::new(),
        coverage: StreamCoverage {
            lost_events: 0,
            stacks: None,
            overhead_ns: None,
            known_biases: Vec::new(),
        },
    });
    let fault = |stack, mode, time_ns| FaultSample {
        time_ns,
        pid: 1,
        tid: 1,
        cpu: None,
        mode,
        stack,
        faults: 64,
        address: 0x5555_0000_1000,
    };
    recording.page_faults = vec![
        fault(0, Mode::User, 1),
        fault(0, Mode::User, 2),
        fault(2, Mode::Kernel, 3),
    ];
    recording
}

fn page_faults(filter: Filter) -> Query {
    Query {
        metric: Metric::PageFaults,
        filter,
        ..query(10)
    }
}

#[test]
fn weighs_stacks_by_their_page_faults() {
    let recording = with_page_faults(recording());
    let result = run(
        &recording,
        Some(&symbols()),
        &page_faults(Filter::default()),
    )
    .unwrap();
    assert_eq!(result.unit, Unit::Faults);
    assert_eq!((result.samples, result.value), (3, 192));
    let leaf = row(&result, "leaf");
    assert_eq!((leaf.self_, leaf.total), (128, 128));
    assert_eq!(row(&result, "main").total, 192);
}

#[test]
fn filters_page_faults_as_cpu_samples() {
    let filter = Filter {
        modes: vec![Mode::Kernel],
        ..Filter::default()
    };
    let recording = with_page_faults(recording());
    let result = run(&recording, Some(&symbols()), &page_faults(filter)).unwrap();
    assert_eq!((result.samples, result.value), (1, 64));
}

#[test]
fn needs_page_faults_to_weigh_stacks_by_them() {
    match run(
        &recording(),
        Some(&symbols()),
        &page_faults(Filter::default()),
    ) {
        Err(Error::Metric(metric::Error::NoPageFaults)) => {}
        other => panic!("{other:?}"),
    }
}

/// `with_page_faults`, with the regions perf recorded where they were: the
/// heap from 2, and a file mapped over it at 3. So the first fault was in
/// none, and each of the others in one.
fn with_regions(mut recording: Recording) -> Recording {
    let stream = recording.manifest.streams.last_mut().unwrap();
    stream.signals.push(Signal::MemoryRegions);
    let region = |kind, path: &str, time_ns, unmapped_ns| MemoryRegion {
        pid: 1,
        start: 0x5555_0000_0000,
        end: 0x5555_0001_0000,
        permissions: "rw-p".into(),
        file_offset: 0,
        path: Some(path.into()),
        kind,
        time_ns: Some(time_ns),
        unmapped_ns,
    };
    recording.regions = vec![
        region(RegionKind::Heap, "[heap]", 2, Some(3)),
        region(RegionKind::File, "/data/table", 3, None),
    ];
    recording
}

fn by_region(filter: Filter) -> Query {
    Query {
        group_by: GroupBy::Region,
        ..page_faults(filter)
    }
}

fn region_rows(result: &QueryResult) -> Vec<(Option<RegionKind>, Option<&str>, u64)> {
    let Rows::Regions(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    rows.iter()
        .map(|r: &RegionRow| (r.kind, r.path.as_deref(), r.value))
        .collect()
}

#[test]
fn groups_page_faults_by_the_region_they_were_in_then() {
    let recording = with_regions(with_page_faults(recording()));
    let result = run(&recording, Some(&symbols()), &by_region(Filter::default())).unwrap();
    assert_eq!(
        region_rows(&result),
        [
            (None, None, 64),
            (Some(RegionKind::Heap), Some("[heap]"), 64),
            (Some(RegionKind::File), Some("/data/table"), 64),
        ]
    );

    let heap = Filter {
        regions: vec![RegionKind::Heap],
        ..Filter::default()
    };
    let result = run(&recording, Some(&symbols()), &page_faults(heap)).unwrap();
    assert_eq!((result.samples, result.value), (1, 64));
}

#[test]
fn finds_regions_only_of_page_faults() {
    let recording = with_regions(with_page_faults(recording()));
    let cpu = Query {
        metric: Metric::OnCPU,
        ..by_region(Filter::default())
    };
    match run(&recording, Some(&symbols()), &cpu) {
        Err(Error::RegionsOfPageFaults) => {}
        other => panic!("{other:?}"),
    }
    let in_heap = Query {
        filter: Filter {
            regions: vec![RegionKind::Heap],
            ..Filter::default()
        },
        ..query(10)
    };
    match run(&recording, Some(&symbols()), &in_heap) {
        Err(Error::Filter(filter::Error::RegionsOfPageFaults)) => {}
        other => panic!("{other:?}"),
    }

    let unread = with_page_faults(self::recording());
    match run(&unread, Some(&symbols()), &by_region(Filter::default())) {
        Err(Error::NoRegions) => {}
        other => panic!("{other:?}"),
    }
}

#[test]
fn leaves_out_the_counted_calls_for_a_region() {
    let (recording, symbols) = with_counted_calls();
    let recording = with_regions(with_page_faults(recording));
    let by_syscall = |regions| Query {
        group_by: GroupBy::Syscall,
        ..page_faults(Filter {
            regions,
            ..Filter::default()
        })
    };
    let result = run(&recording, Some(&symbols), &by_syscall(Vec::new())).unwrap();
    assert!(counted_rows(&result).iter().any(|r| r.calls.is_some()));
    let result = run(
        &recording,
        Some(&symbols),
        &by_syscall(vec![RegionKind::Heap]),
    )
    .unwrap();
    assert!(counted_rows(&result).iter().all(|r| r.calls.is_none()));
}

/// Waits off CPU, by tid 1: blocked 10 to 30 under leaf and woken at 25 by
/// holder, at stack 2; preempted 40 to 45; blocked 50 to 65 without a stack
/// and woken at 60 by an interrupt, without one; blocked 70 to 80 and woken
/// at 72 by holder, at stack 0; blocked 90 to 92 with no wakeup recorded;
/// and off CPU 0 to 4 when the capture attached.
fn with_wakeups() -> Recording {
    let mut recording = with_off_cpu(recording());
    recording.manifest.start_ns = Some(0);
    let stream = recording.manifest.streams.last_mut().unwrap();
    stream.signals.push(Signal::Wakeups);
    let holder = |time_ns, stack| {
        Some(Wakeup {
            time_ns,
            waker: Waker::Thread {
                pid: 1,
                tid: 2,
                name: "holder".into(),
            },
            stack,
        })
    };
    let interrupt = Some(Wakeup {
        time_ns: 60,
        waker: Waker::Interrupt,
        stack: None,
    });
    recording.off_cpu[0].wakeup = holder(25, Some(2));
    recording.off_cpu[2].wakeup = interrupt;
    let interval = |start_ns, end_ns, state, stack, wakeup| OffCPUInterval {
        start_ns,
        end_ns,
        pid: 1,
        tid: 1,
        state,
        stack,
        wakeup,
    };
    recording.off_cpu.extend([
        interval(70, 80, ThreadState::Blocked, Some(1), holder(72, Some(0))),
        interval(90, 92, ThreadState::Blocked, Some(1), None),
        interval(0, 4, ThreadState::Unknown, None, None),
    ]);
    recording
}

fn by_waker(filter: Filter) -> Query {
    Query {
        group_by: GroupBy::Waker,
        metric: Metric::OffCPU,
        sort: Sort::Self_,
        root: None,
        modules: Vec::new(),
        files: Vec::new(),
        top: 10,
        filter,
    }
}

type WakerKey = (
    ThreadState,
    Option<WokenBy>,
    Option<u32>,
    u64,
    u64,
    Option<u64>,
);

fn waker_rows(result: &QueryResult) -> Vec<WakerKey> {
    let Rows::Wakers(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    let key = |r: &WakerRow| {
        (
            r.state,
            r.woken_by,
            r.waker_tid,
            r.intervals,
            r.value,
            r.wakeup_latency_ns,
        )
    };
    rows.iter().map(key).collect()
}

#[test]
fn groups_waits_by_what_ended_them() {
    let result = run(
        &with_wakeups(),
        Some(&symbols()),
        &by_waker(Filter::default()),
    )
    .unwrap();
    assert_eq!((result.off_cpu_intervals, result.value), (6, 56));
    let (blocked, thread, interrupt) = (
        ThreadState::Blocked,
        Some(WokenBy::Thread),
        Some(WokenBy::Interrupt),
    );
    assert_eq!(
        waker_rows(&result),
        [
            (blocked, thread, Some(2), 2, 30, Some(13)),
            (blocked, interrupt, None, 1, 15, Some(5)),
            (ThreadState::Runnable, None, None, 1, 5, None),
            (ThreadState::Unknown, None, None, 1, 4, None),
            (blocked, None, None, 1, 2, None),
        ]
    );
    let Rows::Wakers(rows) = &result.rows else {
        unreachable!()
    };
    assert_eq!(rows[0].waker_name.as_deref(), Some("holder"));
    assert_eq!(rows[0].waker_pid, Some(1));
    assert_eq!(rows[0].share, 30.0 / 56.0);
}

#[test]
fn filters_pick_the_waits_not_their_wakers() {
    let under_leaf = Filter {
        under: vec!["leaf".into()],
        ..Filter::default()
    };
    let result = run(&with_wakeups(), Some(&symbols()), &by_waker(under_leaf)).unwrap();
    let thread = Some(WokenBy::Thread);
    assert_eq!(
        waker_rows(&result),
        [(ThreadState::Blocked, thread, Some(2), 1, 20, Some(5))]
    );
}

#[test]
fn a_wait_cut_before_its_wakeup_has_no_wakeup_latency() {
    let until_22 = Filter {
        to_ns: Some(22),
        ..Filter::default()
    };
    let result = run(&with_wakeups(), Some(&symbols()), &by_waker(until_22)).unwrap();
    let thread = Some(WokenBy::Thread);
    assert_eq!(
        waker_rows(&result),
        [
            (ThreadState::Blocked, thread, Some(2), 1, 12, Some(0)),
            (ThreadState::Unknown, None, None, 1, 4, None),
        ]
    );
}

#[test]
fn weighs_waker_stacks_by_the_waits_they_ended() {
    let query = Query {
        group_by: GroupBy::WakerFunction,
        ..by_waker(Filter::default())
    };
    let result = run(&with_wakeups(), Some(&symbols()), &query).unwrap();
    assert_eq!(result.value, 56);
    // Stack 2 ended 20 of it, stack 0 ended 10, and no stack the rest.
    assert_eq!(times(&result, "main"), (0, 30));
    assert_eq!(times(&result, "leaf"), (10, 10));
    assert_eq!(result.coverage.named_share, Some(10.0 / 56.0));
    assert_eq!(
        result.coverage.unnamed_by_origin[&Origin::Kernel],
        20.0 / 56.0
    );
    assert_eq!(result.coverage.no_stack_share, 26.0 / 56.0);

    let under_leaf = Query {
        filter: Filter {
            under: vec!["leaf".into()],
            ..Filter::default()
        },
        ..query
    };
    let result = run(&with_wakeups(), Some(&symbols()), &under_leaf).unwrap();
    assert_eq!(result.value, 20);
    assert_eq!(times(&result, "main"), (0, 20));
    let rows = function_rows(&result).iter();
    assert!(
        rows.into_iter()
            .all(|r| r.function.name.as_deref() != Some("leaf"))
    );
}

#[test]
fn groups_by_waker_only_time_off_cpu() {
    let recording = with_wakeups();
    for group_by in [GroupBy::Waker, GroupBy::WakerFunction] {
        for metric in [Metric::OnCPU, Metric::Wall] {
            let query = Query {
                group_by,
                metric,
                ..by_waker(Filter::default())
            };
            match run(&recording, Some(&symbols()), &query) {
                Err(Error::WakersOfOffCPU) => {}
                other => panic!("{other:?}"),
            }
        }
    }
}

#[test]
fn says_why_a_recording_has_no_wakeups() {
    let mut recording = with_off_cpu(recording());
    match run(&recording, Some(&symbols()), &by_waker(Filter::default())) {
        Err(Error::NoWakeups(reason)) => assert!(reason.contains("--no-wakeups"), "{reason}"),
        other => panic!("{other:?}"),
    }
    let stream = recording.manifest.streams.last_mut().unwrap();
    stream.missing_signals.push(MissingSignal {
        signal: Signal::Wakeups,
        reason: "needs root".into(),
    });
    match run(&recording, Some(&symbols()), &by_waker(Filter::default())) {
        Err(Error::NoWakeups(reason)) => assert_eq!(reason, "needs root"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn sorts_functions_and_modules_by_total_and_refuses_single_column_groupings() {
    let by_self = run(&recording(), Some(&symbols()), &query(10)).unwrap();
    assert_eq!(by_self.sort, Some(Sort::Self_));
    assert_eq!(
        function_rows(&by_self)[0].function.name.as_deref(),
        Some("leaf")
    );

    let by_total = run(
        &recording(),
        Some(&symbols()),
        &Query {
            sort: Sort::Total,
            ..query(10)
        },
    )
    .unwrap();
    assert_eq!(by_total.sort, Some(Sort::Total));
    assert_eq!(
        function_rows(&by_total)[0].function.name.as_deref(),
        Some("main")
    );

    let mut text = Vec::new();
    text::write_query(&mut text, &by_total).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("by function, sorted by total"), "{text}");

    let syscall_default = run(
        &recording(),
        Some(&symbols()),
        &Query {
            group_by: GroupBy::Syscall,
            ..query(10)
        },
    )
    .unwrap();
    assert_eq!(syscall_default.sort, None);

    let syscall_total = Query {
        group_by: GroupBy::Syscall,
        sort: Sort::Total,
        ..query(10)
    };
    assert!(matches!(
        run(&recording(), Some(&symbols()), &syscall_total),
        Err(Error::SortByTotalUnsupported)
    ));
}

#[test]
fn shows_short_file_paths_for_runtime_functions_in_text_output() {
    let mut recording = Recording::new(manifest());
    recording.mappings = vec![
        Mapping {
            pid: Some(1),
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            path: "/usr/lib/libsystem_c.dylib".into(),
            build_id: None,
            time_ns: None,
        },
        Mapping {
            pid: Some(1),
            start: 0x20000,
            end: 0x21000,
            file_offset: 0,
            path: "//anon".into(),
            build_id: None,
            time_ns: None,
        },
    ];
    recording.interpreted_code = vec![InterpretedCode {
        pid: 1,
        runtime: "bun".into(),
        address: 1,
        name: Some("jcs".into()),
        file: Some("/repo/src/blobs/jcs.ts".into()),
        first_line: None,
        first_column: None,
    }];
    let jit_name = "JS:*tick node:internal/timers:42:5";
    recording.jit_symbols = vec![JitSymbol {
        pid: 1,
        start: 0x20000,
        end: 0x20100,
        name: jit_name.into(),
    }];
    recording.frames = vec![
        frame(0x1010, Some(0)),
        Frame {
            origin: Origin::Interpreted,
            address: 0,
            mapping: None,
            file_offset: None,
            return_address: false,
            interpreted: Some(Interpreted {
                code: 0,
                line: None,
            }),
        },
        Frame {
            origin: Origin::Jit,
            address: 0x20010,
            mapping: Some(1),
            file_offset: None,
            return_address: false,
            interpreted: None,
        },
    ];
    // memcpy (leaf) <- jcs <- tick
    recording.stacks = vec![vec![0, 1, 2]];
    recording.samples = vec![sample(0, 10)];
    let symbols = Symbols {
        function_addresses: vec![Some(0x10), None, None],
        names: vec![
            Some(FrameName::Symbol("memcpy".into())),
            None,
            Some(FrameName::Symbol(jit_name.into())),
        ],
        inline: vec![Vec::new(); 3],
        sources: Vec::new(),
    };

    let result = run(&recording, Some(&symbols), &query(10)).unwrap();
    let mut query_text = Vec::new();
    text::write_query(&mut query_text, &result).unwrap();
    let query_text = String::from_utf8(query_text).unwrap();
    assert!(
        query_text.contains("jcs  blobs/jcs.ts [bun]"),
        "{query_text}"
    );
    assert!(
        query_text.contains("tick  node:internal/timers [node]"),
        "{query_text}"
    );
    assert!(
        query_text.contains("memcpy @0x10  libsystem_c.dylib"),
        "{query_text}"
    );

    let paths = call_paths::run(
        &recording,
        Some(&symbols),
        &call_paths::Query {
            function: "jcs".into(),
            metric: Metric::OnCPU,
            depth: 5,
            top: 10,
            filter: Filter::default(),
        },
    )
    .unwrap();
    let mut paths_text = Vec::new();
    text::write_call_paths(&mut paths_text, &paths).unwrap();
    let paths_text = String::from_utf8(paths_text).unwrap();
    assert!(
        paths_text.contains("jcs  blobs/jcs.ts [bun]"),
        "{paths_text}"
    );
    assert!(
        paths_text.contains("tick  node:internal/timers [node]"),
        "{paths_text}"
    );
    assert!(
        paths_text.contains("memcpy @0x10  libsystem_c.dylib"),
        "{paths_text}"
    );
}

#[test]
fn groups_by_source_file_and_falls_back_to_module() {
    let mut recording = Recording::new(manifest());
    recording.mappings = vec![
        Mapping {
            pid: Some(1),
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            path: "/usr/lib/libsystem_c.dylib".into(),
            build_id: None,
            time_ns: None,
        },
        Mapping {
            pid: Some(1),
            start: 0x20000,
            end: 0x21000,
            file_offset: 0,
            path: "//anon".into(),
            build_id: None,
            time_ns: None,
        },
    ];
    recording.interpreted_code = vec![
        InterpretedCode {
            pid: 1,
            runtime: "node".into(),
            address: 1,
            name: Some("".into()),
            file: Some("/repo/src/blobs/jcs.ts".into()),
            first_line: None,
            first_column: None,
        },
        InterpretedCode {
            pid: 1,
            runtime: "node".into(),
            address: 2,
            name: Some("serve".into()),
            file: Some("/repo/src/http/server.ts".into()),
            first_line: None,
            first_column: None,
        },
    ];
    let jit_name = "JS:*jcs /repo/src/blobs/jcs.ts:1:1";
    recording.jit_symbols = vec![JitSymbol {
        pid: 1,
        start: 0x20000,
        end: 0x20100,
        name: jit_name.into(),
    }];
    let interp = |code: u32| Frame {
        origin: Origin::Interpreted,
        address: 0,
        mapping: None,
        file_offset: None,
        return_address: false,
        interpreted: Some(Interpreted { code, line: None }),
    };
    let jit = Frame {
        origin: Origin::Jit,
        address: 0x20010,
        mapping: Some(1),
        file_offset: None,
        return_address: false,
        interpreted: None,
    };
    recording.frames = vec![jit, interp(0), interp(1), frame(0x1010, Some(0))];
    // Stack 0: interpreted closure -> JIT jcs -> serve (both closure & JIT in jcs.ts)
    // Stack 1: libsystem_c -> serve
    recording.stacks = vec![vec![1, 0, 2], vec![3, 2]];
    recording.samples = vec![sample(0, 7), sample(1, 3)];
    let symbols = Symbols {
        function_addresses: vec![None, None, None, Some(0x10)],
        names: vec![
            Some(FrameName::Symbol(jit_name.into())),
            None,
            None,
            Some(FrameName::Symbol("memcpy".into())),
        ],
        inline: vec![Vec::new(); 4],
        sources: Vec::new(),
    };

    let by_self = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::File,
            ..query(10)
        },
    )
    .unwrap();
    assert_eq!(by_self.sort, Some(Sort::Self_));
    let Rows::Files(rows): &Rows = &by_self.rows else {
        panic!("expected file rows: {:?}", by_self.rows);
    };
    let summary: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.file.as_deref(),
                r.module.as_deref(),
                r.origin,
                r.self_,
                r.total,
            )
        })
        .collect();
    // Interpreted closure and JIT jcs merge into one jcs.ts row with total=7 (not 14).
    assert_eq!(
        summary,
        [
            (Some("/repo/src/blobs/jcs.ts"), Some("[node]"), None, 7, 7),
            (
                None,
                Some("/usr/lib/libsystem_c.dylib"),
                Some(Origin::Binary),
                3,
                3
            ),
            (
                Some("/repo/src/http/server.ts"),
                Some("[node]"),
                None,
                0,
                10
            ),
        ]
    );

    let by_total = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::File,
            sort: Sort::Total,
            ..query(10)
        },
    )
    .unwrap();
    assert_eq!(by_total.sort, Some(Sort::Total));
    let Rows::Files(total_rows) = &by_total.rows else {
        panic!("expected file rows: {:?}", by_total.rows);
    };
    assert_eq!(
        total_rows[0].file.as_deref(),
        Some("/repo/src/http/server.ts")
    );

    let mut text = Vec::new();
    text::write_query(&mut text, &by_total).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("/repo/src/http/server.ts  [node]"), "{text}");
    assert!(text.contains("/repo/src/blobs/jcs.ts  [node]"), "{text}");
    assert!(text.contains("(no file)  libsystem_c.dylib"), "{text}");
}

#[test]
fn file_grouping_falls_back_to_line_info_and_normalizes_paths() {
    let mut recording = Recording::new(manifest());
    recording.mappings = vec![Mapping {
        pid: Some(1),
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        path: "/build/prog".into(),
        build_id: Some("aa".into()),
        time_ns: None,
    }];
    // Frame 0: inlined header via src/../inc/h.h, no decl_file (macOS without dSYM)
    // Frame 1: inlined header via src/x/../../inc/h.h, no decl_file, line=None (line 0)
    // Frame 2: function with decl_file=/p/src/main.c whose line is in /p/src/macro.h
    recording.frames = vec![
        frame(0x1010, Some(0)),
        frame(0x1020, Some(0)),
        frame(0x1030, Some(0)),
    ];
    // Stack 0: frame 0 -> frame 2 (weight 4)
    // Stack 1: frame 1 -> frame 2 (weight 6)
    recording.stacks = vec![vec![0, 2], vec![1, 2]];
    recording.samples = vec![sample(0, 4), sample(1, 6)];
    let symbols = Symbols {
        function_addresses: vec![Some(0x10), Some(0x20), Some(0x30)],
        names: vec![
            Some(FrameName::Symbol("a".into())),
            Some(FrameName::Symbol("b".into())),
            Some(FrameName::Symbol("main".into())),
        ],
        inline: vec![
            vec![
                InlineFrame {
                    function: Some("helper".into()),
                    file: Some("/p/src/../inc/h.h".into()),
                    line: Some(5),
                    decl_file: None,
                    decl_line: None,
                },
                InlineFrame {
                    function: Some("a".into()),
                    file: Some("/p/src/a.c".into()),
                    line: Some(10),
                    decl_file: None,
                    decl_line: None,
                },
            ],
            vec![
                InlineFrame {
                    function: Some("helper".into()),
                    file: Some("/p/src/x/../../inc/h.h".into()),
                    line: None,
                    decl_file: None,
                    decl_line: None,
                },
                InlineFrame {
                    function: Some("b".into()),
                    file: Some("/p/src/x/./b.c".into()),
                    line: Some(20),
                    decl_file: None,
                    decl_line: None,
                },
            ],
            vec![InlineFrame {
                function: Some("main".into()),
                file: Some("/p/src/macro.h".into()),
                line: Some(3),
                decl_file: Some("/p/src/main.c".into()),
                decl_line: Some(1),
            }],
        ],
        sources: Vec::new(),
    };

    let result = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::File,
            ..query(10)
        },
    )
    .unwrap();
    let Rows::Files(rows) = &result.rows else {
        panic!("expected file rows: {:?}", result.rows);
    };
    let summary: Vec<_> = rows
        .iter()
        .map(|r| (r.file.as_deref(), r.origin, r.self_, r.total))
        .collect();
    assert_eq!(
        summary,
        [
            (Some("/p/inc/h.h"), None, 10, 10),
            (Some("/p/src/main.c"), None, 0, 10),
            (Some("/p/src/x/b.c"), None, 0, 6),
            (Some("/p/src/a.c"), None, 0, 4),
        ]
    );

    let mut text = Vec::new();
    text::write_query(&mut text, &result).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("/p/inc/h.h  prog"), "{text}");
    assert!(text.contains("/p/src/x/b.c  prog"), "{text}");
}

#[test]
fn roots_query_at_a_function_and_trims_callers() {
    // Stacks in recording():
    //   0: [leaf, recurse, recurse, main] (weight 8)
    //   1: [fun_40, main]                 (weight 1)
    //   2: [kernel, main]                 (weight 1)
    let result = run(
        &recording(),
        Some(&symbols()),
        &Query {
            sort: Sort::Total,
            root: Some("recurse".into()),
            ..query(10)
        },
    )
    .unwrap();
    assert_eq!(result.value, 8);
    assert_eq!(result.root_share, Some(0.8));
    assert_eq!(
        result.root.as_ref().and_then(|f| f.name.as_deref()),
        Some("recurse")
    );
    let names: Vec<_> = function_rows(&result)
        .iter()
        .map(|r| (r.function.name.as_deref(), r.self_, r.total))
        .collect();
    // `main` (caller above `recurse`) is trimmed out; `recurse` and `leaf` stay.
    assert_eq!(names, [(Some("leaf"), 8, 8), (Some("recurse"), 0, 8)]);

    let mut text = Vec::new();
    text::write_query(&mut text, &result).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("by function, sorted by total"), "{text}");
    assert!(
        text.contains("from recurse @0x20  app (80.0% of time)"),
        "{text}"
    );

    // Unsupported groupings refuse --root.
    assert!(matches!(
        run(
            &recording(),
            Some(&symbols()),
            &Query {
                group_by: GroupBy::Syscall,
                root: Some("recurse".into()),
                ..query(10)
            }
        ),
        Err(Error::RootUnsupported)
    ));
    assert!(matches!(
        run(
            &with_wakeups(),
            Some(&symbols()),
            &Query {
                group_by: GroupBy::WakerFunction,
                root: Some("main".into()),
                ..by_waker(Filter::default())
            }
        ),
        Err(Error::RootUnsupported)
    ));

    // Rooting at a runtime helper frame (whose caller is the interpreted
    // function `own()` would pick) keeps self time inside the kept subtree.
    let mut rt_rec = Recording::new(manifest());
    rt_rec.mappings.push(Mapping {
        pid: Some(1),
        start: 0x1000,
        end: 0x2000,
        file_offset: 0,
        path: "/usr/bin/python3.12".into(),
        build_id: None,
        time_ns: None,
    });
    rt_rec.interpreted_code.push(InterpretedCode {
        pid: 1,
        runtime: "python".into(),
        address: 1,
        name: Some("work".into()),
        file: Some("/app/x.py".into()),
        first_line: Some(1),
        first_column: None,
    });
    rt_rec.frames = vec![
        frame(0x1010, Some(0)),
        Frame {
            origin: Origin::Interpreted,
            address: 0,
            mapping: None,
            file_offset: None,
            return_address: false,
            interpreted: Some(Interpreted {
                code: 0,
                line: None,
            }),
        },
    ];
    rt_rec.stacks = vec![vec![0, 1]];
    rt_rec.samples = vec![sample(0, 5)];
    let rt_syms = Symbols {
        function_addresses: vec![Some(0x10), None],
        names: vec![
            Some(FrameName::Symbol("_PyEval_EvalFrameDefault".into())),
            None,
        ],
        inline: vec![Vec::new(); 2],
        sources: Vec::new(),
    };
    let rt_res = run(
        &rt_rec,
        Some(&rt_syms),
        &Query {
            root: Some("_PyEval_EvalFrameDefault".into()),
            ..query(10)
        },
    )
    .unwrap();
    let rt_rows: Vec<_> = function_rows(&rt_res)
        .iter()
        .map(|r| (r.function.name.as_deref(), r.self_, r.total))
        .collect();
    assert_eq!(rt_rows, [(Some("_PyEval_EvalFrameDefault"), 5, 5)]);
}

#[test]
fn filters_query_rows_by_module_and_file_without_changing_shares() {
    let mut recording = Recording::new(manifest());
    recording.mappings = vec![
        Mapping {
            pid: Some(1),
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            path: "/opt/homebrew/bin/bun".into(),
            build_id: None,
            time_ns: None,
        },
        Mapping {
            pid: Some(1),
            start: 0x3000,
            end: 0x4000,
            file_offset: 0,
            path: "/usr/lib/libsystem_c.dylib".into(),
            build_id: None,
            time_ns: None,
        },
    ];
    recording.interpreted_code = vec![
        InterpretedCode {
            pid: 1,
            runtime: "bun".into(),
            address: 1,
            name: Some("jcs".into()),
            file: Some("/repo/packages/core/src/blobs/jcs.ts".into()),
            first_line: None,
            first_column: None,
        },
        InterpretedCode {
            pid: 1,
            runtime: "bun".into(),
            address: 2,
            name: Some("serve".into()),
            file: Some("/repo/packages/http/src/server.ts".into()),
            first_line: None,
            first_column: None,
        },
    ];
    let interp = |code: u32| Frame {
        origin: Origin::Interpreted,
        address: 0,
        mapping: None,
        file_offset: None,
        return_address: false,
        interpreted: Some(Interpreted { code, line: None }),
    };
    recording.frames = vec![
        frame(0x3010, Some(1)),
        interp(0),
        interp(1),
        frame(0x1010, Some(0)),
    ];
    // Stack 0: memcpy (libsystem_c) -> jcs ([bun]) -> serve ([bun]) -> EventLoop (bun)
    // Stack 1: EventLoop (bun)
    recording.stacks = vec![vec![0, 1, 2, 3], vec![3]];
    recording.samples = vec![sample(0, 8), sample(1, 2)];
    let symbols = Symbols {
        function_addresses: vec![Some(0x10), None, None, Some(0x10)],
        names: vec![
            Some(FrameName::Symbol("memcpy".into())),
            None,
            None,
            Some(FrameName::Symbol("EventLoop".into())),
        ],
        inline: vec![
            Vec::new(),
            Vec::new(),
            Vec::new(),
            // No decl_file (like macOS without dSYM), with unnormalized line file.
            vec![InlineFrame {
                function: Some("EventLoop".into()),
                file: Some("/bun/src/../runtime/loop.cpp".into()),
                line: Some(42),
                decl_file: None,
                decl_line: None,
            }],
        ],
        sources: Vec::new(),
    };

    // `--module "[bun]"` matches `[bun]` JS rows and NOT `/opt/homebrew/bin/bun`,
    // while keeping shares out of all 10 ns.
    let bun_files = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::File,
            sort: Sort::Total,
            modules: vec!["[bun]".into()],
            top: 1,
            ..query(10)
        },
    )
    .unwrap();
    assert_eq!(bun_files.value, 10);
    assert_eq!(bun_files.rows_omitted, 1);
    let Rows::Files(rows) = &bun_files.rows else {
        panic!("expected file rows: {:?}", bun_files.rows);
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].file.as_deref(),
        Some("/repo/packages/core/src/blobs/jcs.ts")
    );
    assert_eq!(rows[0].total, 8);
    assert!((rows[0].total_share - 0.8).abs() < 1e-9);

    let mut text = Vec::new();
    text::write_query(&mut text, &bun_files).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("showing rows: module [bun]"), "{text}");

    // `--module bun` matches `/opt/homebrew/bin/bun` by basename, not `[bun]`.
    let native_bun = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::Module,
            modules: vec!["bun".into()],
            ..query(10)
        },
    )
    .unwrap();
    let mods: Vec<_> = module_rows(&native_bun)
        .iter()
        .map(|r| r.module.as_deref())
        .collect();
    assert_eq!(mods, [Some("/opt/homebrew/bin/bun")]);

    // Patterns without `/` match only the basename (not parent directories),
    // unless they start with `*` or contain `:`.
    let no_dir_match = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::Module,
            modules: vec!["homebrew*".into()],
            ..query(10)
        },
    )
    .unwrap();
    assert!(no_dir_match.rows.is_empty());

    let no_file_dir_match = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::File,
            files: vec!["blobs*".into()],
            ..query(10)
        },
    )
    .unwrap();
    assert!(no_file_dir_match.rows.is_empty());

    let star_full_path = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::File,
            files: vec!["*blobs*".into()],
            ..query(10)
        },
    )
    .unwrap();
    assert!(!star_full_path.rows.is_empty());

    // `--file` matches normalized fallback line-info files on GroupBy::Function
    // even when decl_file is None, and relative multi-segment patterns match
    // at `/` segment boundaries (like short paths copied from text output).
    let loop_fn = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::Function,
            files: vec!["runtime/loop.cpp".into()],
            ..query(10)
        },
    )
    .unwrap();
    let fn_names: Vec<_> = function_rows(&loop_fn)
        .iter()
        .map(|r| r.function.name.as_deref())
        .collect();
    assert_eq!(fn_names, [Some("EventLoop")]);

    let short_path = run(
        &recording,
        Some(&symbols),
        &Query {
            group_by: GroupBy::Function,
            files: vec!["blobs/jcs.ts".into()],
            ..query(10)
        },
    )
    .unwrap();
    assert_eq!(
        function_rows(&short_path)
            .iter()
            .map(|r| r.function.name.as_deref())
            .collect::<Vec<_>>(),
        [Some("jcs")]
    );

    // Partial segment names and anchored absolute paths that don't match full
    // path return empty rows and print a hint in text output.
    for pattern in ["lobs/jcs.ts", "/blobs/jcs.ts"] {
        let empty = run(
            &recording,
            Some(&symbols),
            &Query {
                group_by: GroupBy::Function,
                files: vec![pattern.into()],
                ..query(10)
            },
        )
        .unwrap();
        assert!(empty.rows.is_empty(), "{pattern}");
        let mut out = Vec::new();
        text::write_query(&mut out, &empty).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("(no rows matched)"), "{pattern}: {out}");
    }

    // Refuses unsupported groupings.
    assert!(matches!(
        run(
            &recording,
            Some(&symbols),
            &Query {
                group_by: GroupBy::Syscall,
                modules: vec!["[bun]".into()],
                ..query(10)
            }
        ),
        Err(Error::ModuleFilterUnsupported)
    ));
    assert!(matches!(
        run(
            &recording,
            Some(&symbols),
            &Query {
                group_by: GroupBy::Module,
                files: vec!["*.ts".into()],
                ..query(10)
            }
        ),
        Err(Error::FileFilterUnsupported)
    ));
}
