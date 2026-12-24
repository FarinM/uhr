mod common;

use uhr_core::filter::Filter;
use uhr_core::metric::Metric;
use uhr_core::query::{GroupBy, Query, Rows, Sort, run};
use uhr_core::recording::*;

use common::{frame, manifest, name, sample};

/// Each sample has a distinct power of two as its CPU time, so the total
/// says which samples passed.
fn recording() -> Recording {
    let manifest = Manifest {
        start_ns: Some(1_000),
        end_ns: Some(3_000),
        ..manifest()
    };
    Recording {
        thread_names: vec![
            name(1, None, "app"),
            name(2, Some(1_050), "app"),
            name(2, Some(1_200), "worker-1"),
        ],
        frames: vec![frame(Origin::Unresolved, 0x10)],
        stacks: vec![vec![0]],
        samples: vec![
            sample(1, 1, 1_000, Mode::User, 1),
            sample(1, 2, 1_500, Mode::User, 2),
            sample(1, 2, 1_100, Mode::Kernel, 4),
            sample(2, 3, 3_000, Mode::Kernel, 8),
            sample(1, 2, 2_000, Mode::User, 16),
        ],
        ..Recording::new(manifest)
    }
}

fn cpu_ns(recording: &Recording, filter: Filter) -> u64 {
    let query = Query {
        group_by: GroupBy::Function,
        sort: Sort::Self_,
        root: None,
        modules: Vec::new(),
        files: Vec::new(),
        top: 10,
        metric: Metric::OnCPU,
        filter,
    };
    let result = run(recording, None, &query).unwrap();
    let Rows::Functions(rows) = &result.rows else {
        panic!("rows of another grouping: {:?}", result.rows)
    };
    let self_ns: u64 = rows.iter().map(|r| r.self_).sum();
    assert_eq!(self_ns, result.value);
    result.value
}

#[test]
fn an_empty_filter_keeps_everything() {
    assert!(Filter::default().is_empty());
    assert_eq!(cpu_ns(&recording(), Filter::default()), 31);
}

#[test]
fn filters_by_process_thread_and_mode() {
    let recording = recording();
    let pids = Filter {
        pids: vec![1],
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, pids), 23);
    let tids = Filter {
        tids: vec![1, 3],
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, tids), 9);
    let kernel = Filter {
        modes: vec![Mode::Kernel],
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, kernel), 12);
}

#[test]
fn every_list_has_to_match() {
    let filter = Filter {
        pids: vec![1],
        modes: vec![Mode::User],
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording(), filter), 19);
}

#[test]
fn matches_the_thread_name_at_sample_time() {
    let recording = recording();
    let workers = Filter {
        thread_names: vec!["worker-*".into()],
        ..Filter::default()
    };
    assert_eq!(
        cpu_ns(&recording, workers),
        18,
        "not the sample from before the rename"
    );
    let app = Filter {
        thread_names: vec!["app".into()],
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, app), 5);
    let either = Filter {
        thread_names: vec!["app".into(), "w*".into()],
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, either), 23, "pid 2 has no known name");
}

#[test]
fn time_ranges_are_offsets_from_the_start_and_end_exclusive() {
    let recording = recording();
    let range = Filter {
        from_ns: Some(500),
        to_ns: Some(1_000),
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, range), 2);
    let from = Filter {
        from_ns: Some(1_000),
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, from), 24);
    let to = Filter {
        to_ns: Some(100),
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, to), 1);
}

#[test]
fn time_ranges_match_nothing_without_a_start() {
    let mut recording = recording();
    recording.manifest.start_ns = None;
    let from = Filter {
        from_ns: Some(0),
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, from), 0);
}

#[test]
fn reused_tid_does_not_inherit_dead_threads_name() {
    let manifest = Manifest {
        start_ns: Some(1_000),
        end_ns: Some(3_000),
        ..manifest()
    };
    let recording = Recording {
        threads: vec![
            Thread {
                pid: 1,
                tid: 2,
                parent_pid: None,
                parent_tid: None,
                start_ns: None,
                end_ns: Some(1_500),
                main: false,
            },
            Thread {
                pid: 1,
                tid: 2,
                parent_pid: Some(1),
                parent_tid: Some(1),
                start_ns: Some(2_000),
                end_ns: None,
                main: false,
            },
        ],
        thread_names: vec![name(2, Some(1_000), "alpha")],
        frames: vec![frame(Origin::Unresolved, 0x10)],
        stacks: vec![vec![0]],
        samples: vec![
            sample(1, 2, 1_200, Mode::User, 4),
            sample(1, 2, 2_200, Mode::User, 8),
        ],
        ..Recording::new(manifest)
    };
    let alpha = Filter {
        thread_names: vec!["alpha".into()],
        ..Filter::default()
    };
    assert_eq!(cpu_ns(&recording, alpha), 4);
}
