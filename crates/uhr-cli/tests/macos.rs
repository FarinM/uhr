//! End to end on macOS, with uhr's own sampler: needs a C compiler, and
//! for the frames of runtimes, Python 3.11 to 3.15, Node 20 to 26 and
//! Bun 1.2 to 1.5 outside the directories System Integrity Protection protects,
//! as Homebrew installs them. The test of a runtime that is missing checks
//! nothing. `uhr doctor` shows what is missing.
#![cfg(target_os = "macos")]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use serde_json::Value;

use common::runtimes::{
    self, bun, bun_whose_promises_say_who_waits, has_python, has_the_functions_that_waited, node,
    runtime_function,
};
use common::{
    Bystander, PROGRAMS, compile, compile_with_debug_info, functions, json, manifest, require,
    scratch, uhr, uhr_as_root, uhr_fails,
};

fn record(recording: &Path, command: &[&str]) {
    common::record(recording, &[], command);
}

fn rows(result: &Value) -> &[Value] {
    result["rows"].as_array().unwrap()
}

fn row<'a>(result: &'a Value, function: &str) -> &'a Value {
    rows(result)
        .iter()
        .find(|r| r["function"] == function)
        .unwrap_or_else(|| panic!("no row for {function} in {result:#}"))
}

/// The functions of a recording by their user time. Interrupts are kernel
/// time of the thread they stop, without a stack while it computes, and how
/// long they take depends on the machine, a virtual one above all.
fn user_functions(recording: &Path) -> Value {
    json(&[
        "query",
        recording.to_str().unwrap(),
        "--group-by",
        "function",
        "--mode",
        "user",
        "--top",
        "1000",
    ])
}

fn share(result: &Value, function: &str, kind: &str) -> f64 {
    row(result, function)[kind].as_f64().unwrap()
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Records with `args`, which attach to a process, as root: uhr is, or sudo
/// makes it. `false`, having skipped, where neither can be.
fn attach(args: &[&str], recording: &Path) -> bool {
    if is_root() {
        uhr(args);
    } else if require::root() {
        uhr_as_root(args, recording);
    } else {
        return false;
    }
    true
}

#[test]
fn finds_the_hot_function_with_its_share() {
    let dir = scratch("macos_finds_the_hot_function");
    let program = dir.join("cpu_bound");
    compile_with_debug_info("cpu_bound", &program, "-O2");
    let recording = dir.join("rec");
    record(&recording, &[program.to_str().unwrap(), "400"]);
    let path = recording.to_str().unwrap();

    let result = user_functions(&recording);
    let hot = share(&result, "hot", "self_share");
    let warm = share(&result, "warm", "self_share");
    // A virtual machine can wake uhr so late that it takes a third of its
    // samples, which moves the split by a few points from run to run.
    let split = hot / (hot + warm);
    assert!(hot + warm > 0.9, "hot {hot}, warm {warm}: {result:#}");
    assert!((0.7..0.9).contains(&split), "hot gets {split} of the two");
    // All their stacks reach main, and dyld's start, which calls it and is
    // named from the names the recording saved of the system's code.
    let main = share(&result, "main", "total_share");
    let start = share(&result, "start", "total_share");
    assert!(main >= hot + warm - 0.01, "main {main}: {result:#}");
    assert!(start >= main - 0.01, "start {start}: {result:#}");
    let named = result["coverage"]["named_share"].as_f64().unwrap();
    assert!(
        named > 0.95,
        "only {named} of the time is in named functions"
    );

    // Lines come from the dSYM the compiler made beside the program.
    let lines = json(&["query", path, "--group-by", "line"]);
    let hot_line = rows(&lines)
        .iter()
        .find(|r| r["function"] == "hot")
        .unwrap();
    assert!(
        hot_line["file"]
            .as_str()
            .is_some_and(|f| f.ends_with("cpu_bound.c")),
        "{hot_line:#}"
    );

    let manifest = manifest(&recording);
    assert_eq!(manifest["platform"]["os"], "macos");
    let stream = &manifest["streams"][0];
    assert_eq!(stream["collector"]["name"], "mach");
    assert_eq!(stream["coverage"]["stacks"]["unwinding"], "unwind_tables");
    let missing: Vec<&str> = stream["missing_signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["signal"].as_str().unwrap())
        .collect();
    assert!(missing.contains(&"kernel_stacks"), "{missing:?}");
    assert_eq!(manifest["target"]["exit"]["code"], 0);
}

#[test]
#[cfg(target_arch = "aarch64")]
fn a_function_with_a_frame_but_no_unwind_tables_has_its_caller_once() {
    let dir = scratch("macos_asm_frame");
    let program = dir.join("asm_frame");
    compile("asm_frame", &program, "-O2");
    let recording = dir.join("rec");
    record(&recording, &[program.to_str().unwrap()]);
    let path = recording.to_str().unwrap();

    let paths = json(&["call-paths", path, "--function", "spin", "--depth", "3"]);
    assert!(paths["total_share"].as_f64().unwrap() > 0.9, "{paths:#}");
    let callers: Vec<&str> =
        std::iter::successors(paths["callers"].get(0), |node| node["children"].get(0))
            .map(|node| node["function"].as_str().unwrap())
            .collect();
    assert_eq!(callers, ["caller", "main", "start"], "{paths:#}");
}

#[test]
fn a_blocked_threads_time_off_cpu_is_under_its_wait() {
    let dir = scratch("macos_a_blocked_thread");
    let program = dir.join("nap_and_join");
    compile("nap_and_join", &program, "-O2");
    let recording = dir.join("rec");
    record(&recording, &[program.to_str().unwrap()]);
    let path = recording.to_str().unwrap();

    let main = ["--thread", "nap_and_join"];
    let mut args = vec![
        "query",
        path,
        "--group-by",
        "function",
        "--metric",
        "off-cpu",
    ];
    args.extend(main);
    let result = json(&args);
    // It sleeps about 0.3 s, then waits as long for the thread it joins.
    let nap = share(&result, "nap", "total_share");
    let join = share(&result, "join", "total_share");
    assert!(nap + join > 0.9, "nap {nap}, join {join}");
    assert!((0.35..=0.65).contains(&nap), "nap has {nap}");
    assert!((0.35..=0.65).contains(&join), "join has {join}");

    let mut args = vec![
        "query",
        path,
        "--group-by",
        "syscall",
        "--metric",
        "off-cpu",
    ];
    args.extend(main);
    let syscalls = json(&args);
    let slept = rows(&syscalls)
        .iter()
        .find(|r| r["syscall"] == "semwait_signal")
        .unwrap_or_else(|| panic!("no semwait_signal in {syscalls:#}"));
    assert!(slept["share"].as_f64().unwrap() > 0.35, "{slept:#}");

    // The thread it joins has the process's name too, as it gave itself
    // none, but started during the capture.
    let overview = json(&["overview", path]);
    let thread = overview["threads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["start_ns"].is_null())
        .unwrap();
    let blocked = thread["blocked_share"].as_f64().unwrap();
    assert!(blocked > 0.8, "the main thread was blocked for {blocked}");
}

#[test]
fn cpu_time_before_a_wait_is_not_in_the_wait() {
    let dir = scratch("macos_bursts");
    let program = dir.join("bursts");
    compile("bursts", &program, "-O2");
    let recording = dir.join("rec");
    record(&recording, &[program.to_str().unwrap()]);
    let path = recording.to_str().unwrap();

    // Polls find it asleep more often than computing.
    let user = json(&[
        "query",
        path,
        "--group-by",
        "function",
        "--mode",
        "user",
        "--top",
        "100",
    ]);
    // Check total_share so clock_gettime inside burst() does not eat into its
    // share on slower VMs; usleep / __semwait_signal are siblings of burst().
    let burst = share(&user, "burst", "total_share");
    assert!(burst > 0.9, "burst has {burst} of the user time");
    let slept = rows(&user)
        .iter()
        .find(|r| r["function"] == "__semwait_signal")
        .map_or(0.0, |r| r["self_share"].as_f64().unwrap());
    assert!(slept < 0.02, "the sleep has {slept} of the user time");
    let without = user["coverage"]["no_stack_share"].as_f64().unwrap();
    assert!(without < 0.02, "{without} of the user time has no stack");
}

#[test]
fn time_in_a_page_fault_is_under_the_code_that_faulted() {
    let dir = scratch("macos_faults");
    let program = dir.join("faults");
    compile("faults", &program, "-O2");
    let recording = dir.join("rec");
    record(&recording, &[program.to_str().unwrap()]);
    let path = recording.to_str().unwrap();

    let kernel = json(&[
        "query",
        path,
        "--group-by",
        "function",
        "--mode",
        "kernel",
        "--top",
        "100",
    ]);
    // Its faults have about four fifths of it, which polls in a syscall
    // alone would put in the syscall the thread is next found in.
    let touch = share(&kernel, "touch", "self_share");
    assert!(touch > 0.6, "touch has {touch} of the kernel time");
    let unmapping = rows(&kernel)
        .iter()
        .find(|r| r["function"] == "__munmap")
        .map_or(0.0, |r| r["self_share"].as_f64().unwrap());
    assert!(unmapping < 0.4, "munmap has {unmapping} of the kernel time");
    let without = kernel["coverage"]["no_stack_share"].as_f64().unwrap();
    assert!(without < 0.02, "{without} of the kernel time has no stack");
}

#[test]
fn follows_a_child_through_its_fork_and_its_exec() {
    let dir = scratch("macos_follows_a_child");
    let program = dir.join("spawns");
    compile("spawns", &program, "-O2");
    let recording = dir.join("rec");
    record(&recording, &[program.to_str().unwrap()]);
    let path = recording.to_str().unwrap();

    let result = json(&["query", path, "--group-by", "function"]);
    for function in ["before_exec", "after_exec"] {
        let share = share(&result, function, "self_share");
        assert!((0.4..=0.6).contains(&share), "{function} has {share}");
    }
    // The parent, and the child before and after its exec.
    let overview = json(&["overview", path]);
    let processes = overview["processes"].as_array().unwrap();
    assert_eq!(processes.len(), 3, "{processes:#?}");
}

#[test]
fn refuses_a_program_the_system_protects() {
    let dir = scratch("macos_refuses_a_protected_program");
    let recording = dir.join("rec");
    let stderr = uhr_fails(&[
        "record",
        "-o",
        recording.to_str().unwrap(),
        "--",
        "/bin/sleep",
        "0",
    ]);
    assert!(stderr.contains("System Integrity Protection"), "{stderr}");
    assert!(!recording.exists());
}

#[test]
fn attaches_to_a_running_program() {
    let dir = scratch("macos_attaches");
    let program = dir.join("cpu_bound");
    compile("cpu_bound", &program, "-O2");
    let target = Bystander::start(Command::new(&program).arg("100000"));
    let pid = target.id().to_string();
    let recording = dir.join("rec");
    let args = [
        "record",
        "-o",
        recording.to_str().unwrap(),
        "--pid",
        &pid,
        "--duration",
        "1s",
    ];
    if !is_root() {
        let stderr = uhr_fails(&args);
        assert!(stderr.contains("sudo"), "{stderr}");
    }
    let attached = attach(&args, &recording);
    drop(target);
    if !attached {
        return;
    }
    let result = json(&[
        "query",
        recording.to_str().unwrap(),
        "--group-by",
        "function",
    ]);
    assert_eq!(rows(&result)[0]["function"], "hot");
    let manifest = manifest(&recording);
    assert_eq!(manifest["target"]["launched"], false);
    assert!(manifest["target"]["runtime_support"].is_null());
    // Still running when the duration ended.
    assert!(manifest["target"]["exit"].is_null());
}

/// The newest `python3` whose frames uhr reads.
fn python() -> Option<PathBuf> {
    runtimes::pythons().pop().map(|(_, python)| python)
}

/// What the stream says of the interpreters whose frames it read.
fn interpreters(recording: &Path) -> Vec<Value> {
    let manifest = manifest(recording);
    manifest["streams"][0]["coverage"]["stacks"]["interpreters"]
        .as_array()
        .unwrap()
        .clone()
}

/// That `program` of `runtime` spent its time as jit.py does: hot() does
/// four times the work of warm(), all under work().
fn has_the_split_of(recording: &str, runtime: &str, program: &str) {
    let rows = functions(recording);
    runtimes::splits_hot_and_warm(&rows, runtime, program);
    let total = |name| {
        runtime_function(&rows, runtime, name)["total_share"]
            .as_f64()
            .unwrap()
    };
    let work = runtime_function(&rows, runtime, "work");
    assert!(
        total("work") >= total("hot") + total("warm") - 0.01,
        "{work}"
    );
}

/// That every walk of `runtime`'s frames read them, and all but a share
/// `unread` of their code. A process that starts frees code, and V8's
/// garbage collector moves it, before uhr reads it.
fn read_the_frames(recording: &Path, runtime: &str, unread: f64) {
    let walked = interpreters(recording);
    let walks = walked
        .iter()
        .find(|w| w["runtime"] == runtime)
        .unwrap_or_else(|| panic!("no walks of {runtime} in {walked:?}"));
    let frames = walks["frames"].as_u64().unwrap();
    assert!(frames > 0, "{walks}");
    assert_eq!(walks["failed"], 0, "{walks}");
    let missed = walks["unread_frames"].as_u64().unwrap();
    assert!(missed as f64 <= unread * frames as f64, "{walks}");
}

#[test]
fn reads_the_frames_of_python() {
    let Some(python) = python() else {
        return;
    };
    let dir = scratch("macos_python");
    let recording = dir.join("rec");
    let program = format!("{PROGRAMS}/jit.py");
    record(&recording, &[python.to_str().unwrap(), &program, "50"]);
    has_the_split_of(recording.to_str().unwrap(), "python", "jit.py");
    read_the_frames(&recording, "python", 0.01);
}

#[test]
fn puts_python_frames_around_the_native_code_they_call() {
    let Some(python) = python() else {
        return;
    };
    let dir = scratch("macos_python_callback");
    let recording = dir.join("rec");
    let program = format!("{PROGRAMS}/callback.py");
    record(&recording, &[python.to_str().unwrap(), &program, "60"]);
    let path = recording.to_str().unwrap();
    // sort() calls qsort(), which calls compare(). Of libc's functions
    // named so, the one that does.
    let rows = functions(path);
    let qsort = rows
        .iter()
        .filter(|r| r["function"].as_str().is_some_and(|f| f.contains("qsort")))
        .max_by(|a, b| {
            let total = |row: &Value| row["total_share"].as_f64().unwrap();
            total(a).total_cmp(&total(b))
        })
        .unwrap_or_else(|| panic!("no qsort in {rows:#?}"));
    let paths = json(&[
        "call-paths",
        path,
        "--function",
        qsort["id"].as_str().unwrap(),
        "--mode",
        "user",
        "--depth",
        "20",
        "--top",
        "20",
    ]);
    assert!(has_python(&paths["callers"], "sort"), "{paths}");
    assert!(!has_python(&paths["callers"], "compare"), "{paths}");
    assert!(has_python(&paths["callees"], "compare"), "{paths}");
}

#[test]
fn reads_python_frames_when_attached() {
    let Some(python) = python() else {
        return;
    };
    let dir = scratch("macos_python_attached");
    let program = format!("{PROGRAMS}/jit.py");
    let target = Bystander::start(Command::new(&python).args([&program, "300"]));
    thread::sleep(Duration::from_millis(300));
    let pid = target.id().to_string();
    let recording = dir.join("rec");
    let args = [
        "record",
        "-o",
        recording.to_str().unwrap(),
        "--pid",
        &pid,
        "--duration",
        "1s",
    ];
    let attached = attach(&args, &recording);
    drop(target);
    if !attached {
        return;
    }
    let path = recording.to_str().unwrap();
    let rows = functions(path);
    for name in ["hot", "warm", "work"] {
        runtime_function(&rows, "python", name);
    }
    read_the_frames(&recording, "python", 0.0);
}

#[test]
fn reads_the_frames_of_node() {
    let Some(node) = node() else {
        return;
    };
    let dir = scratch("macos_node");
    let recording = dir.join("rec");
    let program = format!("{PROGRAMS}/jit.js");
    record(&recording, &[node.to_str().unwrap(), &program, "50"]);
    has_the_split_of(recording.to_str().unwrap(), "node", "jit.js");
    read_the_frames(&recording, "node", 0.01);
}

#[test]
fn reads_the_frames_of_bun() {
    let Some(bun) = bun() else {
        return;
    };
    let dir = scratch("macos_bun");
    let recording = dir.join("rec");
    let program = format!("{PROGRAMS}/jit.js");
    record(&recording, &[bun.to_str().unwrap(), &program, "100"]);
    has_the_split_of(recording.to_str().unwrap(), "bun", "jit.js");
    read_the_frames(&recording, "bun", 0.01);
}

/// That each of the `count` functions of reuse.py or reuse.js, which
/// `runtime` made one at a time and freed before the next, has its share of
/// their time: its code can be where that of one before was, whose name would
/// take all of it. Each runs for 300 ms, as a busy virtual machine can stop
/// uhr for 100, whose time then goes to what runs next.
fn names_each_function_made_in_turn(runtime: &Path, name: &str, program: &str, count: usize) {
    let dir = scratch(&format!("macos_{name}_reuse"));
    let recording = dir.join("rec");
    let program = format!("{PROGRAMS}/{program}");
    record(&recording, &[runtime.to_str().unwrap(), &program, "300"]);
    let result = user_functions(&recording);
    let shares: Vec<f64> = (0..count)
        .map(|i| {
            runtime_function(rows(&result), name, &format!("gen_{i}"))["total_share"]
                .as_f64()
                .unwrap()
        })
        .collect();
    let all: f64 = shares.iter().sum();
    assert!(all > 0.5, "{shares:?}");
    let even = all / count as f64;
    for share in &shares {
        assert!((0.4 * even..1.6 * even).contains(share), "{shares:?}");
    }
}

#[test]
fn names_code_put_where_a_runtime_kept_other_code() {
    if let Some(python) = python() {
        names_each_function_made_in_turn(&python, "python", "reuse.py", 6);
    }
    if let Some(node) = node() {
        names_each_function_made_in_turn(&node, "node", "reuse.js", 8);
    }
    if let Some(bun) = bun() {
        names_each_function_made_in_turn(&bun, "bun", "reuse.js", 8);
    }
}

/// Records await.js run by `runtime`, whose functions that waited must
/// have the time the one they waited for worked.
fn names_the_functions_that_waited(runtime: &Path, name: &str) {
    let dir = scratch(&format!("macos_{name}_await"));
    let recording = dir.join("rec");
    let program = format!("{PROGRAMS}/await.js");
    record(&recording, &[runtime.to_str().unwrap(), &program, "60"]);
    has_the_functions_that_waited(recording.to_str().unwrap(), name);
}

#[test]
fn names_the_functions_that_wait_for_one() {
    if let Some(node) = node() {
        names_the_functions_that_waited(&node, "node");
    }
    if let Some(bun) = bun_whose_promises_say_who_waits() {
        names_the_functions_that_waited(&bun, "bun");
    }
}
