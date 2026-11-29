//! End to end: uhr's eBPF programs reading the frames of CPython, V8,
//! JavaScriptCore, CRuby, PHP, Lua and HotSpot. Needs root through sudo
//! without a password, perf, a C compiler, and Python 3.11 to 3.14, Node 20
//! to 24, Bun 1.2 to 1.4, Ruby 3.2, PHP 8.3, Lua 5.4 or a JDK, and skips
//! without sudo. The test of a runtime that is missing checks nothing.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use serde_json::Value;

use common::runtimes::{
    self, bun, bun_whose_promises_say_who_waits, has, has_python, has_the_functions_that_waited,
    node, php, python, ruby, runtime_function,
};
use common::{Bystander, PROGRAMS, compile, functions, json, require, scratch, share, uhr_as_root};

/// Records `command` as root without perf maps, so that the names can only
/// come from the interpreter's frames. `None` as `record_runtime`.
fn record_without_perf_maps(dir: &Path, flags: &[&str], command: &[&str]) -> Option<String> {
    record_runtime(dir, &[flags, &["--no-runtime-support"]].concat(), command)
}

/// Records `command` as root, or with none, what `flags` attach to. `None`,
/// having skipped, where sudo asks for a password or uhr was built without
/// its eBPF programs.
fn record_runtime(dir: &Path, flags: &[&str], command: &[&str]) -> Option<String> {
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let mut args = vec!["record", "-o", rec];
    args.extend(flags);
    if !command.is_empty() {
        args.push("--");
        args.extend(command);
    }
    if !require::ebpf() {
        return None;
    }
    uhr_as_root(&args, &recording);
    interpreters(rec);
    Some(rec.to_owned())
}

/// The line of a test program that starts, once indented, with `text`: the
/// tests know the programs' lines by what is on them, not by their numbers.
fn line_of(program: &str, text: &str) -> u64 {
    let source = fs::read_to_string(format!("{PROGRAMS}/{program}")).unwrap();
    let mut lines = source.lines();
    let line = lines.position(|line| line.trim_start().starts_with(text));
    line.unwrap_or_else(|| panic!("no line of {program} starts with {text:?}")) as u64 + 1
}

/// The stream of uhr's eBPF programs, which sample as root.
fn ebpf_stream(recording: &str) -> Value {
    let manifest = common::manifest(recording);
    let streams = manifest["streams"].as_array().unwrap();
    let ebpf = streams
        .iter()
        .find(|s| s["id"] == "ebpf" && !s["collector"]["sampling"].is_null());
    ebpf.unwrap_or_else(|| panic!("uhr's eBPF programs did not sample: {manifest}"))
        .clone()
}

/// What the eBPF stream says of the interpreters it read.
fn interpreters(recording: &str) -> Vec<Value> {
    let interpreters = &ebpf_stream(recording)["coverage"]["stacks"]["interpreters"];
    interpreters.as_array().unwrap().clone()
}

/// The row of the Python function `name`, read from the interpreter's
/// frames or named in a perf map, which are one function.
fn python_function<'a>(rows: &'a [Value], name: &str) -> &'a Value {
    runtime_function(rows, "python", name)
}

/// The program's known split: hot() does four times the work of warm(),
/// all under work().
fn has_the_split_of_jit_py(recording: &str) {
    has_the_split_of_hot_and_warm(recording);
    let rows = functions(recording);
    assert!(share(python_function(&rows, "work"), "total_share") > 0.85);
}

fn has_the_split_of_hot_and_warm(recording: &str) {
    has_the_split_of(recording, "python", "jit.py");
}

/// That `program` of `runtime` spent its time as jit.py does.
fn has_the_split_of(recording: &str, runtime: &str, program: &str) {
    let rows = functions(recording);
    runtimes::splits_hot_and_warm(&rows, runtime, program);
    let hot = runtime_function(&rows, runtime, "hot");
    let file = hot["file"].as_str().unwrap();
    // Python's functions group by name alone, and Bun's say no lines.
    // Others group by where they start too, the line hot() is declared at.
    let id = hot["id"].as_str().unwrap();
    let start = id
        .strip_prefix(&format!("jit+{runtime}:hot"))
        .and_then(|id| id.strip_suffix(&format!(":{file}")))
        .unwrap_or_else(|| panic!("{hot}"));
    let declared = match program {
        "jit.rb" => "def hot(",
        _ => "function hot(",
    };
    let line = match runtime {
        "python" | "bun" => String::new(),
        _ => format!("@{}", line_of(program, declared)),
    };
    assert!(
        start == line || start.starts_with(&format!("{line}%3A")) && !line.is_empty(),
        "{hot}"
    );
}

#[test]
fn reads_the_frames_of_each_python() {
    let program = format!("{PROGRAMS}/jit.py");
    for (name, python) in runtimes::pythons() {
        let dir = scratch(&format!("interpreters_{name}"));
        let command = [python.to_str().unwrap(), &program, "50"];
        let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
            return;
        };
        has_the_split_of_jit_py(&recording);
        let found = interpreters(&recording);
        let [found] = &found[..] else {
            panic!("{name}: {found:?}");
        };
        let version = found["version"].as_str().unwrap();
        assert!(
            version.starts_with(&name["python".len()..]),
            "{name}: {found}"
        );
        // Code a module ran on import is freed once the import is done,
        // which can be before uhr reads it.
        let (frames, unread) = (found["frames"].as_u64(), found["unread_frames"].as_u64());
        assert!(unread.unwrap() * 50 <= frames.unwrap(), "{name}: {found}");
        assert_eq!(found["failed"], 0, "{name}: {found}");

        // The loop of hot() is two lines.
        let looped = line_of("jit.py", "for i in range(n):");
        let lines = json(&["query", &recording, "--group-by", "line", "--top", "1000"]);
        let hot_lines: Vec<u64> = lines["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["origin"] == "interpreted" && r["function"] == "hot")
            .filter(|r| share(r, "self_share") > 0.05)
            .map(|r| r["line"]["line"].as_u64().unwrap())
            .collect();
        assert!(
            !hot_lines.is_empty() && hot_lines.iter().all(|l| (looped..=looped + 1).contains(l)),
            "{name}: {hot_lines:?}"
        );

        // work's generator calls hot, out of sum(), which the generator's
        // native frames run in.
        let paths = call_paths(&recording, &id_of(&recording, "hot"));
        let outer = |node: &Value| {
            let name = node["function"].as_str().unwrap_or_default();
            name == "builtin_sum" || name.contains("gen_iternext") || name == "work"
        };
        assert!(!has(&paths["callees"], &outer), "{name}: {paths}");
    }
}

#[test]
fn reads_python_frames_when_attached() {
    let Some(python) = runtimes::any_python() else {
        return;
    };
    let dir = scratch("interpreters_attached");
    let program = format!("{PROGRAMS}/jit.py");
    let target = Bystander::start(Command::new(&python).args([&program, "300"]));
    // Running the program's own code by then.
    thread::sleep(Duration::from_millis(300));
    let pid = target.id().to_string();
    let recording = record_runtime(&dir, &["--pid", &pid, "--duration", "1s"], &[]);
    drop(target);
    let Some(recording) = recording else {
        return;
    };
    has_the_split_of_jit_py(&recording);
}

#[test]
fn reads_the_frames_of_the_pythons_a_target_starts() {
    let Some(python) = runtimes::any_python() else {
        return;
    };
    let dir = scratch("interpreters_started");
    let program = format!("{PROGRAMS}/jit.py");
    let start =
        format!("import subprocess, sys; subprocess.run([sys.executable, {program:?}, '50'])");
    let command = [python.to_str().unwrap(), "-c", &start];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_py(&recording);
    let found = interpreters(&recording);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["processes"], 2, "{found:?}");
}

#[test]
fn reads_the_frames_of_python_a_program_embeds() {
    let Some((include, libdir, version)) = runtimes::shared_python() else {
        return;
    };
    let dir = scratch("interpreters_embedded");
    let program = dir.join("embed");
    let status = Command::new("cc")
        .args(["-O2", "-fno-omit-frame-pointer", "-I", &include, "-o"])
        .arg(&program)
        .arg(format!("{PROGRAMS}/embed.c"))
        .args([format!("-L{libdir}"), format!("-lpython{version}")])
        .arg(format!("-Wl,-rpath,{libdir}"))
        .status()
        .unwrap();
    assert!(status.success(), "cc failed");
    let Some(recording) = record_without_perf_maps(&dir, &[], &[program.to_str().unwrap()]) else {
        return;
    };
    let rows = functions(&recording);
    let spin = python_function(&rows, "spin");
    assert!(share(spin, "self_share") > 0.6, "{spin}");
    let found = interpreters(&recording);
    assert!(
        found[0]["version"].as_str().unwrap().starts_with("3.13"),
        "{found:?}"
    );
}

#[test]
fn reads_the_frames_of_python_a_program_loads_later() {
    let Some((_, libdir, version)) = runtimes::shared_python() else {
        return;
    };
    let dir = scratch("interpreters_loaded_later");
    let program = dir.join("dlopen_python");
    compile("dlopen_python", &program, "-O2");
    let library = format!("{libdir}/libpython{version}.so");
    let Some(recording) =
        record_without_perf_maps(&dir, &[], &[program.to_str().unwrap(), &library])
    else {
        return;
    };
    // It loads Python once uhr has looked for it, and runs it for about
    // half the time.
    let rows = functions(&recording);
    let spin = python_function(&rows, "spin");
    assert!(share(spin, "self_share") > 0.25, "{spin}");
}

fn call_paths(recording: &str, function: &str) -> Value {
    json(&[
        "call-paths",
        recording,
        "--function",
        function,
        "--mode",
        "user",
        "--depth",
        "30",
        "--top",
        "20",
    ])
}

/// The id of the Python function `name`.
fn id_of(recording: &str, name: &str) -> String {
    let rows = functions(recording);
    python_function(&rows, name)["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn puts_python_frames_around_the_native_code_they_call() {
    let Some(python) = runtimes::any_python() else {
        return;
    };
    let program = format!("{PROGRAMS}/callback.py");
    for unwind in ["fp", "dwarf"] {
        let dir = scratch(&format!("interpreters_callback_{unwind}"));
        let command = [python.to_str().unwrap(), &program, "60"];
        let Some(recording) = record_without_perf_maps(&dir, &["--unwind", unwind], &command)
        else {
            return;
        };
        // sort() calls qsort(), which calls compare(). Of libc's functions
        // named so, the one that does: another can have a sample of its own.
        let rows = functions(&recording);
        let qsort = rows
            .iter()
            .filter(|r| r["function"].as_str().is_some_and(|f| f.contains("qsort")))
            .max_by(|a, b| share(a, "total_share").total_cmp(&share(b, "total_share")))
            .unwrap_or_else(|| panic!("{unwind}: no qsort"));
        let id = qsort["id"].as_str().unwrap();
        let paths = json(&[
            "call-paths",
            &recording,
            "--function",
            id,
            "--mode",
            "user",
            "--depth",
            "20",
            "--top",
            "20",
        ]);
        assert!(has_python(&paths["callers"], "sort"), "{unwind}: {paths}");
        assert!(
            !has_python(&paths["callers"], "compare"),
            "{unwind}: {paths}"
        );
        assert!(
            has_python(&paths["callees"], "compare"),
            "{unwind}: {paths}"
        );
    }
}

#[test]
fn names_the_python_functions_that_wait() {
    let Some(python) = python("3.12") else {
        return;
    };
    let dir = scratch("interpreters_off_cpu");
    let program = "import time\ndef sleeping():\n    time.sleep(0.75)\nsleeping()\n";
    let command = [python.to_str().unwrap(), "-c", program];
    let Some(recording) = record_runtime(&dir, &[], &command) else {
        return;
    };
    let result = json(&[
        "query",
        &recording,
        "--metric",
        "off-cpu",
        "--group-by",
        "function",
        "--top",
        "1000",
    ]);
    let rows = result["rows"].as_array().unwrap();
    let sleeping = rows.iter().find(|r| r["function"] == "sleeping");
    let waited = sleeping.map_or(0, |r| r["total"].as_u64().unwrap());
    assert!(waited > 700_000_000, "{result}");
}

#[test]
fn counts_a_call_a_perf_map_names_once() {
    let Some(python) = python("3.12") else {
        return;
    };
    let dir = scratch("interpreters_perf_maps");
    let program = format!("{PROGRAMS}/jit.py");
    let command = [python.to_str().unwrap(), &program, "50"];
    let Some(recording) = record_runtime(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_py(&recording);
    for name in ["hot", "warm", "work"] {
        let id = id_of(&recording, name);
        let paths = call_paths(&recording, &id);
        let again = |node: &Value| node["id"].as_str() == Some(&id);
        assert!(!has(&paths["callees"], &again), "{name}: {paths}");
    }
}

#[test]
fn reads_the_frames_of_a_thread_beside_another_interpreter() {
    let Some(python) = python("3.12") else {
        return;
    };
    let dir = scratch("interpreters_subinterpreter");
    let program = format!(
        "import _xxsubinterpreters, runpy, sys\n\
         idle = _xxsubinterpreters.create()\n\
         sys.argv = ['jit.py', '50']\n\
         runpy.run_path({:?}, run_name='__main__')\n",
        format!("{PROGRAMS}/jit.py")
    );
    let command = [python.to_str().unwrap(), "-c", &program];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_py(&recording);
}

#[test]
fn reads_the_frames_of_python_in_another_pid_namespace() {
    let unshare = require::program("unshare", "unshare");
    let (Some(python), Some(unshare)) = (python("3.12"), unshare) else {
        return;
    };
    let dir = scratch("interpreters_pid_namespace");
    let program = format!("{PROGRAMS}/jit.py");
    let command = [
        unshare.to_str().unwrap(),
        "--pid",
        "--fork",
        python.to_str().unwrap(),
        &program,
        "50",
    ];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_py(&recording);
}

#[test]
fn reads_the_frames_of_python_execed_from_one_it_cannot_read() {
    let (Some(old), Some(python)) = (python("3.10"), python("3.12")) else {
        return;
    };
    let dir = scratch("interpreters_exec");
    let program = format!("{PROGRAMS}/jit.py");
    let exec = format!(
        "import os\nos.execv({python:?}, [{python:?}, {program:?}, '50'])\n",
        python = python.to_str().unwrap()
    );
    let command = [old.to_str().unwrap(), "-c", &exec];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_py(&recording);
}

#[test]
fn reads_the_frames_of_threads_past_the_search() {
    let Some(python) = python("3.12") else {
        return;
    };
    let dir = scratch("interpreters_many_threads");
    // The main thread's state is the oldest, at the end of the list, past
    // the 256 the programs search.
    let program = format!(
        "import runpy, sys, threading\n\
         stop = threading.Event()\n\
         waiting = [threading.Thread(target=stop.wait) for _ in range(300)]\n\
         [t.start() for t in waiting]\n\
         sys.argv = ['jit.py', '80']\n\
         runpy.run_path({:?}, run_name='__main__')\n\
         stop.set()\n",
        format!("{PROGRAMS}/jit.py")
    );
    let command = [python.to_str().unwrap(), "-c", &program];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    // Starting the threads takes time too.
    has_the_split_of_hot_and_warm(&recording);
    let found = interpreters(&recording);
    let count = |what: &str| found[0][what].as_u64().unwrap();
    assert!(count("unsearched") * 50 < count("samples"), "{found:?}");
}

#[test]
fn puts_python_frames_past_the_most_walked_inside_the_stack() {
    let Some(python) = python("3.12") else {
        return;
    };
    let dir = scratch("interpreters_deep");
    let program = format!("{PROGRAMS}/callback.py");
    // sort() calls itself past the 127 frames walked, then qsort calls
    // compare().
    let command = [python.to_str().unwrap(), &program, "60", "150"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    let rows = functions(&recording);
    let start = rows.iter().find(|r| {
        r["function"]
            .as_str()
            .is_some_and(|f| f.contains("libc_start_call_main"))
    });
    let start = start.expect("no __libc_start_call_main")["id"]
        .as_str()
        .unwrap();
    let paths = call_paths(&recording, start);
    let python = |node: &Value| node["origin"] == "interpreted";
    assert!(!has(&paths["callers"], &python), "{paths}");
    let compare = call_paths(&recording, &id_of(&recording, "compare"));
    assert!(has_python(&compare["callers"], "sort"), "{compare}");
}

#[test]
fn counts_each_program_a_process_runs_apart() {
    let (Some(old), Some(new)) = (python("3.12"), python("3.14")) else {
        return;
    };
    let dir = scratch("interpreters_programs");
    let program = format!("{PROGRAMS}/jit.py");
    let exec = format!(
        "import os\nos.execv({new:?}, [{new:?}, {program:?}, '100'])\n",
        new = new.to_str().unwrap()
    );
    let command = [old.to_str().unwrap(), "-c", &exec];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_py(&recording);
    let found = interpreters(&recording);
    let of = |version: &str| {
        found
            .iter()
            .find(|i| i["version"].as_str().unwrap().starts_with(version))
            .map(|i| i["samples"].as_u64().unwrap())
    };
    // 3.12 only starts up before its exec.
    let (old, new) = (of("3.12").unwrap_or(0), of("3.14").unwrap());
    assert!(old < 50 && new > 300, "{found:?}");
}

/// That each of the `count` functions of reuse.py or reuse.js, which
/// `runtime` made one at a time and freed before the next, has its share of
/// their time, and none more: its code can be where that of one before
/// was. The first of them run while uhr finds the runtime, so only the
/// later half must have theirs. Each runs for 200 ms, long next to the
/// time uhr takes to read the code a sample ran, in which the runtime can
/// have put the next there.
fn names_each_function_made_in_turn(runtime: &Path, name: &str, program: &str, count: usize) {
    let dir = scratch(&format!("interpreters_{name}_reuse"));
    let program = format!("{PROGRAMS}/{program}");
    let command = [runtime.to_str().unwrap(), &program, "200"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    let rows = functions(&recording);
    let made = |i: usize| {
        let function = format!("gen_{i}");
        rows.iter()
            .find(|r| r["module"] == format!("[{name}]") && r["function"] == function.as_str())
            .map_or(0.0, |row| share(row, "total_share"))
    };
    let shares: Vec<f64> = (0..count).map(made).collect();
    let later = &shares[count / 2..];
    let even = later.iter().sum::<f64>() / later.len() as f64;
    assert!(even * count as f64 > 0.5, "{name}: {shares:?}");
    assert!(
        later.iter().all(|share| *share > 0.6 * even),
        "{name}: {shares:?}"
    );
    assert!(
        shares.iter().all(|share| *share < 1.6 * even),
        "{name}: {shares:?}"
    );
}

#[test]
fn names_code_put_where_a_runtime_kept_other_code() {
    for (_, python) in runtimes::pythons() {
        names_each_function_made_in_turn(&python, "python", "reuse.py", 6);
    }
    if let Some(node) = node() {
        names_each_function_made_in_turn(&node, "node", "reuse.js", 8);
    }
    if let Some(bun) = bun() {
        names_each_function_made_in_turn(&bun, "bun", "reuse.js", 8);
    }
}

/// That jit.js spent its time as it does, with every walked sample under
/// work().
fn has_the_split_of_jit_js(recording: &str) {
    has_the_split_of(recording, "node", "jit.js");
    let rows = functions(recording);
    let (hot, warm, work) = (
        runtime_function(&rows, "node", "hot"),
        runtime_function(&rows, "node", "warm"),
        runtime_function(&rows, "node", "work"),
    );
    let under = share(hot, "total_share") + share(warm, "total_share");
    assert!(share(work, "total_share") >= under - 0.01, "{work}");
}

#[test]
fn reads_v8_frames_when_attached() {
    let Some(node) = node() else {
        return;
    };
    let dir = scratch("interpreters_v8_attached");
    let program = format!("{PROGRAMS}/jit.js");
    let target = Bystander::start(Command::new(&node).args([&program, "300"]));
    thread::sleep(Duration::from_millis(300));
    let pid = target.id().to_string();
    let recording = record_runtime(&dir, &["--pid", &pid, "--duration", "1s"], &[]);
    drop(target);
    let Some(recording) = recording else {
        return;
    };
    has_the_split_of_jit_js(&recording);
    let walked = interpreters(&recording);
    let v8 = walked.iter().find(|w| w["runtime"] == "node").unwrap();
    assert_eq!(v8["unread_frames"], 0, "{v8}");
}

#[test]
fn counts_a_v8_call_a_perf_map_names_once() {
    let Some(node) = node() else {
        return;
    };
    let dir = scratch("interpreters_v8_perf_maps");
    let program = format!("{PROGRAMS}/jit.js");
    let command = [node.to_str().unwrap(), &program, "60"];
    let Some(recording) = record_runtime(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_js(&recording);
    for name in ["hot", "warm", "work"] {
        let rows = functions(&recording);
        let id = runtime_function(&rows, "node", name)["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let paths = call_paths(&recording, &id);
        let again = |node: &Value| node["id"].as_str() == Some(&id);
        assert!(!has(&paths["callees"], &again), "{name}: {paths}");
    }
}

/// That jit.rb spent its time as it does, under work(), and on the lines
/// of hot()'s loop.
fn has_the_split_of_jit_rb(recording: &str) {
    has_the_split_of(recording, "ruby", "jit.rb");
    let rows = functions(recording);
    let work = runtime_function(&rows, "ruby", "work");
    assert!(share(work, "total_share") > 0.85, "{work}");
    let lines = json(&["query", recording, "--group-by", "line", "--top", "100"]);
    let lines = lines["rows"].as_array().unwrap();
    // The loop of hot() is three lines.
    let looped = line_of("jit.rb", "while i < n");
    let hot: Vec<u64> = lines
        .iter()
        .filter(|r| r["function"] == "hot" && share(r, "self_share") > 0.05)
        .map(|r| r["line"]["line"].as_u64().unwrap())
        .collect();
    assert!(
        !hot.is_empty() && hot.iter().all(|line| (looped..=looped + 2).contains(line)),
        "{hot:?}"
    );
}

#[test]
fn reads_ruby_frames() {
    let Some(ruby) = ruby() else {
        return;
    };
    let dir = scratch("interpreters_ruby");
    let program = format!("{PROGRAMS}/jit.rb");
    let command = [ruby.to_str().unwrap(), &program, "80"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of_jit_rb(&recording);
}

#[test]
fn reads_ruby_frames_when_attached() {
    let Some(ruby) = ruby() else {
        return;
    };
    let dir = scratch("interpreters_ruby_attached");
    let program = format!("{PROGRAMS}/jit.rb");
    let target = Bystander::start(Command::new(&ruby).args([&program, "300"]));
    thread::sleep(Duration::from_millis(300));
    let pid = target.id().to_string();
    let recording = record_runtime(&dir, &["--pid", &pid, "--duration", "1s"], &[]);
    drop(target);
    let Some(recording) = recording else {
        return;
    };
    has_the_split_of_jit_rb(&recording);
    // A leaf that sets up no frame loses its caller, the eval loop, to the
    // walk of frame pointers, so that where its frames went is a guess.
    let walked = interpreters(&recording);
    let ruby = walked.iter().find(|w| w["runtime"] == "ruby").unwrap();
    let unmatched = ruby["unmatched"].as_f64().unwrap() / ruby["samples"].as_f64().unwrap();
    assert!(unmatched < 0.2, "{ruby}");
}

#[test]
fn reads_php_frames() {
    let Some(php) = php() else {
        return;
    };
    let dir = scratch("interpreters_php");
    let program = format!("{PROGRAMS}/jit.php");
    let command = [php.to_str().unwrap(), &program, "80"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of(&recording, "php", "jit.php");
    let rows = functions(&recording);
    let work = runtime_function(&rows, "php", "work");
    assert!(share(work, "total_share") > 0.85, "{work}");
    let main = runtime_function(&rows, "php", "{main}");
    assert!(share(main, "total_share") > 0.85, "{main}");
    let called = line_of("jit.php", "$sum += hot(");
    calls_from_known_lines(&recording, "hot", "work", called);
}

/// That `function`, innermost, has no line, as the runtime saves where its
/// innermost frame is only when it calls, and that `caller` calls it from
/// `line`.
fn calls_from_known_lines(recording: &str, function: &str, caller: &str, line: u64) {
    let lines = json(&["query", recording, "--group-by", "line", "--top", "1000"]);
    let lines = lines["rows"].as_array().unwrap();
    let innermost: Vec<&Value> = lines
        .iter()
        .filter(|r| r["function"] == function && share(r, "self_share") > 0.05)
        .collect();
    assert!(!innermost.is_empty(), "{lines:?}");
    assert!(
        innermost.iter().all(|r| r["line"].is_null()),
        "{innermost:?}"
    );
    let calls = lines
        .iter()
        .find(|r| r["function"] == caller && r["line"]["line"] == line)
        .unwrap_or_else(|| panic!("{lines:?}"));
    assert!(share(calls, "total_share") > 0.5, "{calls}");
}

#[test]
fn reads_bun_frames() {
    let Some(bun) = bun() else {
        return;
    };
    let dir = scratch("interpreters_bun");
    let program = format!("{PROGRAMS}/jit.js");
    let command = [bun.to_str().unwrap(), &program, "100"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_split_of(&recording, "bun", "jit.js");
    let rows = functions(&recording);
    let hot = share(runtime_function(&rows, "bun", "hot"), "total_share");
    let warm = share(runtime_function(&rows, "bun", "warm"), "total_share");
    let work = runtime_function(&rows, "bun", "work");
    assert!(share(work, "total_share") >= hot + warm - 0.01, "{work}");
}

#[test]
fn names_the_bun_functions_that_wait_for_one() {
    let Some(bun) = bun_whose_promises_say_who_waits() else {
        return;
    };
    let dir = scratch("interpreters_bun_await");
    let program = format!("{PROGRAMS}/await.js");
    let command = [bun.to_str().unwrap(), &program, "60"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_functions_that_waited(&recording, "bun");
}

#[test]
fn names_the_v8_functions_that_wait_for_one() {
    let Some(node) = node() else {
        return;
    };
    let dir = scratch("interpreters_v8_await");
    let program = format!("{PROGRAMS}/await.js");
    let command = [node.to_str().unwrap(), &program, "60"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    has_the_functions_that_waited(&recording, "node");
}

#[test]
fn reads_lua_frames() {
    let Some(lua) = require::program("lua5.4", "Lua 5.4") else {
        return;
    };
    let dir = scratch("interpreters_lua");
    let program = format!("{PROGRAMS}/jit.lua");
    let command = [lua.to_str().unwrap(), &program, "100"];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    // Only Lua's debug info names where it keeps its state, and uhr says so
    // of one without it.
    if !interpreters(&recording)
        .iter()
        .any(|w| w["runtime"] == "lua")
    {
        let biases = ebpf_stream(&recording)["coverage"]["known_biases"].to_string();
        assert!(biases.contains("only debug info for"), "{biases}");
        require::skip(&format!("the debug info of {}", lua.display()));
        return;
    }
    let rows = functions(&recording);
    // Lua names a function by the line it is declared at.
    let declared = |function: &str| {
        let line = line_of("jit.lua", &format!("local function {function}("));
        format!("function <{program}:{line}>")
    };
    let self_share = |function: &str| {
        share(
            runtime_function(&rows, "lua", &declared(function)),
            "self_share",
        )
    };
    let (hot, warm) = (self_share("hot"), self_share("warm"));
    let split = hot / (hot + warm);
    assert!(hot + warm > 0.7, "hot {hot}, warm {warm}");
    assert!((0.7..0.9).contains(&split), "hot gets {split} of the two");
    let main = runtime_function(&rows, "lua", "main chunk");
    assert!(share(main, "total_share") > 0.85, "{main}");
    let called = line_of("jit.lua", "sum = sum + hot(");
    calls_from_known_lines(&recording, &declared("hot"), &declared("work"), called);
}

#[test]
fn reads_the_frames_of_java_it_interprets() {
    let jdk = common::find("java").zip(common::find("javac"));
    let Some((java, javac)) = require::or_skip(jdk, "a JDK") else {
        return;
    };
    let dir = scratch("interpreters_java");
    let classes = dir.join("classes");
    let compiled = Command::new(&javac)
        .arg("-d")
        .arg(&classes)
        .arg(format!("{PROGRAMS}/Jit.java"))
        .status()
        .unwrap();
    assert!(compiled.success(), "javac failed");
    let command = [
        java.to_str().unwrap(),
        "-Xint",
        "-cp",
        classes.to_str().unwrap(),
        "Jit",
        "100",
    ];
    let Some(recording) = record_without_perf_maps(&dir, &[], &command) else {
        return;
    };
    let rows = functions(&recording);
    let method = |name: &str| runtime_function(&rows, "java", name);
    let hot = method("Jit.hot(long)");
    assert_eq!(hot["file"], "Jit.java", "{hot}");
    let (hot, warm) = (
        share(hot, "self_share"),
        share(method("Jit.warm(long)"), "self_share"),
    );
    let split = hot / (hot + warm);
    assert!(hot + warm > 0.7, "hot {hot}, warm {warm}");
    assert!((0.7..0.9).contains(&split), "hot gets {split} of the two");
    let main = method("Jit.main(java.lang.String[])");
    assert!(share(main, "total_share") > 0.85, "{main}");
    let called = line_of("Jit.java", "sum += hot(");
    calls_from_known_lines(&recording, "Jit.hot(long)", "Jit.work(int)", called);
}
