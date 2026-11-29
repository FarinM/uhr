//! End to end: uhr's eBPF programs sampling in place of perf. Needs root
//! through sudo without a password, perf and a C compiler, and skips
//! without sudo.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use common::{
    Bystander, UHR, compile, give_back, json, manifest, record_as_root, require, scratch,
    uhr_as_root, uhr_fails,
};

/// The recording's streams, of which uhr's eBPF programs sampled, as they
/// do as root.
fn sampled_by_ebpf(recording: &Path) -> Vec<Value> {
    let manifest = manifest(recording);
    let streams = manifest["streams"].as_array().unwrap().clone();
    let sampled = streams
        .iter()
        .any(|s| s["id"] == "ebpf" && !s["collector"]["sampling"].is_null());
    assert!(sampled, "uhr's eBPF programs did not sample: {manifest}");
    streams
}

fn self_share(result: &Value, function: &str) -> f64 {
    result["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["function"] == function)
        .map_or(0.0, |r| r["self_share"].as_f64().unwrap())
}

#[test]
fn samples_with_its_ebpf_programs_where_it_may() {
    let Some(recording) = record_as_root("sampler_cpu_bound", "cpu_bound", &[], &["100"]) else {
        return;
    };
    let rec = recording.to_str().unwrap();
    let streams = sampled_by_ebpf(&recording);
    let ebpf = streams.iter().find(|s| s["id"] == "ebpf").unwrap();
    assert_eq!(ebpf["collector"]["sampling"]["frequency_hz"], 999);
    let signals = ebpf["signals"].as_array().unwrap();
    for signal in ["user_cpu_samples", "kernel_cpu_samples", "user_stacks"] {
        assert!(signals.iter().any(|s| s == signal), "{ebpf}");
    }
    // perf only tracks the processes and their switches.
    let perf = streams.iter().find(|s| s["id"] == "perf").unwrap();
    assert!(perf["collector"]["sampling"].is_null(), "{perf}");
    assert_eq!(perf["coverage"]["stacks"]["samples"], 0);

    let result = json(&["query", rec, "--group-by", "function"]);
    assert_eq!(result["samples"], ebpf["coverage"]["stacks"]["samples"]);
    let (hot, warm) = (self_share(&result, "hot"), self_share(&result, "warm"));
    assert!((hot - 0.8).abs() < 0.05, "hot has {hot}: {result}");
    assert!((warm - 0.2).abs() < 0.05, "warm has {warm}: {result}");
}

#[test]
fn lowers_the_frequency_to_the_kernels_limit() {
    let flags = ["-F", "10000000"];
    let Some(recording) = record_as_root("sampler_frequency", "cpu_bound", &flags, &["5"]) else {
        return;
    };
    let streams = sampled_by_ebpf(&recording);
    let ebpf = streams.iter().find(|s| s["id"] == "ebpf").unwrap();
    let sampling = &ebpf["collector"]["sampling"];
    assert_eq!(sampling["requested_frequency_hz"], 10_000_000);
    let limit: u64 = fs::read_to_string("/proc/sys/kernel/perf_event_max_sample_rate")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        sampling["frequency_hz"].as_u64().unwrap() <= limit,
        "{sampling}"
    );
}

#[test]
fn samples_only_while_attached() {
    if !require::ebpf() {
        return;
    }
    let dir = scratch("sampler_attached");
    let program = dir.join("cpu_bound");
    compile("cpu_bound", &program, "-O2");
    // Far longer than the capture.
    let target = Bystander::start(Command::new(&program).arg("10000"));
    thread::sleep(Duration::from_millis(200));
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let pid = target.id().to_string();
    let args = ["record", "-o", rec, "--pid", &pid, "--duration", "500ms"];
    uhr_as_root(&args, &recording);
    drop(target);
    sampled_by_ebpf(&recording);
    // The one thread computes all along.
    let overview = json(&["overview", rec]);
    let cpu = overview["cpu_ns"].as_f64().unwrap() / 1e9;
    assert!((0.4..0.65).contains(&cpu), "{cpu} s of CPU time in 0.5 s");
}

#[test]
fn needs_its_ebpf_programs_when_told_to_sample_with_them() {
    if !require::no_ebpf() {
        return;
    }
    let dir = scratch("sampler_refused");
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let stderr = uhr_fails(&["record", "--sampler", "ebpf", "-o", rec, "--", "true"]);
    assert!(
        stderr.contains("cannot record") && stderr.contains("eBPF"),
        "{stderr}"
    );
    assert!(!recording.exists());
}

#[test]
fn stops_sampling_when_perf_stops() {
    if !require::ebpf() {
        return;
    }
    let sudo = |args: &[&str]| Command::new("sudo").arg("-n").args(args).output().unwrap();
    let dir = scratch("sampler_perf_stops");
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    // Computes until told to stop, and then for two seconds, or for a
    // minute, so that a test that fails leaves nothing running.
    let script = "end=$((SECONDS + 60)); trap 'end=$((SECONDS + 2))' TERM; \
                  while [ $SECONDS -lt $end ]; do :; done";
    let mut recorder = Command::new("sudo")
        .args(["-n", UHR, "record", "-o", rec, "--", "bash", "-c", script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child = |parent: u32, name: &str| {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let found = sudo(&["pgrep", "-P", &parent.to_string(), "-x", name]);
            let found = String::from_utf8_lossy(&found.stdout).trim().to_owned();
            if let Ok(pid) = found.parse::<u32>() {
                return pid;
            }
            assert!(Instant::now() < deadline, "no {name} under {parent}");
            thread::sleep(Duration::from_millis(50));
        }
    };
    let uhr_pid = child(recorder.id(), "uhr");
    // uhr holds the target before it runs bash until perf samples it.
    child(uhr_pid, "bash");
    thread::sleep(Duration::from_millis(500));
    let perf = child(uhr_pid, "perf").to_string();
    assert!(
        sudo(&["kill", "-INT", &perf]).status.success(),
        "perf {perf:?}"
    );
    let recorded = recorder.wait().unwrap();
    give_back(&recording);
    assert!(recorded.success(), "uhr exited with {recorded}");
    sampled_by_ebpf(&recording);
    // perf ran half a second, and the target computed two seconds after.
    let overview = json(&["overview", rec]);
    let cpu = overview["cpu_ns"].as_f64().unwrap() / 1e9;
    assert!(cpu < 1.5, "{cpu} s of CPU time");
}

#[test]
fn counts_a_virtual_machines_guest_in_unknown_mode() {
    if !require::ebpf() {
        return;
    }
    let dir = scratch("sampler_guest");
    let program = dir.join("guest");
    compile("guest", &program, "-O2");
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let probe = Command::new("sudo")
        .args(["-n", program.to_str().unwrap(), "10"])
        .output()
        .unwrap();
    if !probe.status.success() {
        require::skip("/dev/kvm, to run a virtual machine");
        return;
    }
    let args = ["record", "-o", rec, "--", program.to_str().unwrap(), "500"];
    uhr_as_root(&args, &recording);
    sampled_by_ebpf(&recording);
    // Not the host's code that entered the guest, as in kernel mode.
    let overview = json(&["overview", rec]);
    let unknown = overview["unknown_mode_cpu_ns"].as_f64().unwrap();
    let share = unknown / overview["cpu_ns"].as_f64().unwrap();
    assert!(
        share > 0.9,
        "{share} of the CPU time in unknown mode: {overview}"
    );
}

#[test]
fn samples_a_command_another_thread_ran() {
    if !require::ebpf() {
        return;
    }
    let dir = scratch("sampler_exec_from_thread");
    let (launcher, program) = (dir.join("exec_from_thread"), dir.join("cpu_bound"));
    common::compile_with_flags("exec_from_thread", &launcher, &["-O2"]);
    compile("cpu_bound", &program, "-O2");
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let target = [launcher.to_str().unwrap(), program.to_str().unwrap(), "100"];
    let args = [&["record", "-o", rec, "--"][..], &target].concat();
    uhr_as_root(&args, &recording);
    sampled_by_ebpf(&recording);
    // The command runs as the main thread, with its id.
    let result = json(&["query", rec, "--group-by", "function"]);
    let hot = self_share(&result, "hot");
    assert!((hot - 0.8).abs() < 0.05, "hot has {hot}: {result}");
}

#[test]
fn unwinds_copies_of_stacks_without_frame_pointers() {
    if !require::ebpf() {
        return;
    }
    let dir = scratch("sampler_dwarf");
    let program = dir.join("paths");
    common::compile_without_frame_pointers("paths", &program, "-O2");
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let args = [
        "record",
        "-o",
        rec,
        "--unwind",
        "dwarf",
        "--",
        program.to_str().unwrap(),
        "100",
    ];
    uhr_as_root(&args, &recording);
    let streams = sampled_by_ebpf(&recording);
    let ebpf = streams.iter().find(|s| s["id"] == "ebpf").unwrap();
    let stacks = &ebpf["coverage"]["stacks"];
    assert_eq!(stacks["unwinding"], "dwarf", "{stacks}");
    assert_eq!(stacks["stack_copy_bytes"], 32768, "{stacks}");
    assert_eq!(stacks["stacks_cut_at_stack_copy"], 0, "{stacks}");

    let paths = json(&["call-paths", rec, "--function", "spin", "--mode", "user"]);
    let share = |caller: &str| {
        let callers = paths["callers"].as_array().unwrap();
        let found = callers.iter().find(|c| c["function"] == caller);
        found.map_or(0.0, |c| c["share"].as_f64().unwrap())
    };
    assert!((0.7..=0.8).contains(&share("from_a")), "{paths}");
    assert!((0.2..=0.3).contains(&share("from_b")), "{paths}");
}

#[test]
fn does_not_unwind_32_bit_code_from_the_ldt() {
    if !require::ebpf() {
        return;
    }
    let dir = scratch("sampler_ldt");
    let program = dir.join("ldt");
    common::compile_with_flags("ldt", &program, &["-m32", "-static", "-nostdlib", "-O2"]);
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let args = [
        "record",
        "-o",
        rec,
        "--unwind",
        "dwarf",
        "--",
        program.to_str().unwrap(),
    ];
    uhr_as_root(&args, &recording);
    let streams = sampled_by_ebpf(&recording);
    let ebpf = streams.iter().find(|s| s["id"] == "ebpf").unwrap();
    let stacks = &ebpf["coverage"]["stacks"];
    let samples = stacks["samples"].as_u64().unwrap();
    let not_unwound = stacks["stacks_not_unwound"].as_u64().unwrap();
    assert!(samples > 100, "{stacks}");
    // A few samples can come from before the exec.
    assert!(not_unwound * 100 >= samples * 99, "{stacks}");
    assert_eq!(stacks["stacks_cut_at_stack_copy"], 0, "{stacks}");
}
