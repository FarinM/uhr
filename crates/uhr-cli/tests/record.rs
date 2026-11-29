//! End to end: needs perf and a C compiler. `uhr doctor` shows what is
//! missing.
#![cfg(target_os = "linux")]

mod common;

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use common::{Bystander, manifest, record, uhr_fails};

#[test]
fn records_the_frequency_perf_actually_used() {
    let dir = common::scratch("records_the_actual_frequency");
    let program = dir.join("cpu_bound");
    common::compile("cpu_bound", &program, "-O2");
    let recording = dir.join("rec");
    // Far above any kernel's sampling limit, so perf has to lower it.
    let output = record(
        &recording,
        &["-F", "10000000", "--sampler", "perf"],
        &[program.to_str().unwrap(), "5"],
    );

    let sampling = &manifest(&recording)["streams"][0]["collector"]["sampling"];
    assert_eq!(sampling["requested_frequency_hz"], 10_000_000);
    assert!(sampling["frequency_hz"].as_u64().unwrap() < 10_000_000);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("perf lowered the sampling frequency")
    );
}

#[test]
fn tells_its_times_as_times_of_day() {
    let dir = common::scratch("times_of_day");
    let program = dir.join("cpu_bound");
    common::compile("cpu_bound", &program, "-O2");
    let recording = dir.join("rec");
    let since_1970 = |time: SystemTime| time.duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let before = since_1970(SystemTime::now());
    record(&recording, &[], &[program.to_str().unwrap(), "20"]);
    let after = since_1970(SystemTime::now());

    let rec = recording.to_str().unwrap();
    let json =
        |args: &[&str]| -> Value { serde_json::from_slice(&common::uhr(args).stdout).unwrap() };
    let overview = json(&["overview", rec, "--json"]);
    let start = overview["times_of_day"]["recording_start"]
        .as_str()
        .unwrap();
    let start_ns = uhr_core::wall_clock::parse(start).unwrap();
    assert!((before..=after).contains(&(start_ns as u128)), "{overview}");

    let half = overview["recording_duration_ns"].as_u64().unwrap() / 2;
    let from = uhr_core::wall_clock::format(start_ns + half as i64);
    let second_half = json(&[
        "query",
        rec,
        "--group-by",
        "function",
        "--from",
        &from,
        "--json",
    ]);
    // The start and `from` are each cut to the microsecond.
    let from_ns = second_half["filter"]["from_ns"].as_u64().unwrap();
    assert!(
        from_ns.abs_diff(half) < 2_000,
        "{from} is {from_ns} ns in, not {half}"
    );
}

#[test]
fn an_interrupt_records_how_the_target_ended() {
    let dir = common::scratch("interrupt_records_exit");
    let program = dir.join("cpu_bound");
    common::compile("cpu_bound", &program, "-O2");
    let recording = dir.join("rec");
    let mut uhr = Command::new(common::UHR)
        .arg("record")
        .arg("-o")
        .arg(&recording)
        .arg("--")
        .arg(&program)
        .arg("100000")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_secs(1));
    // Like Ctrl-C at a terminal: the whole process group gets SIGINT.
    interrupt_group(uhr.id());
    assert!(uhr.wait().unwrap().success());

    let manifest = manifest(&recording);
    assert_eq!(
        manifest["target"]["exit"]["signal"], 2,
        "{}",
        manifest["target"]
    );
    assert!(common::samples(&manifest) > 0, "{manifest}");
}

struct RecordingProcess(Child);

impl RecordingProcess {
    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "recording did not finish");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for RecordingProcess {
    fn drop(&mut self) {
        // A failing assertion must not leave the intentionally endless target running.
        kill("-KILL", &format!("-{}", self.0.id()));
        let _ = self.0.wait();
    }
}

/// uhr's child running `name`, once it has exec'd it. Any of uhr's threads
/// can be its parent.
fn child_running(uhr: u32, name: &str) -> Option<u32> {
    let mut children = Vec::new();
    for task in fs::read_dir(format!("/proc/{uhr}/task")).ok()?.flatten() {
        let list = fs::read_to_string(task.path().join("children")).unwrap_or_default();
        children.extend(
            list.split_whitespace()
                .map(|pid| pid.parse::<u32>().unwrap()),
        );
    }
    children.into_iter().find(|pid| {
        fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|comm| comm.trim() == name)
    })
}

/// Sends `signal` to `target`, a process, or with a minus before it its
/// group. Whether it could.
fn kill(signal: &str, target: &str) -> bool {
    let kill = Command::new("kill")
        .args([signal, "--", target])
        .stderr(Stdio::null())
        .status();
    kill.unwrap().success()
}

fn interrupt_group(uhr: u32) {
    assert!(kill("-INT", &format!("-{uhr}")), "no group {uhr}");
}

#[test]
fn an_interrupt_ends_the_capture_and_a_second_kills_the_target() {
    let dir = common::scratch("interrupt_ends_the_capture");
    let recording = dir.join("rec");
    // Ignored signals stay ignored across exec, so sleep outlives the
    // interrupt and no exit event marks the end of the capture.
    let mut uhr = RecordingProcess(
        Command::new(common::UHR)
            .arg("record")
            .arg("-o")
            .arg(&recording)
            .arg("--no-symbolize")
            .args(["--", "sh", "-c", "trap '' INT; exec sleep 30"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap(),
    );
    // The capture starts when the target execs.
    let pid = uhr.0.id();
    wait_until(&mut uhr.0, "target did not start", || {
        child_running(pid, "sleep").is_some()
    });
    thread::sleep(Duration::from_millis(500));
    interrupt_group(uhr.0.id());
    // uhr waits for the target, which ignores the interrupt.
    thread::sleep(Duration::from_millis(500));
    assert!(uhr.0.try_wait().unwrap().is_none(), "uhr did not wait");
    assert!(!recording.exists());
    interrupt_group(uhr.0.id());
    assert!(uhr.wait().success());

    let manifest = manifest(&recording);
    let start = manifest["start_ns"].as_u64().unwrap();
    let end = manifest["end_ns"].as_u64().unwrap();
    assert!(
        (500_000_000..900_000_000).contains(&(end - start)),
        "the capture lasted {} ns, not until the first interrupt",
        end - start
    );
    assert_eq!(manifest["target"]["exit"]["signal"], 9);
}

/// Waits until `done`, for as long as `uhr` records, and fails with `late`
/// if that takes too long.
fn wait_until(uhr: &mut Child, late: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(uhr.try_wait().unwrap().is_none(), "recording exited early");
        assert!(Instant::now() < deadline, "{late}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_for(path: &Path, uhr: &mut Child) {
    wait_until(uhr, "target did not start", || path.exists());
}

/// Records a target that exits 0 on SIGTERM, once it waits. Returns where
/// it writes when it exits.
fn record_until_sigterm(dir: &Path, recording: &Path) -> (RecordingProcess, PathBuf) {
    let program = dir.join("target");
    common::compile("exits_on_sigterm", &program, "-O0");
    let (ready, exited) = (dir.join("ready"), dir.join("exited"));
    let mut uhr = RecordingProcess(
        Command::new(common::UHR)
            .arg("record")
            .arg("-o")
            .arg(recording)
            .arg("--no-symbolize")
            .arg("--")
            .arg(&program)
            .arg(&ready)
            .arg(&exited)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap(),
    );
    wait_for(&ready, &mut uhr.0);
    (uhr, exited)
}

fn signal(pid: u32, signal: &str) {
    assert!(kill(signal, &pid.to_string()), "no process {pid}");
}

#[test]
fn when_perf_stops_first_the_target_is_asked_to_stop() {
    let dir = common::scratch("perf_stops_first");
    let recording = dir.join("rec");
    let (mut uhr, exited) = record_until_sigterm(&dir, &recording);
    let perf = child_running(uhr.0.id(), "perf").expect("perf runs");
    signal(perf, "-INT");
    assert!(uhr.wait().success());
    // The target got SIGTERM, and exited 0 from its handler.
    assert_eq!(fs::read_to_string(exited).unwrap(), "exit 0");
    assert_eq!(manifest(&recording)["target"]["exit"]["code"], 0);
}

#[test]
fn a_signal_sent_to_uhr_alone_reaches_the_target() {
    let dir = common::scratch("signal_to_uhr_reaches_target");
    let recording = dir.join("rec");
    let (mut uhr, exited) = record_until_sigterm(&dir, &recording);
    signal(uhr.0.id(), "-TERM");
    assert!(uhr.wait().success());
    assert_eq!(fs::read_to_string(exited).unwrap(), "exit 0");
    assert_eq!(manifest(&recording)["target"]["exit"]["code"], 0);
}

#[test]
fn ctrl_c_at_a_terminal_reaches_the_target_once() {
    if common::require::program("script", "script, which gives uhr a terminal").is_none() {
        return;
    }
    let dir = common::scratch("ctrl_c_reaches_target_once");
    let program = dir.join("counter");
    common::compile("counts_sigints", &program, "-O0");
    let (recording, ready, count) = (dir.join("rec"), dir.join("ready"), dir.join("count"));
    let record = format!(
        "exec '{}' record -o '{}' --no-symbolize -- '{}' '{}' '{}'",
        common::UHR,
        recording.display(),
        program.display(),
        ready.display(),
        count.display()
    );
    // script runs uhr on a terminal of its own, and passes its input on.
    let mut terminal = RecordingProcess(
        Command::new("script")
            .args(["-qec", &record, "/dev/null"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap(),
    );
    wait_for(&ready, &mut terminal.0);
    let mut input = terminal.0.stdin.take().unwrap();
    input.write_all(b"\x03").unwrap();
    input.flush().unwrap();
    assert!(terminal.wait().success());
    drop(input);
    assert_eq!(fs::read_to_string(count).unwrap(), "1");
    assert_eq!(manifest(&recording)["target"]["exit"]["code"], 0);
}

#[test]
fn records_the_signal_that_killed_the_target() {
    let dir = common::scratch("records_killing_signal");
    let recording = dir.join("rec");
    record(
        &recording,
        &["--no-symbolize"],
        &["sh", "-c", "kill -TERM $$"],
    );
    assert_eq!(manifest(&recording)["target"]["exit"]["signal"], 15);
}

#[test]
fn the_recording_starts_at_the_targets_exec() {
    let dir = common::scratch("starts_at_exec");
    let program = dir.join("cpu_bound");
    common::compile("cpu_bound", &program, "-O2");
    let recording = dir.join("rec");
    record(&recording, &[], &[program.to_str().unwrap(), "5"]);
    let overview = common::uhr(&["overview", recording.to_str().unwrap(), "--json"]);
    let overview: Value = serde_json::from_slice(&overview.stdout).unwrap();
    // Held, the process still ran uhr, under uhr's name.
    let threads = overview["threads"].as_array().unwrap();
    assert_eq!(threads.len(), 1, "{threads:?}");
    assert_eq!(threads[0]["names"], serde_json::json!(["cpu_bound"]));
}

#[test]
fn attaching_records_for_the_duration_and_leaves_the_process_alone() {
    let dir = common::scratch("attach_for_a_duration");
    let program = dir.join("cpu_bound");
    common::compile("cpu_bound", &program, "-O2");
    let mut running = Bystander::start(Command::new(&program).arg("100000"));
    let recording = dir.join("rec");
    let pid = running.0.id().to_string();
    let output = Command::new(common::UHR)
        .arg("record")
        .arg("-o")
        .arg(&recording)
        .args(["--no-symbolize", "--pid", &pid, "--duration", "1s"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(running.0.try_wait().unwrap().is_none(), "the process ended");

    let manifest = manifest(&recording);
    assert_eq!(manifest["target"]["launched"], false);
    assert!(
        manifest["target"]["exit"].is_null(),
        "{}",
        manifest["target"]
    );
    let seconds = (manifest["end_ns"].as_u64().unwrap() - manifest["start_ns"].as_u64().unwrap())
        as f64
        / 1e9;
    assert!((0.9..1.5).contains(&seconds), "captured {seconds} s");
    assert!(common::samples(&manifest) > 0, "{manifest}");
}

#[test]
fn attaches_to_a_process_whose_name_is_not_utf8() {
    let dir = common::scratch("attach_to_a_name_not_utf8");
    // The kernel cuts a name at 15 bytes, here within its last character.
    let name = OsStr::from_bytes(b"zz\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9");
    let program = dir.join(name);
    common::compile("cpu_bound", &program, "-O2");
    let running = Bystander::start(Command::new(&program).arg("100000"));
    let recording = dir.join("rec");
    let pid = running.0.id().to_string();
    let output = Command::new(common::UHR)
        .arg("record")
        .arg("-o")
        .arg(&recording)
        .args(["--no-symbolize", "--pid", &pid, "--duration", "300ms"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(common::samples(&manifest(&recording)) > 0);
}

/// uhr attached to `pid`, once it records.
fn attach(recording: &Path, log: &Path, pid: u32) -> RecordingProcess {
    let mut uhr = RecordingProcess(
        Command::new(common::UHR)
            .arg("record")
            .arg("-o")
            .arg(recording)
            .args(["--no-symbolize", "--pid", &pid.to_string()])
            .stderr(fs::File::create(log).unwrap())
            .process_group(0)
            .spawn()
            .unwrap(),
    );
    wait_until(&mut uhr.0, "the capture did not start", || {
        let log = fs::read_to_string(log).unwrap();
        log.contains("attached, recording")
    });
    uhr
}

#[test]
fn an_interrupt_ends_an_attached_capture_without_signalling_the_process() {
    let dir = common::scratch("interrupt_attached_capture");
    // SIGINT would end sleep.
    let mut running = Bystander::start(Command::new("sleep").arg("30"));
    let (recording, log) = (dir.join("rec"), dir.join("uhr.log"));
    let mut uhr = attach(&recording, &log, running.0.id());
    signal(uhr.0.id(), "-INT");
    let status = uhr.wait();
    assert!(
        status.success(),
        "{status}: {}",
        fs::read_to_string(&log).unwrap()
    );
    assert!(
        running.0.try_wait().unwrap().is_none(),
        "the process got the interrupt"
    );
    assert!(manifest(&recording)["target"]["exit"].is_null());
}

#[test]
fn an_attached_process_still_runs_when_perf_stops_first() {
    let dir = common::scratch("perf_stops_under_attached_process");
    let mut running = Bystander::start(Command::new("sleep").arg("30"));
    let (recording, log) = (dir.join("rec"), dir.join("uhr.log"));
    let mut uhr = attach(&recording, &log, running.0.id());
    let perf = child_running(uhr.0.id(), "perf").expect("perf runs");
    signal(perf, "-INT");
    assert!(uhr.wait().success());
    assert!(running.0.try_wait().unwrap().is_none());
    assert!(
        manifest(&recording)["target"]["exit"].is_null(),
        "{}",
        manifest(&recording)["target"]
    );
}

#[test]
fn a_target_that_asks_for_a_parent_death_signal_keeps_running() {
    if !common::require::tools(&["taskset", "setpriv"]) {
        return;
    }
    let dir = common::scratch("parent_death_signal");
    let recording = dir.join("rec");
    // On one CPU, the target asks for the signal before the thread that
    // started it would have exited, had it not lived on.
    let output = Command::new("taskset")
        .args(["-c", "0", common::UHR, "record", "--no-symbolize", "-o"])
        .arg(&recording)
        .args(["--", "setpriv", "--pdeathsig", "TERM", "sleep", "0.1"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(manifest(&recording)["target"]["exit"]["code"], 0);
}

#[test]
fn preserves_the_targets_numeric_exit_code() {
    let dir = common::scratch("preserves_target_exit_code");
    for code in [0, 23] {
        let recording = dir.join(format!("rec-{code}"));
        record(
            &recording,
            &["--no-symbolize"],
            &["sh", "-c", &format!("exit {code}")],
        );
        assert_eq!(manifest(&recording)["target"]["exit"]["code"], code);
    }
}

#[test]
fn refuses_a_frequency_above_one_sample_each_nanosecond() {
    let dir = common::scratch("refuses_frequency");
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let stderr = uhr_fails(&["record", "-o", rec, "-F", "1000000001", "--", "true"]);
    assert!(
        stderr.contains("1000000001 is not in 1..=1000000000"),
        "{stderr}"
    );
}

#[test]
fn refuses_a_staging_directory_left_behind() {
    let dir = common::scratch("refuses_leftover_staging");
    fs::create_dir(dir.join("rec.partial")).unwrap();
    let recording = dir.join("rec");
    let stderr = uhr_fails(&["record", "-o", recording.to_str().unwrap(), "--", "true"]);
    assert!(stderr.contains("rec.partial exists"), "{stderr}");
}

/// The perf of a uhr that uhr records watches the same processes, and some
/// of its records land in the outer recording's data.
#[test]
fn records_a_uhr_that_records() {
    let dir = common::scratch("records_a_uhr_that_records");
    let (outer, inner) = (dir.join("outer"), dir.join("inner"));
    let inner_arg = inner.to_str().unwrap();
    let target = [
        common::UHR,
        "record",
        "--no-symbolize",
        "-o",
        inner_arg,
        "--",
        "sh",
        "-c",
        "sleep 0.1; sleep 0.1",
    ];
    record(&outer, &["--no-symbolize"], &target);
    for recording in [&outer, &inner] {
        assert_eq!(
            manifest(recording)["target"]["exit"],
            serde_json::json!({"code": 0})
        );
    }
}

/// uhr checks perf only when it fails to start, and then says why from
/// perf's own error.
#[test]
fn says_why_perf_could_not_record() {
    let dir = common::scratch("says_why_perf_could_not_record");
    let bin = dir.join("bin");
    fs::create_dir(&bin).unwrap();
    let perf = bin.join("perf");
    fs::write(
        &perf,
        "#!/bin/sh\n\
         [ \"$1\" = --version ] && { echo 'perf version 6.8.12'; exit 0; }\n\
         echo 'perf_event_open blocked by this test' >&2\n\
         exit 1\n",
    )
    .unwrap();
    fs::set_permissions(&perf, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let ran = dir.join("ran");
    let recording = dir.join("rec");
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let output = Command::new(common::UHR)
        .args(["record", "-o"])
        .arg(&recording)
        .args(["--", "touch"])
        .arg(&ran)
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot record: perf recording probe failed"),
        "{stderr}"
    );
    assert!(
        stderr.contains("perf_event_open blocked by this test"),
        "{stderr}"
    );
    assert!(stderr.contains("fix: "), "{stderr}");
    assert!(!ran.exists(), "the target ran");
    assert!(!dir.join("rec.partial").exists());
}

/// Without the privileges to load eBPF, a recording says why it has no
/// syscall counts, nor wakeups. Asked for neither, it says nothing.
#[test]
fn says_why_syscalls_were_not_counted() {
    if !common::require::no_root_or_no_ebpf_programs() {
        return;
    }
    let dir = common::scratch("says_why_syscalls_were_not_counted");
    let recording = dir.join("rec");
    record(&recording, &[], &["true"]);
    let missing = &manifest(&recording)["missing_signals"];
    assert_eq!(missing[0]["signal"], "syscall_calls", "{missing}");
    assert_eq!(missing[1]["signal"], "wakeups", "{missing}");
    let reason = missing[0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("needs root") || reason.contains("built without its eBPF programs"),
        "{reason}"
    );

    let recording = dir.join("none");
    record(&recording, &["--no-syscalls", "--no-wakeups"], &["true"]);
    assert_eq!(
        manifest(&recording)["missing_signals"],
        serde_json::json!([])
    );
}
