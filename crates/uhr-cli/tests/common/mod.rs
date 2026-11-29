//! What the end-to-end tests share. This file builds wherever uhr does;
//! `unix` holds what needs root, and `linux` what needs uhr's eBPF programs
//! or the Linux kernel.

// Each test file uses a different part of this module.
#![allow(dead_code)]

#[cfg(target_os = "linux")]
mod linux;
pub mod require;
pub mod runtimes;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::Value;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unused_imports)]
pub use unix::*;

pub const UHR: &str = env!("CARGO_BIN_EXE_uhr");

pub const PROGRAMS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-programs");

/// Runs uhr and fails the test if it fails. Without the caller's glibc
/// tunables, as uhr keeps one's setting of whether glibc names memory.
pub fn uhr(args: &[&str]) -> Output {
    uhr_with_glibc_tunables(args, None)
}

/// Runs uhr as `uhr` does, with `tunables` as the glibc tunables.
pub fn uhr_with_glibc_tunables(args: &[&str], tunables: Option<&str>) -> Output {
    let mut command = Command::new(UHR);
    command.args(args).env_remove("GLIBC_TUNABLES");
    command.envs(tunables.map(|tunables| ("GLIBC_TUNABLES", tunables)));
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "uhr {args:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// `program` found in `PATH`. On macOS, outside the directories whose
/// programs System Integrity Protection keeps uhr's library out of.
pub fn find(program: &str) -> Option<PathBuf> {
    let protected: &[&str] = match cfg!(target_os = "macos") {
        true => &[
            "/bin",
            "/sbin",
            "/usr/bin",
            "/usr/sbin",
            "/usr/libexec",
            "/System",
        ],
        false => &[],
    };
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .filter(|dir| !protected.iter().any(|p| dir.starts_with(p)))
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

/// Whether glibc names the memory it maps when told to, as glibc 2.39 and
/// later do on Linux 5.17 and later, so that uhr has it do so at launch.
pub fn glibc_names_memory() -> bool {
    let maps = Command::new("cat")
        .arg("/proc/self/maps")
        .env("GLIBC_TUNABLES", "glibc.mem.decorate_maps=1")
        .output()
        .unwrap();
    String::from_utf8_lossy(&maps.stdout).contains("[anon: glibc:")
}

/// Runs uhr, which must fail, and returns what it wrote to its stderr.
pub fn uhr_fails(args: &[&str]) -> String {
    let output = Command::new(UHR).args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "uhr {args:?} did not fail:\n{stderr}"
    );
    stderr
}

/// What uhr prints for `args` and `--json`.
pub fn json(args: &[&str]) -> Value {
    let mut args = args.to_vec();
    args.push("--json");
    serde_json::from_slice(&uhr(&args).stdout).unwrap()
}

/// Records `command` to `recording` with `flags`.
pub fn record(recording: &Path, flags: &[&str], command: &[&str]) -> Output {
    let mut args = vec!["record", "-o", recording.to_str().unwrap()];
    args.extend(flags);
    args.push("--");
    args.extend(command);
    uhr(&args)
}

pub fn manifest(recording: impl AsRef<Path>) -> Value {
    let manifest = fs::read(recording.as_ref().join("manifest.json")).unwrap();
    serde_json::from_slice(&manifest).unwrap()
}

/// The rows of a query by function, with every function.
pub fn functions(recording: &str) -> Vec<Value> {
    let result = json(&[
        "query",
        recording,
        "--group-by",
        "function",
        "--top",
        "1000",
    ]);
    result["rows"].as_array().unwrap().clone()
}

pub fn share(row: &Value, which: &str) -> f64 {
    row[which].as_f64().unwrap()
}

/// The thread of an overview whose last name is `name`.
pub fn thread<'a>(overview: &'a Value, name: &str) -> &'a Value {
    overview["threads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["names"].as_array().unwrap().last().unwrap() == name)
        .unwrap_or_else(|| panic!("no thread named {name}: {}", overview["threads"]))
}

/// The node of a call-paths tree, or one under it, of `function`.
pub fn find_node<'a>(nodes: &'a Value, function: &str) -> Option<&'a Value> {
    nodes.as_array()?.iter().find_map(|node| {
        if node["function"] == function {
            Some(node)
        } else {
            find_node(&node["children"], function)
        }
    })
}

/// A process a test starts for uhr to attach to. Dropped, it is killed, so
/// that a test that fails leaves none running.
pub struct Bystander(pub Child);

impl Bystander {
    /// Starts `command`, with what it prints thrown away.
    pub fn start(command: &mut Command) -> Self {
        Self(command.stdout(Stdio::null()).spawn().unwrap())
    }

    pub fn id(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for Bystander {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// While a test records as root, uhr's eBPF programs run at the syscalls
/// and see the wakeups of every process, so tests that count either take
/// turns.
pub fn one_at_a_time() -> MutexGuard<'static, ()> {
    static EBPF: Mutex<()> = Mutex::new(());
    EBPF.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The CPU samples of a recording's manifest, whichever stream took them.
pub fn samples(manifest: &serde_json::Value) -> u64 {
    let streams = manifest["streams"].as_array().unwrap();
    let samples = streams.iter().map(|s| &s["coverage"]["stacks"]["samples"]);
    samples.filter_map(|n| n.as_u64()).sum()
}

pub fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Builds `test-programs/<program>.c`.
pub fn compile(program: &str, output: &Path, optimization: &str) {
    build(program, output, &[optimization]);
}

/// Builds `test-programs/<program>.c` with DWARF debug info.
pub fn compile_with_debug_info(program: &str, output: &Path, optimization: &str) {
    build(program, output, &[optimization, "-g"]);
}

/// Builds `test-programs/<program>.c` the way release builds often are.
pub fn compile_without_frame_pointers(program: &str, output: &Path, optimization: &str) {
    build(program, output, &[optimization, "-fomit-frame-pointer"]);
}

/// Builds `test-programs/<program>.c` with extra compiler flags.
pub fn compile_with_flags(program: &str, output: &Path, flags: &[&str]) {
    build(program, output, flags);
}

/// Builds `test-programs/<program>.rs` as rustc does by default: without
/// frame pointers, and on x86-64 Linux linked with lld.
pub fn compile_rust(program: &str, output: &Path) {
    let status = Command::new("rustc")
        .args(["-O", "-o"])
        .arg(output)
        .arg(format!("{PROGRAMS}/{program}.rs"))
        .status()
        .expect("running rustc");
    assert!(status.success(), "rustc failed");
}

/// `flags` come last, so they win over the defaults. Mach-O binaries always
/// have their UUID, which Apple's linker takes no flag for.
fn build(program: &str, output: &Path, flags: &[&str]) {
    let build_id = (!cfg!(target_os = "macos")).then_some("-Wl,--build-id");
    let status = Command::new("cc")
        .args(["-pthread", "-fno-omit-frame-pointer"])
        .args(build_id)
        .args(flags)
        .arg("-o")
        .arg(output)
        .arg(format!("{PROGRAMS}/{program}.c"))
        .status()
        .expect("running cc");
    assert!(status.success(), "cc failed");
}
