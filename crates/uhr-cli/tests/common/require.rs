//! What a test needs of the host beyond perf and a C compiler, and what it
//! does where the host lacks it. Each is decided before the test records,
//! so that nothing uhr gets wrong can pass for something the host lacks.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use super::{UHR, find};

/// What a test does without something it needs: it says so, and passes.
/// Every test that lacks something comes through here, so a panic here
/// makes them fail instead.
pub fn skip(need: &str) {
    eprintln!("skipped: needs {need}");
}

/// `found`, or having skipped for want of `need`, `None`.
pub fn or_skip<T>(found: Option<T>, need: &str) -> Option<T> {
    if found.is_none() {
        skip(need);
    }
    found
}

/// Root through sudo without a password.
pub fn root() -> bool {
    static ROOT: OnceLock<bool> = OnceLock::new();
    let root = *ROOT.get_or_init(|| {
        let sudo = Command::new("sudo").args(["-n", "true"]).output();
        sudo.is_ok_and(|output| output.status.success())
    });
    or_skip(root.then_some(()), "root through sudo without a password").is_some()
}

/// Root, and a uhr built with its eBPF programs. As root they then sample
/// and count syscalls, so a recording without their stream is a failure.
pub fn ebpf() -> bool {
    root()
        && or_skip(
            ebpf_built().then_some(()),
            "a uhr built with its eBPF programs",
        )
        .is_some()
}

/// A uhr that may not load its eBPF programs, as one without root has.
pub fn no_ebpf() -> bool {
    let loads = doctor().contains("uhr can load its eBPF programs");
    let need = "to run where uhr may not load its eBPF programs, as without root";
    or_skip((!loads).then_some(()), need).is_some()
}

/// A uhr that may not load its eBPF programs for want of root or of the
/// programs, the two reasons a test of what it says then knows. As root it
/// can lack them for others, as in a PID namespace of its own.
#[cfg(target_os = "linux")]
pub fn no_root_or_no_ebpf_programs() -> bool {
    // SAFETY: the call only reads an id of this process.
    let root = unsafe { libc::geteuid() } == 0;
    let need = "to run as a user other than root, or a uhr built without its eBPF programs";
    or_skip((!root || !ebpf_built()).then_some(()), need).is_some()
}

/// uhr says so before it tries to load them, whoever runs it.
fn ebpf_built() -> bool {
    !doctor().contains("built without its eBPF programs")
}

/// What `uhr doctor` says of this host, to this user.
fn doctor() -> &'static str {
    static DOCTOR: OnceLock<String> = OnceLock::new();
    DOCTOR.get_or_init(|| {
        let output = Command::new(UHR).args(["doctor", "--json"]).output();
        String::from_utf8_lossy(&output.expect("running uhr doctor").stdout).into_owned()
    })
}

/// `program` in `PATH`, which `need` says the test needs, as "Lua 5.4".
pub fn program(program: &str, need: &str) -> Option<PathBuf> {
    or_skip(find(program), need)
}

/// Every one of `tools` in `PATH`.
pub fn tools(tools: &[&str]) -> bool {
    let all = tools.iter().all(|tool| find(tool).is_some());
    or_skip(all.then_some(()), &tools.join(" and ")).is_some()
}

/// The kernel's BTF, by which uhr's eBPF programs find what they read.
pub fn kernel_btf() -> bool {
    let btf = fs::metadata("/sys/kernel/btf/vmlinux").is_ok();
    or_skip(btf.then_some(()), "the kernel's BTF").is_some()
}

/// A kernel in which processes can name their memory.
#[cfg(target_os = "linux")]
pub fn named_memory() -> bool {
    let need = "Linux 5.17 or later, built with CONFIG_ANON_VMA_NAME";
    or_skip(super::kernel_names_memory().then_some(()), need).is_some()
}

pub const KERNEL_ADDRESSES: &str =
    "the kernel's addresses in /proc/kallsyms, for the names of its code";

/// The kernel's names, which a recording has `saved` where /proc/kallsyms
/// showed uhr the kernel's addresses.
pub fn kernel_symbols(saved: bool) -> bool {
    or_skip(saved.then_some(()), KERNEL_ADDRESSES).is_some()
}
