use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::process::{ChildStderr, Command, ExitStatus, Stdio};

use linux_perf_data::{PerfFileReader, linux_perf_event_reader::AttrFlags};
use uhr_core::doctor::{Check, Report, Status};
use uhr_core::error::with_causes;

use crate::ebpf;
use crate::kallsyms;
use crate::launch::{self, Held};
use crate::perf::{Perf, RecordOptions, Sampler, Target, Unwind, finished, is_dummy, perf_args};

/// Why a check could not tell what this host can do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot run perf")]
    Perf(#[source] io::Error),
    #[error("perf --version failed ({status}): {output}")]
    Version { status: ExitStatus, output: String },
    #[error("creating perf probe directory")]
    ProbeDirectory(#[source] io::Error),
    #[error("starting `true`")]
    Start(#[source] launch::Error),
    #[error("running `true`")]
    Run(#[source] launch::Error),
    #[error("cannot run perf recording probe")]
    Probe(#[source] io::Error),
    #[error("perf recording probe failed ({status}): {stderr}")]
    ProbeFailed { status: ExitStatus, stderr: String },
    #[error("waiting for the perf recording probe")]
    ProbeWait(#[source] io::Error),
    #[error("opening perf probe")]
    ProbeData(#[source] io::Error),
    #[error("reading perf probe")]
    ProbeRead(#[source] linux_perf_data::Error),
    #[error("perf probe did not record the requested events")]
    ProbeEvents,
}

/// What recording needs on this host.
pub fn check() -> Report {
    let mut report = check_perf();
    report.checks.push(check_ebpf());
    report
}

/// What uhr's eBPF programs need to sample and to count syscalls. Without
/// it the recordings still have everything perf records.
pub fn check_ebpf() -> Check {
    match ebpf::check() {
        Ok(None) => Check {
            status: Status::Ok,
            detail: "uhr can load its eBPF programs: they sample the target's stacks, and \
                     count and time its syscalls"
                .into(),
            fix: None,
        },
        Ok(Some(error)) => Check {
            status: Status::Limited,
            detail: format!(
                "uhr can load its eBPF programs, but not the one that sees processes map \
                 code: {}, so a runtime loaded after the exec gets its frames read only a \
                 while later",
                with_causes(&error)
            ),
            fix: None,
        },
        Err(error) => Check {
            status: Status::Limited,
            fix: match error {
                ebpf::Error::NotBuilt => Some(
                    "Install nightly Rust with rust-src and bpf-linker, and build uhr again: \
                     `rustup toolchain install nightly --component rust-src` and \
                     `cargo binstall bpf-linker`."
                        .into(),
                ),
                ebpf::Error::NotPermitted => Some(
                    "Record under sudo, or give the uhr executable CAP_BPF and CAP_PERFMON.".into(),
                ),
                ebpf::Error::PidNamespace => {
                    Some("Record from outside the container's PID namespace.".into())
                }
                _ => None,
            },
            detail: format!(
                "{}, so perf samples, and recordings have no syscall counts",
                with_causes(&error)
            ),
        },
    }
}

/// What CPU sampling with perf needs on this host.
pub fn check_perf() -> Report {
    let mut checks = vec![check_perf_binary()];
    if checks[0].status != Status::Blocked {
        checks.push(check_recording());
        checks.push(check_kernel_symbols());
        checks.push(check_dwarf_unwinding());
    }
    Report {
        checks,
        notes: vec![
            "By default, user stacks are unwound with frame pointers. Build with \
             -fno-omit-frame-pointer (C, C++) or -C force-frame-pointers=yes (Rust). \
             GCC still leaves them out of leaf functions that don't use the stack, \
             so stacks skip the caller of those functions. `uhr record --unwind dwarf` \
             needs no rebuild and finds those callers, at the cost of a stack copy in \
             every sample."
                .into(),
        ],
    }
}

/// What `uhr record --unwind dwarf` needs beyond frame-pointer sampling.
pub fn check_dwarf_unwinding() -> Check {
    if std::env::consts::ARCH != "x86_64" {
        return Check {
            status: Status::Limited,
            detail: "DWARF unwinding (--unwind dwarf) is only implemented for x86-64".into(),
            fix: Some("Record with frame pointers, the default.".into()),
        };
    }
    match perf_has_zstd() {
        Ok(true) => Check {
            status: Status::Ok,
            detail: "perf can compress the stack copies that --unwind dwarf records".into(),
            fix: None,
        },
        Ok(false) => Check {
            status: Status::Limited,
            detail: "perf was built without zstd, so --unwind dwarf would write every stack \
                     copy uncompressed"
                .into(),
            fix: Some("Use a perf built with zstd, or record with frame pointers.".into()),
        },
        Err(error) => Check {
            status: Status::Limited,
            detail: with_causes(&error),
            fix: None,
        },
    }
}

fn perf_has_zstd() -> Result<bool, Error> {
    let output = Command::new("perf")
        .args(["version", "--build-options"])
        .output()
        .map_err(Error::Perf)?;
    let options = String::from_utf8_lossy(&output.stdout);
    Ok(options.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("zstd:") && line.contains("[ on")
    }))
}

/// Runs `perf --version`, which also catches the Debian and Ubuntu wrapper
/// that exists but has no perf build for the running kernel.
pub fn perf_version() -> Result<String, Error> {
    let output = Command::new("perf")
        .arg("--version")
        .output()
        .map_err(Error::Perf)?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first = stderr
            .lines()
            .chain(stdout.lines())
            .find(|l| !l.trim().is_empty());
        return Err(Error::Version {
            status: output.status,
            output: first.unwrap_or("no output").to_owned(),
        });
    }
    let version = stdout.trim().trim_start_matches("perf version ").to_owned();
    Ok(version)
}

pub(crate) const INSTALL_PERF: &str = "Install perf for the running kernel: \
    `sudo apt install linux-tools-$(uname -r)` on Debian and Ubuntu, `sudo dnf install perf` \
    on Fedora.";

fn check_perf_binary() -> Check {
    match perf_version() {
        Ok(version) => Check {
            status: Status::Ok,
            detail: format!("perf {version}"),
            fix: None,
        },
        Err(error) => Check {
            status: Status::Blocked,
            detail: with_causes(&error),
            fix: Some(INSTALL_PERF.into()),
        },
    }
}

/// Run the actual backend: file capabilities and container restrictions can
/// give perf different permissions from this process.
fn check_recording() -> Check {
    match probe_recording(Path::new("perf")) {
        Ok(Probed::KernelToo) => Check {
            status: Status::Ok,
            detail: "perf can record user and kernel CPU samples and stacks, and off-CPU time and stacks".into(),
            fix: None,
        },
        Ok(Probed::UserOnly) => Check {
            status: Status::Limited,
            detail: "perf can record user CPU samples and stacks, and off-CPU time; kernel CPU samples and stacks, and off-CPU stacks, are excluded".into(),
            fix: Some("Allow kernel sampling through the perf executable's capabilities or the host's perf_event_paranoid setting.".into()),
        },
        Err(error) => Check {
            status: Status::Blocked,
            detail: with_causes(&error),
            fix: Some("Check perf's diagnostic above. For permission errors, configure access for the perf executable; container restrictions and perf_event_paranoid can also block it.".into()),
        },
    }
}

/// Kernel names can only be read while recording, so a host that hides
/// them loses them for good.
fn check_kernel_symbols() -> Check {
    let error = match kallsyms::check() {
        Ok(()) => {
            return Check {
                status: Status::Ok,
                detail: "kernel functions can be named: /proc/kallsyms shows their addresses"
                    .into(),
                fix: None,
            };
        }
        Err(error) => error,
    };
    let fix = match &error {
        kallsyms::Error::Hidden {
            kptr_restrict,
            perf_event_paranoid,
        } => Some(hidden_fix(*kptr_restrict, *perf_event_paranoid)),
        kallsyms::Error::Read(_) => None,
    };
    Check {
        status: Status::Limited,
        detail: format!("{error}, so kernel frames will have no names"),
        fix,
    }
}

/// The kernel shows the addresses to a process with CAP_SYSLOG, such as
/// root, unless kptr_restrict is 2, and to everyone when kptr_restrict is 0
/// and perf_event_paranoid at most 1.
fn hidden_fix(kptr_restrict: Option<i32>, perf_event_paranoid: Option<i32>) -> String {
    const KEEP: &str = "Put that in /etc/sysctl.d to keep it after a reboot.";
    const PARANOID: &str = "A perf_event_paranoid of 1 also lets every user profile the kernel.";
    let paranoid_ok = perf_event_paranoid.is_some_and(|p| p <= 1);
    let open_to_all = if paranoid_ok {
        "`sudo sysctl kernel.kptr_restrict=0`. ".to_owned()
    } else {
        format!("`sudo sysctl kernel.kptr_restrict=0 kernel.perf_event_paranoid=1`. {PARANOID} ")
    };
    match kptr_restrict {
        Some(level) if level >= 2 => format!(
            "At {level} the kernel hides them from root too. Set it to 1 and record as root, \
             or let every user see them with {open_to_all}{KEEP}"
        ),
        Some(0) => format!(
            "At kernel.kptr_restrict 0 the kernel only shows them to every user while \
             kernel.perf_event_paranoid is at most 1. Record as root, or set \
             `sudo sysctl kernel.perf_event_paranoid=1`. {PARANOID} {KEEP}"
        ),
        _ => format!("Record as root, or let every user see them with {open_to_all}{KEEP}"),
    }
}

/// What perf sampled when asked as `uhr record` asks it.
#[derive(Debug, PartialEq, Eq)]
enum Probed {
    /// The kernel's code too.
    KernelToo,
    /// User code only: perf leaves the kernel out where the host does not
    /// let it sample there.
    UserOnly,
}

/// Records `true` the way `uhr record` records a target: held, with perf
/// attached and sampling before it runs.
fn probe_recording(perf: &Path) -> Result<Probed, Error> {
    let dir = tempfile::tempdir().map_err(Error::ProbeDirectory)?;
    let data = dir.path().join("perf.data");
    let options = RecordOptions {
        target: Target::Launch(vec!["true".into()]),
        frequency_hz: 1,
        unwind: Unwind::FramePointers,
        off_cpu: true,
        wakeups: false,
        runtime_support: false,
        syscalls: false,
        skipped_syscalls: Vec::new(),
        memory: false,
        page_faults: false,
        sampler: Some(Sampler::Perf),
    };
    let held = Held::spawn(&["true".into()], &[]).map_err(Error::Start)?;
    let mut args = perf_args(&data, &options, true, None);
    // Permission errors from perf are suppressed by --quiet.
    args.retain(|arg| arg != "--quiet");
    args.extend([
        "--pid".into(),
        held.pid().to_string().into(),
        "--delay=-1".into(),
    ]);
    let mut probe = Perf::attach(perf, args, Stdio::piped()).map_err(Error::Probe)?;
    let mut stderr = probe.child.stderr.take();
    let failed = |status: ExitStatus, stderr: &mut Option<ChildStderr>| {
        let mut text = String::new();
        if let Some(stderr) = stderr {
            let _ = stderr.read_to_string(&mut text);
        }
        Error::ProbeFailed {
            status,
            stderr: text.trim().to_owned(),
        }
    };
    match probe.enable() {
        Ok(None) => {}
        Ok(Some(status)) => return Err(failed(status, &mut stderr)),
        Err(error) => return Err(Error::ProbeWait(error)),
    }
    let mut target = held.release().map_err(Error::Run)?;
    let _ = target.child.wait();
    probe.stop();
    let status = probe.wait().map_err(Error::ProbeWait)?;
    if !finished(status) {
        return Err(failed(status, &mut stderr));
    }
    let file = File::open(&data).map_err(Error::ProbeData)?;
    let reader = PerfFileReader::parse_file(BufReader::new(file)).map_err(Error::ProbeRead)?;
    // The CPU clock and the context switches. The dummy event that tracks
    // the target while sampling is off never samples the kernel.
    let events: Vec<_> = reader
        .perf_file
        .event_attributes()
        .iter()
        .filter(|e| !is_dummy(e.attributes()))
        .collect();
    if events.len() != 2 {
        return Err(Error::ProbeEvents);
    }
    let kernel_excluded = events
        .iter()
        .any(|e| e.attributes().flags.contains(AttrFlags::EXCLUDE_KERNEL));
    Ok(match kernel_excluded {
        true => Probed::UserOnly,
        false => Probed::KernelToo,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn suggests_what_shows_kernel_addresses_on_this_host() {
        let fix = hidden_fix(Some(1), Some(1));
        assert!(
            fix.contains("`sudo sysctl kernel.kptr_restrict=0`"),
            "{fix}"
        );
        let fix = hidden_fix(Some(1), Some(4));
        assert!(fix.contains("kernel.perf_event_paranoid=1`"), "{fix}");
        let fix = hidden_fix(Some(0), Some(2));
        assert!(
            fix.contains("`sudo sysctl kernel.perf_event_paranoid=1`"),
            "{fix}"
        );
        assert!(!fix.contains("kptr_restrict=0`"), "{fix}");
        let fix = hidden_fix(Some(2), None);
        assert!(
            fix.starts_with("At 2 the kernel hides them from root too"),
            "{fix}"
        );
    }

    #[test]
    fn reports_the_backends_actual_failure() {
        let dir = tempfile::tempdir().unwrap();
        let perf = dir.path().join("perf");
        std::fs::write(
            &perf,
            "#!/bin/sh\necho 'perf_event_open blocked by container' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&perf, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = probe_recording(&perf).unwrap_err().to_string();
        assert!(
            error.contains("perf_event_open blocked by container"),
            "{error}"
        );
    }
}
