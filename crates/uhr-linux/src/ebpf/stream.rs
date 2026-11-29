//! What the programs found, as a stream of a recording.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use uhr_core::error::with_causes;
use uhr_core::recording::{
    self, Collector, FaultSampling, MissingSignal, Recording, Signal, StackCoverage, Stream,
    StreamCoverage,
};

use super::{Counted, Error, Found, Options, Samples};
use crate::biases::{FAULTS_BIAS, TIMER_BIAS, unwinding};
use crate::outcome::Outcome;

/// What became of the stacks the programs sampled, once their samples were
/// converted.
pub(crate) struct Stacks {
    pub(crate) coverage: StackCoverage,
    /// Samples of processes perf has no record of, which are left out.
    pub(crate) untracked: u64,
}

const NOT_SAMPLED: &str = "uhr's eBPF programs see wakeups only where they sample CPU time, and \
                           perf sampled it";

/// What the stream says of itself, which each part of what the programs
/// found adds to.
#[derive(Default)]
struct Said {
    signals: Vec<Signal>,
    missing_signals: Vec<MissingSignal>,
    known_biases: Vec<String>,
    lost_events: u64,
}

/// Adds what the programs found to `recording` as a stream of their own, or
/// says why the syscalls were not counted, and the wakeups not seen, of
/// what was `asked` of them. `stacks` is what became of the stacks they
/// sampled, if they sampled, and `polled_every` how often the recorder had
/// them follow the CPUs.
pub(crate) fn add_stream(
    recording: &mut Recording,
    found: Outcome<Found, Error>,
    asked: &Options,
    stacks: Option<Stacks>,
    polled_every: Duration,
) {
    let found = match found {
        Outcome::Ran(found) => found,
        Outcome::Failed(error) => {
            let missing = [
                (Signal::SyscallCalls, asked.syscalls),
                (Signal::Wakeups, asked.wakeups),
            ];
            for (signal, _) in missing.into_iter().filter(|&(_, asked)| asked) {
                recording.manifest.missing_signals.push(MissingSignal {
                    signal,
                    reason: with_causes(&error),
                });
            }
            return;
        }
        Outcome::NotAsked => {
            if asked.wakeups {
                recording.manifest.missing_signals.push(MissingSignal {
                    signal: Signal::Wakeups,
                    reason: NOT_SAMPLED.into(),
                });
            }
            return;
        }
    };
    let mut said = Said::default();
    if let Some(samples) = &found.samples {
        samples.say_how_sampled(&mut said);
    }
    say_wakeups(&found.wakeups, asked.wakeups, &mut said);
    if let Some(stacks) = stacks.as_ref().filter(|stacks| stacks.untracked > 0) {
        said.known_biases.push(format!(
            "{} samples of threads perf has no record of are left out, as of processes the \
             target started while perf attached: perf has no record of their mappings either.",
            stacks.untracked
        ));
        said.lost_events += stacks.untracked;
    }
    let skipped: Vec<String> = match &found.syscalls {
        Some(_) if asked.syscalls => {
            let names: BTreeSet<&str> = asked.skipped.iter().map(|s| s.name()).collect();
            names.into_iter().map(str::to_owned).collect()
        }
        _ => Vec::new(),
    };
    if let Some(counted) = &found.syscalls {
        counted.say(found.attached, &skipped, &mut said);
    }
    if let Some(samples) = &found.samples {
        samples.say_which_cpus(polled_every, &mut said);
    }
    if found.let_go_late {
        said.known_biases.push(
            "A process that took the id of one of the target's just after it was reaped can have \
             gone unfollowed: without the kernel's BTF, uhr's eBPF programs let go of a process \
             only once the kernel frees it."
                .to_owned(),
        );
    }
    if found.unfollowed > 0 {
        said.known_biases.push(format!(
            "{} processes the target started are left out: uhr's eBPF programs had no room \
             left to follow them.",
            found.unfollowed
        ));
    }
    said.known_biases.push(
        "The overhead is the target's CPU time in the eBPF programs, from its samples. It leaves \
         out the kernel's way into them, their cost to other processes, whose syscalls run them \
         too, and the time they take to sample, which no sample can see."
            .to_owned(),
    );
    // Before theirs is among the streams.
    let overhead_ns = overhead_ns(recording, &found);
    let how = found.samples.as_ref().map(|samples| &samples.sampling);
    let collector = Collector::Ebpf {
        sampling: how.map(|how| recording::Sampling {
            event: "cpu-clock".into(),
            frequency_hz: 1_000_000_000 / how.period_ns,
            requested_frequency_hz: how.requested_frequency_hz,
        }),
        page_faults: how
            .and_then(|how| how.fault_period)
            .map(|period| FaultSampling {
                event: "page-faults".into(),
                period,
            }),
        call_interval_ns: found
            .syscalls
            .is_some()
            .then_some(1 << uhr_ebpf::CALL_INTERVAL_SHIFT),
        skipped_syscalls: skipped,
        programs: found.tags,
    };
    recording.manifest.streams.push(Stream {
        id: "ebpf".into(),
        collector,
        signals: said.signals,
        missing_signals: said.missing_signals,
        coverage: StreamCoverage {
            lost_events: said.lost_events,
            stacks: stacks.map(|stacks| stacks.coverage),
            overhead_ns,
            known_biases: said.known_biases,
        },
    });
    if let Some(counted) = found.syscalls {
        recording.syscall_calls = counted.calls;
    }
}

/// The target's CPU time in the programs, from the samples that show them
/// in their kernel stacks, whichever collector took those. Asked before the
/// programs' stream is among the recording's.
fn overhead_ns(recording: &Recording, found: &Found) -> Option<u64> {
    let streams = &recording.manifest.streams;
    let kernel_sampled = streams
        .iter()
        .any(|stream| stream.signals.contains(&Signal::KernelStacks));
    recording
        .in_programs(&found.tags)
        .filter(|_| kernel_sampled || found.samples.is_some())
        .map(|own| {
            recording
                .samples
                .iter()
                .filter(|s| s.stack.is_some_and(|stack| own[stack as usize]))
                .map(|s| s.cpu_ns)
                .sum()
        })
}

/// `asked` if the programs were to see the target's threads woken.
fn say_wakeups(wakeups: &Outcome<u64, Error>, asked: bool, said: &mut Said) {
    match wakeups {
        Outcome::Ran(dropped) => {
            said.signals.push(Signal::Wakeups);
            said.known_biases.push(
                "A wakeup by a thread of a process outside the target has only that thread's \
                 kernel frames: uhr names the user code of the target's processes only."
                    .to_owned(),
            );
            if *dropped > 0 {
                said.known_biases.push(format!(
                    "{dropped} wakeups found uhr's buffer for them full, so the times off CPU \
                     they ended say nothing of when the threads were woken."
                ));
            }
            said.lost_events += dropped;
        }
        Outcome::Failed(error) => said.missing_signals.push(MissingSignal {
            signal: Signal::Wakeups,
            reason: with_causes(&error),
        }),
        Outcome::NotAsked if asked => said.missing_signals.push(MissingSignal {
            signal: Signal::Wakeups,
            reason: NOT_SAMPLED.into(),
        }),
        Outcome::NotAsked => {}
    }
}

impl Samples {
    fn say_how_sampled(&self, said: &mut Said) {
        said.signals.extend([
            Signal::UserCPUSamples,
            Signal::KernelCPUSamples,
            Signal::UserStacks,
            Signal::KernelStacks,
        ]);
        let (_, unwinding_bias) = unwinding(self.sampling.stack_bytes);
        said.known_biases.extend(
            [
                TIMER_BIAS,
                unwinding_bias,
                "Time in BPF programs at kprobes and tracepoints, which other tools load, has no \
                 samples: the kernel runs no program at a perf event while one of those runs.",
            ]
            .map(String::from),
        );
        said.lost_events += self.dropped;
        let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
        for reason in self.interpreters.unsupported.values() {
            *unsupported.entry(with_causes(reason)).or_default() += 1;
        }
        said.known_biases
            .extend(unsupported.into_iter().map(|(reason, processes)| {
                format!(
                    "{processes} processes ran an interpreter whose frames uhr did not read, so \
                     their stacks show only its own code: {reason}."
                )
            }));
        if self.sampling.fault_period.is_some() {
            said.signals.push(Signal::PageFaults);
            said.known_biases.extend(
                [
                    FAULTS_BIAS,
                    "uhr's eBPF programs count the page faults of every process on a CPU, and \
                     sample the one at each period, so the target's count is right on average, \
                     but less sure the more other processes fault there.",
                ]
                .map(String::from),
            );
        }
    }

    /// `polled_every` is how often the recorder had the programs follow the
    /// CPUs.
    fn say_which_cpus(&self, polled_every: Duration, said: &mut Said) {
        if !self.tells_guests {
            said.known_biases.push(
                "Time a thread runs a virtual machine's guest counts as kernel time in the code \
                 that entered it: without the kernel's BTF, uhr's eBPF programs can't tell it \
                 apart."
                    .to_owned(),
            );
        }
        if self.late_cpus > 0 {
            said.known_biases.push(format!(
                "{} CPUs came online during the capture, and each went unsampled for up to {} ms.",
                self.late_cpus,
                polled_every.as_millis()
            ));
        }
        if self.restarted_cpus > 0 {
            said.known_biases.push(format!(
                "{} CPUs went offline and back during the capture, as across a suspend, and went \
                 unsampled for up to {} ms in all, until uhr started their sampling again.",
                self.restarted_cpus,
                self.unsampled_ns / 1_000_000
            ));
        }
        if self.unsampled_cpus > 0 {
            said.known_biases.push(format!(
                "{} CPUs came online during the capture, and uhr's eBPF programs could not \
                 sample them.",
                self.unsampled_cpus
            ));
        }
    }
}

impl Counted {
    /// `attached` if the target already ran when the programs started, and
    /// `skipped` the syscalls they were asked not to count, by name.
    fn say(&self, attached: bool, skipped: &[String], said: &mut Said) {
        said.signals.push(Signal::SyscallCalls);
        said.known_biases.extend(
            [
                "Each call's time includes part of what the eBPF programs take, which for a \
                 quick syscall is more than the call itself.",
                "Syscalls of 32-bit code are named from the 64-bit table, so their names are \
                 wrong.",
            ]
            .map(String::from),
        );
        if attached {
            said.known_biases
                .push("Calls a thread was already in when uhr attached are left out.".to_owned());
        }
        if !skipped.is_empty() {
            said.known_biases.push(format!(
                "uhr was asked not to count the calls of {}, so their time is in the stacks \
                 only.",
                skipped.join(", ")
            ));
        }
        if self.missed_renames > 0 {
            said.known_biases.push(format!(
                "Without the kernel's BTF, uhr's eBPF programs could not see which thread {} \
                 renames by another thread were of, so the counted calls have no thread names.",
                self.missed_renames
            ));
        }
        said.lost_events += self.lost;
    }
}
