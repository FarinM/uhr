use std::collections::BTreeMap;

use serde::Serialize;

use crate::functions::Functions;
use crate::metric::ratio;
use crate::recording::{MissingSignal, Origin, Recording, Signal, Unwinding};
use crate::symbols::{Source, SourceStatus, Symbols};

/// What a result can't see because of how the recording was made. Every
/// result carries it.
#[derive(Debug, Clone, Serialize)]
pub struct Coverage {
    /// This and the next four count the whole recording, whatever the
    /// filter. The stack counts cover every stack: one per CPU sample, one
    /// per thread going off CPU, and one per wakeup.
    pub lost_events: u64,
    /// `None` if a stream does not see them.
    pub throttle_events: Option<u64>,
    pub stacks_at_stack_limit: u64,
    /// Stacks that went on past the end of their stack copy, so their outer
    /// callers are missing. `None` without DWARF unwinding.
    pub stacks_cut_at_stack_copy: Option<u64>,
    /// Stacks of 32-bit code, which DWARF unwinding cannot walk. `None`
    /// without DWARF unwinding.
    pub stacks_not_unwound: Option<u64>,
    pub missing_signals: Vec<MissingSignal>,
    /// The measured overhead of each stream that has one. For `ebpf`, the
    /// target's CPU time in uhr's programs. The others are in `unknown`.
    pub overhead_ns: BTreeMap<String, u64>,
    /// What this result cannot account for because it was not measured.
    pub unknown: Vec<String>,
    pub known_biases: Vec<String>,
}

impl Coverage {
    pub(crate) fn of(recording: &Recording) -> Self {
        let mut coverage = Coverage {
            lost_events: 0,
            throttle_events: None,
            stacks_at_stack_limit: 0,
            stacks_cut_at_stack_copy: None,
            stacks_not_unwound: None,
            missing_signals: Vec::new(),
            overhead_ns: BTreeMap::new(),
            unknown: Vec::new(),
            known_biases: Vec::new(),
        };
        let mut throttling_unknown = false;
        for stream in &recording.manifest.streams {
            let c = &stream.coverage;
            coverage.lost_events += c.lost_events;
            let stacks = c.stacks.as_ref();
            if let Some(stacks) = stacks {
                match stacks.throttle_events {
                    Some(throttled) => {
                        if !throttling_unknown {
                            *coverage.throttle_events.get_or_insert(0) += throttled;
                        }
                    }
                    None if matches!(
                        stream.collector,
                        crate::recording::Collector::Mach { .. }
                    ) => {}
                    None => {
                        throttling_unknown = true;
                        coverage.throttle_events = None;
                        coverage
                            .unknown
                            .push(format!("throttling of stream {}'s sampling", stream.id));
                    }
                }
                coverage.stacks_at_stack_limit += stacks.stacks_at_stack_limit;
                if let Some(cut) = stacks.stacks_cut_at_stack_copy {
                    *coverage.stacks_cut_at_stack_copy.get_or_insert(0) += cut;
                }
                if let Some(skipped) = stacks.stacks_not_unwound {
                    *coverage.stacks_not_unwound.get_or_insert(0) += skipped;
                    if skipped > 0 {
                        coverage.unknown.push(format!(
                            "callers in {skipped} stacks of 32-bit code in stream {}, which DWARF \
                             unwinding cannot walk",
                            stream.id
                        ));
                    }
                }
            }
            coverage
                .missing_signals
                .extend(stream.missing_signals.iter().cloned());
            if stream
                .missing_signals
                .iter()
                .any(|m| m.signal == Signal::KernelCPUSamples)
            {
                coverage.unknown.push(format!(
                    "CPU time in the kernel: stream {} did not sample it, so totals and shares \
                     leave it out",
                    stream.id
                ));
            }
            coverage.known_biases.extend(c.known_biases.iter().cloned());
            match c.overhead_ns {
                Some(ns) => {
                    coverage.overhead_ns.insert(stream.id.clone(), ns);
                }
                None => coverage
                    .unknown
                    .push(format!("profiler overhead of stream {}", stream.id)),
            }
            let Some(stacks) = stacks else {
                continue;
            };
            match (stacks.unwinding, stacks.stacks_cut_at_stack_copy) {
                (Unwinding::FramePointers, _) => coverage.unknown.push(format!(
                    "stacks of stream {} cut short where frame pointers are missing",
                    stream.id
                )),
                (Unwinding::Dwarf, Some(cut)) if cut > 0 => coverage.unknown.push(format!(
                    "outer callers of {cut} stacks of stream {}, which were deeper than \
                     their {}-byte stack copy",
                    stream.id,
                    stacks.stack_copy_bytes.unwrap_or_default()
                )),
                (Unwinding::Dwarf, _) => {}
                (Unwinding::UnwindTables, _) => coverage.unknown.push(format!(
                    "stacks of stream {} cut short in code that has neither unwind tables \
                     nor frame pointers",
                    stream.id
                )),
            }
            for walks in &stacks.interpreters {
                let of = format!(
                    "{} {} in stream {}",
                    walks.runtime, walks.version, stream.id
                );
                let notes = [
                    (
                        walks.before_found,
                        "samples taken before uhr found the runtime",
                    ),
                    (walks.failed, "samples whose frames could not be read"),
                    (
                        walks.unsearched,
                        "samples of threads among more than uhr searches",
                    ),
                    (
                        walks.cut,
                        "samples whose frames went on past the most uhr reads",
                    ),
                    (walks.unread_frames, "frames whose code could not be read"),
                    (
                        walks.unmatched,
                        "samples whose native stacks lost the interpreter's frames, so where \
                         its frames went is a guess",
                    ),
                ];
                for (count, what) in notes.into_iter().filter(|(count, _)| *count > 0) {
                    coverage
                        .unknown
                        .push(format!("frames of {of}: {count} {what}"));
                }
            }
        }
        coverage
            .missing_signals
            .extend(recording.manifest.missing_signals.iter().cloned());
        coverage
    }
}

/// How much of a result's amount is of stacks whose frames have names.
/// Which frames of a stack count is the result's to say.
#[derive(Default)]
pub(crate) struct Names {
    named: u64,
    unnamed: BTreeMap<Origin, u64>,
    /// Of the stack being added, each once. Kept between stacks, as a
    /// vector keeps its room when emptied, so that adding one allocates
    /// nothing.
    origins: Vec<Origin>,
}

impl Names {
    /// Adds a stack's amount, `weight`, of which `counted` are the functions
    /// that count. Placeholders are no names.
    pub(crate) fn add(
        &mut self,
        functions: &Functions,
        counted: impl IntoIterator<Item = u32>,
        weight: u64,
    ) {
        if weight == 0 {
            return;
        }
        self.origins.clear();
        for function in counted.into_iter().map(|f| functions.get(f)) {
            if function.name.is_none() && !self.origins.contains(&function.origin) {
                self.origins.push(function.origin);
            }
        }
        if self.origins.is_empty() {
            self.named += weight;
        }
        // A stack with unnamed frames of two origins counts for both.
        for &origin in &self.origins {
            *self.unnamed.entry(origin).or_insert(0) += weight;
        }
    }

    /// Of `whole`, the share with every counted frame named, `None` of
    /// nothing, and the share with an unnamed one of each origin.
    pub(crate) fn shares(self, whole: u64) -> (Option<f64>, BTreeMap<Origin, f64>) {
        let unnamed = self.unnamed.into_iter();
        (
            ratio(self.named, whole),
            unnamed
                .map(|(origin, amount)| (origin, amount as f64 / whole as f64))
                .collect(),
        )
    }
}

/// Whether a result could name the code it shows.
#[derive(Debug, Clone, Serialize)]
pub struct SymbolCoverage {
    pub symbolized: bool,
    /// Files whose frames got no names, or names that could not be checked.
    pub symbol_problems: Vec<Source>,
    /// Files with named code but no debug info for any of it. Calls inlined
    /// there are not expanded, so their time counts for the function they
    /// were inlined into.
    pub without_debug_info: Vec<String>,
}

impl SymbolCoverage {
    pub(crate) fn of(recording: &Recording, symbols: Option<&Symbols>) -> Self {
        let Some(symbols) = symbols else {
            return Self {
                symbolized: false,
                symbol_problems: Vec::new(),
                without_debug_info: Vec::new(),
            };
        };
        // Startup code and hand-written assembly often lack debug info even
        // in a file built with it, so only a file without any counts.
        let mut debug_info: BTreeMap<&str, bool> = BTreeMap::new();
        for (id, frame) in recording.frames.iter().enumerate() {
            if let (Origin::Binary, Some(mapping)) = (frame.origin, frame.mapping)
                && symbols.names[id].is_some()
            {
                let path = recording.mappings[mapping as usize].path.as_str();
                if is_preload_library(path) {
                    continue;
                }
                *debug_info.entry(path).or_default() |= !symbols.inline[id].is_empty();
            }
        }
        let without_debug_info = debug_info
            .into_iter()
            .filter(|&(_, has)| !has)
            .map(|(path, _)| path.to_owned());
        Self {
            symbolized: true,
            symbol_problems: symbols
                .sources
                .iter()
                .filter(|s| s.status != SourceStatus::Resolved)
                .cloned()
                .collect(),
            without_debug_info: without_debug_info.collect(),
        }
    }
}

/// uhr's own macOS preload helper, injected to hand off task ports.
fn is_preload_library(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.starts_with("uhr-preload-") && name.ends_with(".dylib")
}
