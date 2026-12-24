use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::functions::{self, Functions};
use crate::recording::{
    FaultSample, KernelSymbols, MemoryReading, Mode, OffCPUInterval, Recording, RegionKind,
    RegionMemory, Sample,
};
use crate::regions;
use crate::syscalls::{self, InSyscall};
use crate::threads::{Lifetimes, ThreadNames};

/// Which samples and off-CPU intervals a result covers. An empty list
/// matches everything. The values in one list are alternatives, and every
/// list has to match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Filter {
    pub pids: Vec<u32>,
    /// Matches every lifetime of a reused thread id.
    pub tids: Vec<u32>,
    /// Patterns for the name the thread had when the sample was taken, or
    /// when it went off CPU. `*` matches any run of characters and `?` one
    /// character.
    pub thread_names: Vec<String>,
    /// Off-CPU time has no mode, so any mode leaves it out.
    pub modes: Vec<Mode>,
    /// Functions, by id or by a name only one function has. A sample or
    /// off-CPU interval passes if its stack contains one of them.
    pub under: Vec<String>,
    /// Syscalls by name, as `read`. A sample or off-CPU interval passes if
    /// its stack is in one of them.
    pub syscalls: Vec<String>,
    /// Kinds of memory region. A page-fault sample passes if it was in one
    /// of them. CPU samples and off-CPU time were in none, so any leaves
    /// them out.
    pub regions: Vec<RegionKind>,
    /// Offset from the recording start, inclusive. Off-CPU intervals are
    /// cut to the time range.
    pub from_ns: Option<u64>,
    /// Offset from the recording start, exclusive.
    pub to_ns: Option<u64>,
}

/// Why a filter could not be applied.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `under` names a function that is not there, or not only once, or
    /// the filter needs names the recording does not have yet.
    #[error(transparent)]
    Function(#[from] functions::Error),
    #[error("the recording has no kernel function names, so its syscalls are unknown: {0}")]
    NoKernelNames(String),
    #[error(
        "no stack in the recording is in the syscall {name:?}, and no call of it was counted. \
         Its syscalls are: {}",
        if .known.is_empty() { "none".to_owned() } else { .known.join(", ") }
    )]
    NoSuchSyscall { name: String, known: Vec<String> },
    #[error(
        "only page faults were in regions of memory: filter by region in a query with --metric \
         page-faults"
    )]
    RegionsOfPageFaults,
}

impl Filter {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Works out what passes, once for all the tables a result reads. Fails
    /// if `under` names a function that is not in the stacks, or a name
    /// several functions share, or `syscalls` a syscall no stack is in.
    pub(crate) fn resolve<'a>(
        &'a self,
        recording: &'a Recording,
        functions: &Functions,
    ) -> Result<Selection<'a>, Error> {
        Ok(Selection {
            filter: self,
            recording,
            stacks: self.stacks(recording, functions)?,
            in_regions: (!self.regions.is_empty()).then(|| regions::of_faults(recording)),
            names: (!self.thread_names.is_empty()).then(|| NameMatcher::new(recording)),
            range: self.time_range(recording.manifest.start_ns),
            user_outside: !self.syscalls.is_empty() && syscalls::by_user_frames(recording),
        })
    }

    /// Whether only page faults can pass: with a filter by region, as
    /// nothing else was in a region of memory.
    pub(crate) fn only_page_faults(&self) -> bool {
        !self.regions.is_empty()
    }

    /// Fails for a filter only page faults pass, for a result that has
    /// none: it would show nothing, as though nothing were. A result that
    /// has them too leaves the rest out without a word.
    pub(crate) fn without_regions(&self) -> Result<(), Error> {
        match self.only_page_faults() {
            true => Err(Error::RegionsOfPageFaults),
            false => Ok(()),
        }
    }

    /// Whether memory readings can pass: memory is read per process, not
    /// per thread, mode or stack.
    pub(crate) fn takes_memory(&self) -> bool {
        self.tids.is_empty()
            && self.thread_names.is_empty()
            && self.modes.is_empty()
            && self.under.is_empty()
            && self.syscalls.is_empty()
            && !self.only_page_faults()
    }

    /// Whether each stack passes `under` and `syscalls`. `None` without
    /// either.
    fn stacks(
        &self,
        recording: &Recording,
        functions: &Functions,
    ) -> Result<Option<Vec<bool>>, Error> {
        let under = self.stacks_under(recording, functions)?;
        let in_syscalls = self.stacks_in_syscalls(recording, functions)?;
        Ok(match (under, in_syscalls) {
            (Some(under), Some(in_syscalls)) => {
                Some(under.iter().zip(&in_syscalls).map(|(a, b)| a & b).collect())
            }
            (under, in_syscalls) => under.or(in_syscalls),
        })
    }

    /// Whether each stack is in a syscall of `syscalls`. `None` without
    /// `syscalls`.
    fn stacks_in_syscalls(
        &self,
        recording: &Recording,
        functions: &Functions,
    ) -> Result<Option<Vec<bool>>, Error> {
        if self.syscalls.is_empty() {
            return Ok(None);
        }
        if !functions.symbolized() {
            return Err(functions::Error::NotSymbolized.into());
        }
        if let KernelSymbols::Unavailable { reason } = &recording.manifest.kernel_symbols
            && !syscalls::by_user_frames(recording)
        {
            return Err(Error::NoKernelNames(reason.clone()));
        }
        let in_syscall = syscalls::of_stacks(recording, functions);
        let counted: Vec<String> = recording
            .syscall_calls
            .iter()
            .map(syscalls::calls_name)
            .collect();
        let mut known: Vec<&str> = in_syscall
            .iter()
            .filter_map(|s| match s {
                Some(InSyscall::Named(name)) => Some(*name),
                _ => None,
            })
            .chain(counted.iter().map(String::as_str))
            .collect();
        known.sort_unstable();
        known.dedup();
        if let Some(name) = self.syscalls.iter().find(|s| !known.contains(&s.as_str())) {
            return Err(Error::NoSuchSyscall {
                name: name.clone(),
                known: known.iter().map(|&s| s.to_owned()).collect(),
            });
        }
        Ok(Some(
            in_syscall
                .iter()
                .map(|s| match s {
                    Some(InSyscall::Named(name)) => self.syscalls.iter().any(|w| w == name),
                    _ => false,
                })
                .collect(),
        ))
    }

    /// Whether each stack contains a function of `under`. `None` without
    /// `under`.
    fn stacks_under(
        &self,
        recording: &Recording,
        functions: &Functions,
    ) -> Result<Option<Vec<bool>>, functions::Error> {
        if self.under.is_empty() {
            return Ok(None);
        }
        let wanted = self
            .under
            .iter()
            .map(|wanted| functions.select(wanted))
            .collect::<Result<HashSet<u32>, _>>()?;
        Ok(Some(
            recording
                .stacks
                .iter()
                .map(|stack| functions.expand(stack).any(|f| wanted.contains(&f)))
                .collect(),
        ))
    }

    /// Whether a thread with these ids, and these names over its life, can
    /// have samples that pass.
    pub(crate) fn matches_thread<'n>(
        &self,
        pid: u32,
        tid: u32,
        mut names: impl Iterator<Item = &'n str>,
    ) -> bool {
        (self.pids.is_empty() || self.pids.contains(&pid))
            && (self.tids.is_empty() || self.tids.contains(&tid))
            && (self.thread_names.is_empty() || names.any(|name| self.matches_name(name)))
    }

    pub(crate) fn matches_name(&self, name: &str) -> bool {
        self.thread_names
            .iter()
            .any(|pattern| matches_glob(pattern, name))
    }

    /// The time range in absolute times, end exclusive. `None` if nothing
    /// can be in it.
    fn time_range(&self, start_ns: Option<u64>) -> Option<(u64, u64)> {
        if self.from_ns.is_none() && self.to_ns.is_none() {
            return Some((0, u64::MAX));
        }
        // Without a start, offsets are meaningless.
        let start = start_ns?;
        Some((
            start.saturating_add(self.from_ns.unwrap_or(0)),
            self.to_ns.map_or(u64::MAX, |to| start.saturating_add(to)),
        ))
    }
}

/// What of one recording passes a filter.
pub(crate) struct Selection<'a> {
    filter: &'a Filter,
    recording: &'a Recording,
    /// Whether each stack passes `under` and `syscalls`. `None` without
    /// either.
    stacks: Option<Vec<bool>>,
    /// The region each page-fault sample was in, with a filter by region.
    in_regions: Option<Vec<Option<u32>>>,
    names: Option<NameMatcher<'a>>,
    /// In absolute times, end exclusive. `None` if nothing can be in it.
    range: Option<(u64, u64)>,
    /// With a filter by syscall, where user frames tell the syscall: a
    /// sample in user mode is in none.
    user_outside: bool,
}

impl<'a> Selection<'a> {
    /// Further restricts the selection to stacks containing `function`.
    pub(crate) fn require_function(&mut self, functions: &Functions, function: u32) {
        let has: Vec<bool> = self
            .recording
            .stacks
            .iter()
            .map(|stack| functions.expand(stack).any(|f| f == function))
            .collect();
        self.stacks = Some(match self.stacks.take() {
            Some(prev) => prev.into_iter().zip(has).map(|(a, b)| a && b).collect(),
            None => has,
        });
    }

    /// The CPU samples that pass.
    pub(crate) fn samples(&self) -> impl Iterator<Item = &'a Sample> + '_ {
        let samples = match self.filter.only_page_faults() {
            true => &[],
            false => &self.recording.samples[..],
        };
        let taken = self.taken(samples, |s| Taken {
            pid: s.pid,
            tid: s.tid,
            mode: s.mode,
            time_ns: s.time_ns,
            stack: s.stack,
        });
        taken.map(|(_, sample)| sample)
    }

    /// The page-fault samples that pass, with their places in the
    /// recording's.
    pub(crate) fn page_faults(&self) -> impl Iterator<Item = (usize, &'a FaultSample)> + '_ {
        let (filter, recording) = (self.filter, self.recording);
        let taken = self.taken(&recording.page_faults, |s| Taken {
            pid: s.pid,
            tid: s.tid,
            mode: s.mode,
            time_ns: s.time_ns,
            stack: Some(s.stack),
        });
        taken.filter(move |&(at, _)| {
            self.in_regions.as_ref().is_none_or(|in_regions| {
                in_regions[at].is_some_and(|row| {
                    filter
                        .regions
                        .contains(&recording.regions[row as usize].kind)
                })
            })
        })
    }

    /// What passes of `taken`, samples of threads on CPU, as `of` says, with
    /// their places in it.
    fn taken<T>(
        &self,
        taken: &'a [T],
        of: fn(&T) -> Taken,
    ) -> impl Iterator<Item = (usize, &'a T)> + '_ {
        let filter = self.filter;
        taken.iter().enumerate().filter(move |(_, sample)| {
            let sample = of(sample);
            (filter.pids.is_empty() || filter.pids.contains(&sample.pid))
                && (filter.tids.is_empty() || filter.tids.contains(&sample.tid))
                && (filter.modes.is_empty() || filter.modes.contains(&sample.mode))
                && !(self.user_outside && sample.mode == Mode::User)
                && self.in_time_range(sample.time_ns)
                && self
                    .stacks
                    .as_ref()
                    .is_none_or(|stacks| sample.stack.is_some_and(|stack| stacks[stack as usize]))
                && self.names.as_ref().is_none_or(|names| {
                    names.matches(filter, sample.pid, sample.tid, sample.time_ns)
                })
        })
    }

    /// The off-CPU intervals that pass, each cut to the time range. None
    /// with a filter by mode: time off CPU has none.
    pub(crate) fn off_cpu(&self) -> impl Iterator<Item = Cut<'a>> + '_ {
        let filter = self.filter;
        self.recording.off_cpu.iter().filter_map(move |interval| {
            let (start_ns, end_ns) = self
                .range
                .map(|(from, to)| (interval.start_ns.max(from), interval.end_ns.min(to)))?;
            let passes = filter.modes.is_empty()
                && !filter.only_page_faults()
                && start_ns < end_ns
                && (filter.pids.is_empty() || filter.pids.contains(&interval.pid))
                && (filter.tids.is_empty() || filter.tids.contains(&interval.tid))
                && self.stacks.as_ref().is_none_or(|stacks| {
                    interval.stack.is_some_and(|stack| stacks[stack as usize])
                })
                && self.names.as_ref().is_none_or(|names| {
                    names.matches(filter, interval.pid, interval.tid, interval.start_ns)
                });
            passes.then_some(Cut {
                interval,
                start_ns,
                end_ns,
            })
        })
    }

    /// The memory readings that pass. `None` for a filter they can't take.
    pub(crate) fn memory(&self) -> Option<impl Iterator<Item = &'a MemoryReading> + '_> {
        let filter = self.filter;
        filter.takes_memory().then(|| {
            self.recording.memory.iter().filter(move |reading| {
                (filter.pids.is_empty() || filter.pids.contains(&reading.pid))
                    && self.in_time_range(reading.time_ns)
            })
        })
    }

    /// The readings of memory by kind of region that pass, as `memory`.
    pub(crate) fn region_memory(&self) -> Option<impl Iterator<Item = &'a RegionMemory> + '_> {
        let filter = self.filter;
        filter.takes_memory().then(|| {
            self.recording.region_memory.iter().filter(move |reading| {
                (filter.pids.is_empty() || filter.pids.contains(&reading.pid))
                    && self.in_time_range(reading.time_ns)
            })
        })
    }

    /// Whether a time on the recording's clock is in the filter's range.
    pub(crate) fn in_time_range(&self, time_ns: u64) -> bool {
        self.range
            .is_some_and(|(from, to)| from <= time_ns && time_ns < to)
    }
}

/// The part of an off-CPU interval that lies in a filter's time range.
pub(crate) struct Cut<'a> {
    pub(crate) interval: &'a OffCPUInterval,
    pub(crate) start_ns: u64,
    pub(crate) end_ns: u64,
}

impl Cut<'_> {
    pub(crate) fn ns(&self) -> u64 {
        self.end_ns - self.start_ns
    }

    /// When in it the thread was woken: blocked until then, it waited for a
    /// CPU from then on. A wakeup outside it counts as at its nearer end.
    /// `None` without a wakeup.
    pub(crate) fn woken_ns(&self) -> Option<u64> {
        let wakeup = self.interval.wakeup.as_ref()?;
        Some(wakeup.time_ns.clamp(self.start_ns, self.end_ns))
    }
}

/// What the filter looks at of a sample.
struct Taken {
    pid: u32,
    tid: u32,
    mode: Mode,
    time_ns: u64,
    stack: Option<u32>,
}

struct NameMatcher<'a> {
    names: ThreadNames<'a>,
    lifetimes: Lifetimes,
    /// Many samples share a name, so each name is matched once.
    matched: RefCell<HashMap<&'a str, bool>>,
}

impl<'a> NameMatcher<'a> {
    fn new(recording: &'a Recording) -> Self {
        Self {
            names: ThreadNames::new(recording),
            lifetimes: Lifetimes::new(recording.threads.clone()),
            matched: RefCell::new(HashMap::new()),
        }
    }

    fn matches(&self, filter: &Filter, pid: u32, tid: u32, time_ns: u64) -> bool {
        let rows = self.lifetimes.of(pid, tid);
        let after = self.lifetimes.started(rows, Some(time_ns));
        let start_ns = after.checked_sub(1).and_then(|i| {
            let thread = &self.lifetimes.threads[rows[i]];
            match thread.end_ns {
                Some(end) if time_ns > end => Some(end.saturating_add(1)),
                _ => thread.start_ns,
            }
        });
        let Some(name) = self.names.at_since(pid, tid, start_ns, time_ns) else {
            return false;
        };
        *self
            .matched
            .borrow_mut()
            .entry(name)
            .or_insert_with(|| filter.matches_name(name))
    }
}

pub(crate) fn matches_glob(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    glob(&pattern, &text)
}

fn glob(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    // Where the last `*` was, and the text position it currently ends at.
    let mut star = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((star_p, star_t)) => {
                    p = star_p + 1;
                    t = star_t + 1;
                    star = Some((star_p, star_t + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, text: &str) -> bool {
        let pattern: Vec<char> = pattern.chars().collect();
        let text: Vec<char> = text.chars().collect();
        glob(&pattern, &text)
    }

    #[test]
    fn globs() {
        assert!(matches("pool-*", "pool-12"));
        assert!(matches("pool-*", "pool-"));
        assert!(!matches("pool-*", "pool"));
        assert!(matches("*", ""));
        assert!(matches("w?rker", "worker"));
        assert!(!matches("w?rker", "wrker"));
        assert!(matches("*-io-*", "tokio-io-3"));
        assert!(matches("a*b*c", "aXbYbZc"));
        assert!(!matches("a*b*c", "aXbYbZ"));
        assert!(matches("exact", "exact"));
        assert!(!matches("exact", "exactly"));
        assert!(matches("??", "äö"));
    }
}
