use serde::Serialize;

use crate::filter::{self, Filter, Selection};
use crate::functions::Functions;
use crate::recording::{Mode, Recording, Signal};

/// What results weigh stacks by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Metric {
    /// CPU time, from CPU samples.
    #[serde(rename = "cpu")]
    OnCPU,
    /// Time threads spent switched out, runnable or blocked.
    #[serde(rename = "off_cpu")]
    OffCPU,
    /// Both, so all the time each thread was alive, summed over threads.
    #[serde(rename = "wall")]
    Wall,
    /// Page faults, from samples of them, which show the code that first
    /// touched memory.
    #[serde(rename = "page_faults")]
    PageFaults,
}

/// What a metric's amounts count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    /// Nanoseconds.
    Ns,
    /// Page faults.
    Faults,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "the recording has no off-CPU time: context switches were not recorded. Record without \
         --no-off-cpu"
    )]
    NoContextSwitches,
    #[error("the recording has no page faults. Record without --no-page-faults")]
    NoPageFaults,
}

impl Metric {
    pub fn unit(self) -> Unit {
        match self {
            Metric::OnCPU | Metric::OffCPU | Metric::Wall => Unit::Ns,
            Metric::PageFaults => Unit::Faults,
        }
    }

    /// Fails if the recording lacks what the metric is made of.
    pub(crate) fn check(self, recording: &Recording) -> Result<(), Error> {
        let has = |signal| recording.manifest.recorded(signal);
        match self {
            Metric::OnCPU => Ok(()),
            Metric::OffCPU | Metric::Wall if !has(Signal::OffCPUTime) => {
                Err(Error::NoContextSwitches)
            }
            Metric::OffCPU | Metric::Wall => Ok(()),
            Metric::PageFaults if !has(Signal::PageFaults) => Err(Error::NoPageFaults),
            Metric::PageFaults => Ok(()),
        }
    }

    /// What of the recording passes `filter`, for a result of this metric.
    /// Fails if the filter does, or passes only page faults and the metric
    /// is of none.
    pub(crate) fn select<'a>(
        self,
        recording: &'a Recording,
        functions: &Functions,
        filter: &'a Filter,
    ) -> Result<Selection<'a>, filter::Error> {
        if self != Metric::PageFaults {
            filter.without_regions()?;
        }
        filter.resolve(recording, functions)
    }
}

/// `amount` as a share of `whole`, none of nothing.
pub(crate) fn share(amount: u64, whole: u64) -> f64 {
    ratio(amount, whole).unwrap_or(0.0)
}

/// `part` as a share of `whole`, `None` of nothing.
pub(crate) fn ratio(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then_some(part as f64 / whole as f64)
}

/// The metric's amount of what passed a filter, by stack.
pub(crate) struct StackAmounts {
    /// By stack id.
    pub by_stack: Vec<u64>,
    /// Of `by_stack`, the amount of samples taken in user mode.
    pub user: Vec<u64>,
    /// CPU and off-CPU time whose stack was not recorded.
    pub no_stack: u64,
    /// CPU samples, or page-fault samples, as the metric counts.
    pub samples: u64,
    pub off_cpu_intervals: u64,
}

impl StackAmounts {
    fn new(recording: &Recording) -> Self {
        Self {
            by_stack: vec![0; recording.stacks.len()],
            user: vec![0; recording.stacks.len()],
            no_stack: 0,
            samples: 0,
            off_cpu_intervals: 0,
        }
    }

    pub fn total(&self) -> u64 {
        self.by_stack.iter().sum::<u64>() + self.no_stack
    }
}

/// The amount of `metric` that `selected` holds, which `Metric::select` made
/// for it.
pub(crate) fn stack_amounts(
    recording: &Recording,
    selected: &Selection,
    metric: Metric,
) -> StackAmounts {
    let mut amounts = StackAmounts::new(recording);
    if metric == Metric::PageFaults {
        for (_, sample) in selected.page_faults() {
            amounts.by_stack[sample.stack as usize] += sample.faults;
            if sample.mode == Mode::User {
                amounts.user[sample.stack as usize] += sample.faults;
            }
            amounts.samples += 1;
        }
        return amounts;
    }
    if metric != Metric::OffCPU {
        for sample in selected.samples() {
            match sample.stack {
                Some(stack) => {
                    amounts.by_stack[stack as usize] += sample.cpu_ns;
                    if sample.mode == Mode::User {
                        amounts.user[stack as usize] += sample.cpu_ns;
                    }
                }
                None => amounts.no_stack += sample.cpu_ns,
            }
            amounts.samples += 1;
        }
    }
    if metric != Metric::OnCPU {
        for cut in selected.off_cpu() {
            match cut.interval.stack {
                Some(stack) => amounts.by_stack[stack as usize] += cut.ns(),
                None => amounts.no_stack += cut.ns(),
            }
            amounts.off_cpu_intervals += 1;
        }
    }
    amounts
}

/// The off-CPU time that passed a filter, by the stack of the wakeup that
/// ended it. Time without a waker stack, as a preempted thread's, is
/// `no_stack`.
pub(crate) fn waker_amounts(recording: &Recording, selected: &Selection) -> StackAmounts {
    let mut amounts = StackAmounts::new(recording);
    for cut in selected.off_cpu() {
        match cut.interval.wakeup.as_ref().and_then(|w| w.stack) {
            Some(stack) => amounts.by_stack[stack as usize] += cut.ns(),
            None => amounts.no_stack += cut.ns(),
        }
        amounts.off_cpu_intervals += 1;
    }
    amounts
}
