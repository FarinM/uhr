//! The times threads spent off CPU, from perf's records of their context
//! switches, and what woke them, from uhr's eBPF programs.

use std::collections::HashMap;

use linux_perf_data::linux_perf_event_reader::TaskWasPreempted;
use uhr_core::recording::{OffCPUInterval, Thread, ThreadState, Wakeup};

use super::ThreadId;

/// How long before a thread's switch out a wakeup can still be the one that
/// ends the wait. The kernel reports a wakeup before it locks the run queue,
/// so a thread on its way off the CPU can be woken before its switch out
/// shows, nearly always by under 16 us under contended locks on Linux 6.8.
/// One earlier than this is one the thread ran on from.
const WOKEN_BEFORE_OUT_NS: u64 = 1_000_000;

#[derive(Default)]
pub(super) struct OffCPU {
    intervals: Vec<OffCPUInterval>,
    /// The stack perf took of a thread about to go off CPU, until its
    /// switch record comes.
    switch_stacks: HashMap<ThreadId, u32>,
    /// Threads off CPU, until their switch back in.
    switched_out: HashMap<ThreadId, SwitchedOut>,
    /// The last wakeup of each thread, until its switch back in.
    woken: HashMap<ThreadId, Wakeup>,
    /// When each thread was last switched in.
    last_in: HashMap<ThreadId, u64>,
    /// The wakeup that ended the time off CPU a thread was in when an
    /// attached capture started, which says it had blocked.
    woken_first: HashMap<ThreadId, Wakeup>,
    /// When each thread was first seen on CPU, and first switched in.
    first_on_cpu: HashMap<ThreadId, u64>,
    first_in: HashMap<ThreadId, u64>,
    /// Pre-attach state saved when a thread lifetime is retired before the
    /// capture ends, so a later thread reusing its ID does not overwrite it.
    retired_pre_attach: Vec<RetiredPreAttach>,
}

struct RetiredPreAttach {
    pid: u32,
    tid: u32,
    end_ns: Option<u64>,
    first_in: Option<u64>,
    first_on_cpu: Option<u64>,
    wakeup: Option<Wakeup>,
}

struct SwitchedOut {
    time_ns: u64,
    state: ThreadState,
    stack: Option<u32>,
}

impl OffCPU {
    pub(super) fn intervals(&self) -> &[OffCPUInterval] {
        &self.intervals
    }

    pub(super) fn into_intervals(self) -> Vec<OffCPUInterval> {
        self.intervals
    }

    /// The stack perf took of a thread right before it goes off CPU. The
    /// switch record follows.
    pub(super) fn switch_stack(&mut self, thread: ThreadId, time_ns: u64, stack: u32) {
        self.seen_on_cpu(thread, time_ns);
        // Records with the same time can come in either order.
        match self.switched_out.get_mut(&thread) {
            Some(out) if out.stack.is_none() && out.time_ns == time_ns => out.stack = Some(stack),
            _ => {
                self.switch_stacks.insert(thread, stack);
            }
        }
    }

    pub(super) fn switch_out(
        &mut self,
        thread: ThreadId,
        time_ns: u64,
        preempted: TaskWasPreempted,
    ) {
        earliest(&mut self.first_on_cpu, thread, time_ns);
        let state = match preempted {
            TaskWasPreempted::Yes => ThreadState::Runnable,
            TaskWasPreempted::No => ThreadState::Blocked,
        };
        let stack = self.switch_stacks.remove(&thread);
        // This drops one still off CPU: its switch back in was lost, so when
        // it ended is unknown.
        self.switched_out.insert(
            thread,
            SwitchedOut {
                time_ns,
                state,
                stack,
            },
        );
    }

    pub(super) fn switch_in(&mut self, thread: ThreadId, time_ns: u64) {
        earliest(&mut self.first_in, thread, time_ns);
        // A stack left from before belongs to a switch out that was lost.
        self.switch_stacks.remove(&thread);
        let since = self.last_in.insert(thread, time_ns);
        let woken = self.woken_since(thread, since, time_ns);
        match self.switched_out.remove(&thread) {
            Some(out) => self.intervals.push(OffCPUInterval {
                start_ns: out.time_ns,
                end_ns: time_ns,
                pid: thread.pid,
                tid: thread.tid,
                state: out.state,
                stack: out.stack,
                wakeup: woken_after(&out, woken),
            }),
            None if since.is_none() => {
                if let Some(woken) = woken {
                    self.woken_first.insert(thread, woken);
                }
            }
            None => {}
        }
    }

    /// The kernel waking a thread. It ends the thread's time off CPU once
    /// it is switched back in, if `woken_after` takes it.
    pub(super) fn wake(&mut self, thread: ThreadId, wakeup: Wakeup) {
        self.woken.insert(thread, wakeup);
    }

    /// The last wakeup of `thread` after `since`, when it was last switched
    /// in, until `until`.
    fn woken_since(&mut self, thread: ThreadId, since: Option<u64>, until: u64) -> Option<Wakeup> {
        self.woken
            .remove(&thread)
            .filter(|w| since.is_none_or(|since| w.time_ns > since) && w.time_ns <= until)
    }

    /// A thread seen on CPU after it went off lost its switch back in, so
    /// when it came back is unknown.
    pub(super) fn seen_on_cpu(&mut self, thread: ThreadId, time_ns: u64) {
        earliest(&mut self.first_on_cpu, thread, time_ns);
        if self
            .switched_out
            .get(&thread)
            .is_some_and(|out| out.time_ns < time_ns)
        {
            self.switched_out.remove(&thread);
            self.woken.remove(&thread);
        }
    }

    /// Saves pre-attach state of a retired thread lifetime before a new thread
    /// reuses its ID (via `fork` or non-main-thread `exec`).
    pub(super) fn retire(&mut self, thread: &Thread) {
        if thread.start_ns.is_some() {
            return;
        }
        let key = ThreadId {
            pid: thread.pid,
            tid: thread.tid,
        };
        let first_in = self.first_in.remove(&key);
        let first_on_cpu = self.first_on_cpu.remove(&key);
        let woken_first = self.woken_first.remove(&key);
        let woken = self.woken.remove(&key);
        let wakeup = match (first_in, first_on_cpu) {
            (Some(_), _) => woken_first,
            (None, None) => woken,
            (None, Some(_)) => None,
        };
        self.retired_pre_attach.push(RetiredPreAttach {
            pid: thread.pid,
            tid: thread.tid,
            end_ns: thread.end_ns,
            first_in,
            first_on_cpu,
            wakeup,
        });
    }

    /// A thread started with ids an earlier one may have had, whose exit
    /// was lost.
    pub(super) fn started(&mut self, thread: ThreadId) {
        self.switched_out.remove(&thread);
        self.switch_stacks.remove(&thread);
        self.woken.remove(&thread);
        self.last_in.remove(&thread);
        self.woken_first.remove(&thread);
        self.first_on_cpu.remove(&thread);
        self.first_in.remove(&thread);
    }

    /// A thread runs to exit, so what is left of it lost its switch back
    /// in.
    pub(super) fn exited(&mut self, thread: ThreadId) {
        self.switched_out.remove(&thread);
        self.switch_stacks.remove(&thread);
        self.woken.remove(&thread);
        self.last_in.remove(&thread);
    }

    /// Threads still off CPU stay off until the capture ends, at `end_ns`.
    /// Attached, when the capture started at `attached_from`, a thread
    /// that ran before the capture and first switched in was off CPU from
    /// its start until then, and one never seen all along, for reasons
    /// unknown. `threads` are the active lifetimes (retired pre-attach
    /// lifetimes were saved via `retire`).
    pub(super) fn finish<'a>(
        &mut self,
        threads: impl Iterator<Item = &'a Thread>,
        attached_from: Option<u64>,
        end_ns: Option<u64>,
    ) {
        if let (Some(start_ns), Some(end_ns)) = (attached_from, end_ns) {
            let retired = std::mem::take(&mut self.retired_pre_attach);
            for item in retired {
                push_pre_attach(&mut self.intervals, item, start_ns, end_ns);
            }
            for thread in threads {
                if thread.start_ns.is_some() {
                    continue;
                }
                let key = ThreadId {
                    pid: thread.pid,
                    tid: thread.tid,
                };
                let first_in = self.first_in.get(&key).copied();
                let first_on_cpu = self.first_on_cpu.get(&key).copied();
                let wakeup = match (first_in, first_on_cpu) {
                    (Some(_), _) => self.woken_first.remove(&key),
                    (None, None) => self.woken.remove(&key),
                    (None, Some(_)) => None,
                };
                push_pre_attach(
                    &mut self.intervals,
                    RetiredPreAttach {
                        pid: thread.pid,
                        tid: thread.tid,
                        end_ns: thread.end_ns,
                        first_in,
                        first_on_cpu,
                        wakeup,
                    },
                    start_ns,
                    end_ns,
                );
            }
        }
        if let Some(end_ns) = end_ns {
            let out: Vec<_> = self.switched_out.drain().collect();
            for (thread, out) in out {
                let since = self.last_in.get(&thread).copied();
                let woken = self.woken_since(thread, since, end_ns);
                self.intervals.push(OffCPUInterval {
                    start_ns: out.time_ns,
                    end_ns,
                    pid: thread.pid,
                    tid: thread.tid,
                    state: out.state,
                    stack: out.stack,
                    wakeup: woken_after(&out, woken),
                });
            }
        }
        self.intervals
            .sort_by_key(|i| (i.start_ns, i.pid, i.tid, i.end_ns));
    }
}

fn push_pre_attach(
    intervals: &mut Vec<OffCPUInterval>,
    item: RetiredPreAttach,
    start_ns: u64,
    end_ns: u64,
) {
    let until = match (item.first_in, item.first_on_cpu) {
        (Some(back), None) => back,
        (Some(back), Some(on)) if back <= on => back,
        (None, None) => end_ns,
        _ => return,
    };
    let until = until.min(item.end_ns.unwrap_or(end_ns));
    if start_ns < until {
        let wakeup = item
            .wakeup
            .filter(|w| (start_ns..=until).contains(&w.time_ns));
        let state = match wakeup {
            Some(_) => ThreadState::Blocked,
            None => ThreadState::Unknown,
        };
        intervals.push(OffCPUInterval {
            start_ns,
            end_ns: until,
            pid: item.pid,
            tid: item.tid,
            state,
            stack: None,
            wakeup,
        });
    }
}

fn earliest(times: &mut HashMap<ThreadId, u64>, thread: ThreadId, time_ns: u64) {
    let earliest = times.entry(thread).or_insert(time_ns);
    *earliest = (*earliest).min(time_ns);
}

/// The wakeup that ended a blocked thread's wait, `woken`, from no earlier
/// than its switch out.
fn woken_after(out: &SwitchedOut, woken: Option<Wakeup>) -> Option<Wakeup> {
    let woken = woken.filter(|w| {
        out.state == ThreadState::Blocked
            && w.time_ns.saturating_add(WOKEN_BEFORE_OUT_NS) >= out.time_ns
    })?;
    Some(Wakeup {
        time_ns: woken.time_ns.max(out.time_ns),
        ..woken
    })
}

#[cfg(test)]
mod tests {
    use uhr_core::recording::{Frame, Origin, Waker};
    use uhr_ebpf::{SampleHeader, event};

    use super::super::ebpf_samples::{empty_sample, frames};
    use super::super::{State, ids};
    use super::*;

    #[test]
    fn attached_threads_were_off_cpu_until_first_seen() {
        let attached = || {
            let mut state = State::new(127);
            (state.start_ns, state.end_ns) = (Some(100), Some(1_000));
            // Running before the capture: 1 first switches in, 2 is seen on
            // CPU first, and 3 is never seen.
            for tid in [1, 2, 3] {
                state.comm(ids(7, tid), "t".into(), false, None);
            }
            state.fork(ids(7, 4), Some(ids(7, 1)), Some(150));
            state.off_cpu.switch_in(ids(7, 1), 300);
            state.off_cpu.seen_on_cpu(ids(7, 2), 200);
            state.off_cpu.switch_in(ids(7, 2), 400);
            state.off_cpu.switch_in(ids(7, 4), 500);
            state
        };
        let unknown = |state: State| -> Vec<_> {
            state
                .off_cpu
                .intervals
                .iter()
                .filter(|i| i.state == ThreadState::Unknown)
                .map(|i| (i.tid, i.start_ns, i.end_ns, i.stack))
                .collect()
        };

        let mut state = attached();
        state.attached_ns = Some(100);
        state.finish_off_cpu();
        assert_eq!(unknown(state), [(1, 100, 300, None), (3, 100, 1_000, None)]);

        // Launched, every thread ran in the capture.
        let mut state = attached();
        state.finish_off_cpu();
        assert!(unknown(state).is_empty());
    }

    #[test]
    fn pairs_each_switch_out_with_the_next_switch_in() {
        let mut state = State::new(127);
        state.off_cpu.switch_in(ids(1, 2), 5);
        state.off_cpu.switch_stack(ids(1, 2), 10, 0);
        state.switch_out(ids(1, 2), 11, TaskWasPreempted::No);
        state.off_cpu.switch_in(ids(1, 2), 20);
        state.switch_out(ids(1, 2), 25, TaskWasPreempted::Yes);
        state.switch_out(ids(1, 2), 26, TaskWasPreempted::No);
        // The same time as its switch out, but after it.
        state.off_cpu.switch_stack(ids(1, 2), 26, 1);
        state.off_cpu.switch_in(ids(1, 2), 30);
        // Its switch out was lost.
        state.off_cpu.switch_stack(ids(1, 2), 35, 2);
        state.off_cpu.switch_in(ids(1, 2), 40);
        state.switch_out(ids(1, 2), 45, TaskWasPreempted::No);
        state.switch_out(ids(1, 3), 50, TaskWasPreempted::No);
        state.exit(ids(1, 3), Some(55));
        state.end_ns = Some(60);
        state.finish_off_cpu();

        let intervals: Vec<_> = state
            .off_cpu
            .intervals
            .iter()
            .map(|i| (i.tid, i.start_ns, i.end_ns, i.state, i.stack))
            .collect();
        assert_eq!(
            intervals,
            [
                (2, 11, 20, ThreadState::Blocked, Some(0)),
                (2, 26, 30, ThreadState::Blocked, Some(1)),
                (2, 45, 60, ThreadState::Blocked, None),
            ]
        );
    }

    /// A wakeup at `time_ns` by the thread `by` of process 1, or by an
    /// interrupt, with `kernel_frames` of the kernel's frames.
    fn woken_by(time_ns: u64, by: Option<u32>, kernel_frames: u32) -> SampleHeader {
        SampleHeader {
            time_ns,
            event: event::WAKEUP,
            tgid: 1,
            tid: by.unwrap_or(0),
            kernel_frames,
            ..empty_sample()
        }
    }

    /// What the eBPF programs say of the thread `woken` of process 1 woken,
    /// by the thread `by` of process 1, or by an interrupt.
    fn wakeup_of(woken: u32, by: Option<u32>) -> uhr_ebpf::Wakeup {
        uhr_ebpf::Wakeup {
            tgid: 1,
            tid: woken,
            interrupt: u32::from(by.is_none()),
            pad: 0,
            comm: *b"waker\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    /// Has the thread `woken` of process 1 woken at `time_ns`, by the
    /// thread `by` of process 1, or by an interrupt.
    fn wake(state: &mut State, woken: u32, time_ns: u64, by: Option<u32>) {
        let header = woken_by(time_ns, by, 1);
        state.wakeup(
            &header,
            &wakeup_of(woken, by),
            frames([0xffff_0000_1000]),
            None,
        );
    }

    /// The frames of the stack the thread 3 of process 1 was woken with.
    fn waker_stack(state: &State) -> Vec<&Frame> {
        let stack = state.off_cpu.woken[&ids(1, 3)].stack.unwrap();
        let frames = state.stacks[stack as usize].iter();
        frames.map(|&frame| &state.frames[frame as usize]).collect()
    }

    /// An interval's thread, times and state, and when it was woken and by
    /// which thread, 0 for an interrupt.
    type Woken = (u32, u64, u64, ThreadState, Option<(u64, u32)>);

    fn woken(state: &State) -> Vec<Woken> {
        state
            .off_cpu
            .intervals
            .iter()
            .map(|i| {
                let wakeup = i.wakeup.as_ref().map(|w| match &w.waker {
                    Waker::Thread { tid, name, .. } => {
                        assert_eq!(name, "waker");
                        (w.time_ns, *tid)
                    }
                    Waker::Interrupt => (w.time_ns, 0),
                });
                (i.tid, i.start_ns, i.end_ns, i.state, wakeup)
            })
            .collect()
    }

    #[test]
    fn ends_each_wait_where_its_thread_was_woken() {
        let mut state = State::new(127);
        state.off_cpu.switch_in(ids(1, 2), 5);
        state.switch_out(ids(1, 2), 10, TaskWasPreempted::No);
        wake(&mut state, 2, 15, Some(9));
        state.off_cpu.switch_in(ids(1, 2), 20);
        // Preempted, it needs no wakeup.
        state.switch_out(ids(1, 2), 25, TaskWasPreempted::Yes);
        state.off_cpu.switch_in(ids(1, 2), 30);
        // Woken as the kernel took it off the run queue, just before its
        // switch out shows.
        wake(&mut state, 2, 34, None);
        state.switch_out(ids(1, 2), 35, TaskWasPreempted::No);
        state.off_cpu.switch_in(ids(1, 2), 40);
        // Its wakeup was lost.
        state.switch_out(ids(1, 2), 45, TaskWasPreempted::No);
        state.off_cpu.switch_in(ids(1, 2), 50);
        // A wakeup with the time of its switch in, which came after it.
        wake(&mut state, 2, 50, Some(9));
        state.switch_out(ids(1, 2), 51, TaskWasPreempted::No);
        state.off_cpu.switch_in(ids(1, 2), 52);
        // Woken, but still waiting for a CPU at the end.
        state.switch_out(ids(1, 3), 52, TaskWasPreempted::No);
        wake(&mut state, 3, 55, Some(2));
        state.end_ns = Some(60);
        state.finish_off_cpu();
        assert_eq!(
            woken(&state),
            [
                (2, 10, 20, ThreadState::Blocked, Some((15, 9))),
                (2, 25, 30, ThreadState::Runnable, None),
                (2, 35, 40, ThreadState::Blocked, Some((35, 0))),
                (2, 45, 50, ThreadState::Blocked, None),
                (2, 51, 52, ThreadState::Blocked, None),
                (3, 52, 60, ThreadState::Blocked, Some((55, 2))),
            ]
        );
        // The waker's stack.
        let stack = state.off_cpu.intervals[0]
            .wakeup
            .as_ref()
            .unwrap()
            .stack
            .unwrap();
        assert_eq!(state.stacks[stack as usize].len(), 1);
    }

    #[test]
    fn takes_a_wakeup_only_shortly_before_a_switch_out() {
        let mut state = State::new(127);
        state.off_cpu.switch_in(ids(1, 2), 5);
        wake(&mut state, 2, 10, Some(9));
        let out = 10 + WOKEN_BEFORE_OUT_NS;
        state.switch_out(ids(1, 2), out, TaskWasPreempted::No);
        state.off_cpu.switch_in(ids(1, 2), out + 10);
        wake(&mut state, 2, out + 20, Some(9));
        let late = out + 21 + WOKEN_BEFORE_OUT_NS;
        state.switch_out(ids(1, 2), late, TaskWasPreempted::No);
        state.off_cpu.switch_in(ids(1, 2), late + 10);
        state.finish_off_cpu();
        assert_eq!(
            woken(&state),
            [
                (2, out, out + 10, ThreadState::Blocked, Some((out, 9))),
                (2, late, late + 10, ThreadState::Blocked, None),
            ]
        );
    }

    #[test]
    fn takes_no_wakeup_from_before_its_thread_last_ran() {
        let mut state = State::new(127);
        state.switch_out(ids(1, 2), 10, TaskWasPreempted::No);
        wake(&mut state, 2, 15, Some(9));
        // Its switch back in was lost.
        state.off_cpu.seen_on_cpu(ids(1, 2), 22);
        state.switch_out(ids(1, 2), 30, TaskWasPreempted::No);
        state.off_cpu.switch_in(ids(1, 2), 40);
        state.finish_off_cpu();
        assert_eq!(woken(&state), [(2, 30, 40, ThreadState::Blocked, None)]);
    }

    #[test]
    fn a_wakeup_says_a_thread_off_cpu_when_uhr_attached_had_blocked() {
        let mut state = State::new(127);
        (state.start_ns, state.end_ns) = (Some(100), Some(1_000));
        for tid in [1, 2, 3, 4] {
            state.comm(ids(1, tid), "t".into(), false, None);
        }
        wake(&mut state, 1, 250, None);
        state.off_cpu.switch_in(ids(1, 1), 300);
        state.off_cpu.switch_in(ids(1, 2), 400);
        // Woken, but still waiting for a CPU at the end.
        wake(&mut state, 3, 500, Some(1));
        state.attached_ns = Some(100);
        state.finish_off_cpu();
        assert_eq!(
            woken(&state),
            [
                (1, 100, 300, ThreadState::Blocked, Some((250, 0))),
                (2, 100, 400, ThreadState::Unknown, None),
                (3, 100, 1_000, ThreadState::Blocked, Some((500, 1))),
                (4, 100, 1_000, ThreadState::Unknown, None),
            ]
        );
    }

    #[test]
    fn cuts_an_interrupts_stack_where_the_kernel_entered_it() {
        let mut state = State::new(127);
        state.interrupt_entries = vec![(0x3000, 0x3100)];
        // The entry returns to what the interrupt interrupted.
        let frames = frames([0x1000, 0x2010, 0x3010, 0x4010]);
        let header = woken_by(15, None, 4);
        state.wakeup(&header, &wakeup_of(3, None), frames, None);
        let addresses: Vec<u64> = waker_stack(&state).iter().map(|f| f.address).collect();
        assert_eq!(addresses, [0x1000, 0x2010, 0x3010]);
    }

    #[test]
    fn counts_wakers_stacks_cut_at_the_limit() {
        let mut state = State::new(4);
        state.interrupt_entries = vec![(0x3000, 0x3100)];
        state.wake_functions = vec![(0x2000, 0x2100)];
        // Dropping the frame before the function leaves it short of the limit.
        let taken = frames([0x1000, 0x2010, 0x4010, 0x4020]);
        let header = woken_by(15, Some(9), 4);
        state.wakeup(&header, &wakeup_of(3, Some(9)), taken, None);
        assert_eq!(state.ebpf_stacks.at_limit, 1);
        // It ended at the interrupt's entry, past which the rest did not count.
        let taken = frames([0x2010, 0x3010, 0x4010, 0x4020]);
        let header = woken_by(16, None, 4);
        state.wakeup(&header, &wakeup_of(3, None), taken, None);
        assert_eq!(state.ebpf_stacks.at_limit, 1);
    }

    #[test]
    fn starts_a_wakers_stack_where_the_kernel_reports_the_wakeup() {
        let mut state = State::new(127);
        state.wake_functions = vec![(0x2000, 0x2100)];
        // A `__traceiter_*` frame, the function, its caller and a user frame.
        let frames = frames([0x1000, 0x2010, 0x3010, 0x7000]);
        let mut header = woken_by(15, Some(9), 3);
        header.user_frames = 1;
        state.wakeup(&header, &wakeup_of(3, Some(9)), frames, None);
        let stack = waker_stack(&state);
        let addresses: Vec<u64> = stack.iter().map(|f| f.address).collect();
        assert_eq!(addresses, [0x2010, 0x3010, 0x7000]);
        let kernel: Vec<bool> = stack.iter().map(|f| f.origin == Origin::Kernel).collect();
        assert_eq!(kernel, [true, true, false]);
    }

    #[test]
    fn drops_waits_a_thread_was_seen_on_cpu_during() {
        let mut state = State::new(127);
        state.switch_out(ids(1, 2), 10, TaskWasPreempted::No);
        // Sampled right as it went off CPU.
        state.off_cpu.seen_on_cpu(ids(1, 2), 10);
        state.off_cpu.switch_in(ids(1, 2), 20);
        // Its switch back in was lost.
        state.switch_out(ids(1, 2), 30, TaskWasPreempted::No);
        state.off_cpu.seen_on_cpu(ids(1, 2), 35);
        state.off_cpu.switch_in(ids(1, 2), 40);
        // Its switch back in was lost, and so was its next switch out.
        state.switch_out(ids(1, 2), 45, TaskWasPreempted::No);
        state.off_cpu.switch_stack(ids(1, 2), 50, 0);
        state.off_cpu.switch_in(ids(1, 2), 55);
        state.switch_out(ids(1, 2), 60, TaskWasPreempted::Yes);
        state.off_cpu.seen_on_cpu(ids(1, 2), 65);
        state.end_ns = Some(70);
        state.finish_off_cpu();

        let intervals: Vec<_> = state
            .off_cpu
            .intervals
            .iter()
            .map(|i| (i.start_ns, i.end_ns))
            .collect();
        assert_eq!(intervals, [(10, 20)]);
    }

    #[test]
    fn drops_waits_of_an_earlier_thread_with_the_same_id() {
        let mut state = State::new(127);
        // Thread 5 lost its switch back in and its exit.
        state.fork(ids(5, 5), Some(ids(1, 1)), Some(10));
        state.switch_out(ids(5, 5), 20, TaskWasPreempted::No);
        // Thread 6 lost its switch out and its exit.
        state.fork(ids(5, 6), Some(ids(1, 1)), Some(10));
        state.off_cpu.switch_stack(ids(5, 6), 30, 0);
        state.fork(ids(5, 5), Some(ids(1, 1)), Some(1_000));
        state.off_cpu.switch_in(ids(5, 5), 1_001);
        // Its first switch in and the stack of its switch out were lost.
        state.fork(ids(5, 6), Some(ids(1, 1)), Some(1_000));
        state.switch_out(ids(5, 6), 1_010, TaskWasPreempted::Yes);
        state.off_cpu.switch_in(ids(5, 6), 1_020);
        state.finish_off_cpu();

        let intervals: Vec<_> = state
            .off_cpu
            .intervals
            .iter()
            .map(|i| (i.tid, i.start_ns, i.end_ns, i.stack))
            .collect();
        assert_eq!(intervals, [(6, 1_010, 1_020, None)]);
    }

    #[test]
    fn preserves_pre_attach_state_across_tid_reuse() {
        let mut state = State::new(127);
        (state.start_ns, state.end_ns, state.attached_ns) = (Some(100), Some(1_000), Some(100));
        // Thread 2 was running at attach, exited at 400, and was reused at 500.
        state.comm(ids(7, 2), "old".into(), false, None);
        state.off_cpu.seen_on_cpu(ids(7, 2), 150);
        state.exit(ids(7, 2), Some(400));
        state.fork(ids(7, 2), Some(ids(7, 1)), Some(500));
        state.off_cpu.switch_in(ids(7, 2), 600);
        state.finish_off_cpu();

        // The old thread was on CPU at attach, so reusing its TID must not
        // fabricate a pre-attach off-CPU interval for it.
        assert!(
            state.off_cpu.intervals.is_empty(),
            "{:?}",
            state.off_cpu.intervals
        );
    }
}
