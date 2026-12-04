//! The programs that count and time syscalls, and what they counted.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use aya::Ebpf;
use syscalls::Sysno;
use tracing::{debug, warn};
use uhr_core::recording::SyscallCalls;
use uhr_ebpf::{BUCKETS, CALL_INTERVAL_SHIFT, CallKey, Calls, SKIP, Start};

use super::maps::{call_starts, calls, skipped_syscalls, sum, thread_names};
use super::programs::{Attached, Program, SYSCALLS, attach, detach};
use super::{Counted, Error};
use crate::clock::monotonic_ns;

/// The programs that count syscalls, and what they counted so far.
pub(super) struct Counter {
    attached: Vec<Attached>,
    /// The calls taken out of their map as the capture goes on, and the
    /// interval they were taken up to, exclusive.
    calls: BTreeMap<CallKey, SyscallCalls>,
    drained_to: u32,
    /// Unfinished syscalls snapshotted at `Programs::end`, while the threads
    /// are still alive before they exit.
    unfinished: Option<Vec<(u32, Start)>>,
}

impl Counter {
    /// Counts the calls of every syscall but `skipped`.
    pub(super) fn start(ebpf: &mut Ebpf, skipped: &[Sysno]) -> Result<Self, Error> {
        skip(ebpf, skipped)?;
        let mut attached = Vec::new();
        for program in SYSCALLS {
            attached.push(attach(ebpf, program).map_err(Error::or_not_permitted)?);
        }
        Ok(Self {
            attached,
            calls: BTreeMap::new(),
            drained_to: 0,
            unfinished: None,
        })
    }

    /// Takes the intervals that ended half an interval ago or more out of
    /// the map of calls, which then keeps two at most.
    pub(super) fn drain(&mut self, ebpf: &mut Ebpf) {
        // The map reuses a removed entry at once, so a program still adding
        // to one would add to another key's. Those that add to an interval
        // run as its calls return, and are long done half an interval on.
        let half = 1 << (CALL_INTERVAL_SHIFT - 1);
        let before = (monotonic_ns().saturating_sub(half) >> CALL_INTERVAL_SHIFT) as u32;
        if before <= self.drained_to {
            return;
        }
        // What is left in the map is read at the end instead.
        let started = Instant::now();
        match drain(ebpf, before, &mut self.calls) {
            Ok(drained) => debug!(
                drained,
                ms = started.elapsed().as_secs_f64() * 1e3,
                "took the counted syscalls of intervals that ended out of their map"
            ),
            Err(error) => warn!(%error, "taking the counted syscalls out of their map"),
        }
        self.drained_to = before;
    }

    /// Detaches its programs, and adds them to `ran`.
    pub(super) fn detach(&mut self, ebpf: &mut Ebpf, ran: &mut Vec<Program>) -> Result<(), Error> {
        for attached in self.attached.drain(..) {
            ran.push(detach(ebpf, attached)?);
        }
        Ok(())
    }

    /// Captures alive in-flight syscalls when the capture stops early so a
    /// target that exits right after still reports `unfinished_ns`.
    pub(super) fn snapshot_unfinished(&mut self, ebpf: &mut Ebpf) {
        if let Ok(starts) = alive_unfinished(ebpf) {
            self.unfinished = Some(starts);
        }
    }

    /// What it counted until `now`, when the capture ended, once detached.
    pub(super) fn read(self, ebpf: &mut Ebpf, now: u64) -> Result<Counted, Error> {
        counted(ebpf, now, self.calls, self.unfinished)
    }
}

/// Has the syscall programs leave the calls of `skipped` uncounted.
fn skip(ebpf: &mut Ebpf, skipped: &[Sysno]) -> Result<(), Error> {
    let mut map = skipped_syscalls(ebpf)?;
    for &syscall in skipped {
        map.set(syscall as u32, SKIP, 0).map_err(|e| map.error(e))?;
    }
    Ok(())
}

/// Moves the calls of the intervals before `before` out of `CALLS`, into
/// `rows`, and returns how many entries it moved.
fn drain(
    ebpf: &mut Ebpf,
    before: u32,
    rows: &mut BTreeMap<CallKey, SyscallCalls>,
) -> Result<usize, Error> {
    let mut map = calls(ebpf)?;
    let mut ended = Vec::new();
    for entry in map.iter() {
        let (key, calls) = entry.map_err(|e| map.error(e))?;
        if key.interval < before {
            ended.push((key, calls));
        }
    }
    // A key seen twice, as the programs add to the map meanwhile, is
    // removed once.
    let mut drained = 0;
    for (key, calls) in ended {
        if map.remove(&key).is_ok() {
            add(rows, key, &calls);
            drained += 1;
        }
    }
    Ok(drained)
}

fn add(rows: &mut BTreeMap<CallKey, SyscallCalls>, key: CallKey, calls: &Calls) {
    let row = rows.entry(key).or_insert_with(|| row(&key));
    row.calls += calls.calls;
    row.time_ns += calls.ns;
    for (sum, &bucket) in row.latency.iter_mut().zip(&calls.buckets) {
        *sum += u64::from(bucket);
    }
}

/// Live threads currently inside a syscall other than exit/exit_group.
fn alive_unfinished(ebpf: &mut Ebpf) -> Result<Vec<(u32, Start)>, Error> {
    let ends = [Sysno::exit, Sysno::exit_group].map(|s| s as u32);
    let starts = call_starts(ebpf)?;
    let mut unfinished = Vec::new();
    for entry in starts.iter() {
        let (tid, start) = entry.map_err(|e| starts.error(e))?;
        // A thread that exits lets go of its entry, but where the programs
        // see only its task freed, it can be there until then.
        let alive = Path::new(&format!("/proc/{}/task/{tid}", start.tgid)).exists();
        if start.ns == 0 || !alive || ends.contains(&start.nr) {
            continue;
        }
        unfinished.push((tid, start));
    }
    Ok(unfinished)
}

/// `rows` holds the calls taken out of `CALLS` during the capture.
fn counted(
    ebpf: &mut Ebpf,
    now: u64,
    mut rows: BTreeMap<CallKey, SyscallCalls>,
    unfinished: Option<Vec<(u32, Start)>>,
) -> Result<Counted, Error> {
    let names = thread_names(ebpf)?;
    let names =
        (names.iter().collect::<Result<BTreeMap<_, _>, _>>()).map_err(|e| names.error(e))?;
    let missed_renames = sum(ebpf, "MISSED_RENAMES")?;
    // Some thread's calls are under a name it no longer had, and which
    // thread's is unknown.
    let name = |key: u64| match missed_renames {
        0 => names.get(&key).map(thread_name),
        _ => None,
    };
    let left = calls(ebpf)?;
    for entry in left.iter() {
        let (key, calls) = entry.map_err(|e| left.error(e))?;
        add(&mut rows, key, &calls);
    }
    let unfinished = match unfinished {
        Some(unfinished) => unfinished,
        None => alive_unfinished(ebpf)?,
    };
    for (tid, start) in unfinished {
        let key = CallKey {
            tgid: start.tgid,
            tid,
            nr: start.nr,
            interval: (now >> CALL_INTERVAL_SHIFT) as u32,
            name: start.name,
        };
        rows.entry(key).or_insert_with(|| row(&key)).unfinished_ns =
            Some(now.saturating_sub(start.ns));
    }
    // A thread's calls under each name it had come together.
    let mut rows: Vec<(CallKey, SyscallCalls)> = rows.into_iter().collect();
    rows.sort_by_key(|(key, _)| (key.tgid, key.tid, key.name, key.nr, key.interval));
    let calls = rows.into_iter().map(|(key, row)| SyscallCalls {
        thread_name: name(key.name),
        ..row
    });
    Ok(Counted {
        calls: calls.collect(),
        lost: sum(ebpf, "LOST")?,
        missed_renames,
    })
}

/// A thread's name as the kernel keeps it, which ends at the first zero.
fn thread_name(comm: &[u8; 16]) -> String {
    let name = comm.split(|&b| b == 0).next().unwrap_or_default();
    String::from_utf8_lossy(name).into_owned()
}

/// A row with no calls yet, and no thread name until uhr reads them.
fn row(key: &CallKey) -> SyscallCalls {
    SyscallCalls {
        pid: key.tgid,
        tid: key.tid,
        thread_name: None,
        number: key.nr,
        name: Sysno::new(key.nr as usize).map(|s| s.name().to_owned()),
        interval_start_ns: Some(u64::from(key.interval) << CALL_INTERVAL_SHIFT),
        calls: 0,
        time_ns: 0,
        latency: vec![0; BUCKETS],
        unfinished_ns: None,
    }
}
