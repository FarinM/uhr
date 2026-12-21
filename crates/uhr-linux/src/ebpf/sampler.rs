//! The programs that sample, and what copies their samples out while they
//! run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aya::Ebpf;
use aya::maps::{MapData, ProgramArray, RingBuf};
use aya::programs::PerfEvent;
use aya::programs::perf_event::SoftwareEvent;
use aya::util::online_cpus;
use tracing::warn;
use uhr_core::error::with_causes;
use uhr_ebpf::Sample;

use super::load::Layout;
use super::maps::{cpu_steps, finder_maps, samples_ring, sum, tail_calls, wakeups_ring};
use super::programs::{
    Attached, FAULT_SAMPLER, HOTPLUG, MAPPING, Program, SAMPLER, WAKER, WALKERS, attach,
    attach_cpu, detach, load, typed,
};
use super::{Error, Samples, Sampling};
use crate::clock::monotonic_ns;
use crate::interpreters::{Finder, Walked};
use crate::outcome::Outcome;

/// How often the samples are copied out of the ring buffer.
const READ_EVERY: Duration = Duration::from_millis(20);

/// The programs that sample, what serves them, and what reads their
/// samples while they run.
pub(super) struct Sampler {
    sampling: Sampling,
    /// Each CPU's events, with when they were opened.
    events: BTreeMap<u32, (Events, u64)>,
    /// The programs that see CPUs come and go, processes map code, and the
    /// target's threads woken, until detached.
    attached: Vec<Attached>,
    /// Whether it sees the target's threads woken, or why not.
    wakeups: Outcome<(), Error>,
    late_cpus: u32,
    unsampled_cpus: BTreeSet<u32>,
    restarted_cpus: BTreeSet<u32>,
    unsampled_ns: u64,
    /// Every CPU sampled yet, and since when each that went offline since
    /// was not.
    sampled_cpus: BTreeSet<u32>,
    down_since: BTreeMap<u32, u64>,
    tells_guests: bool,
    /// The kernel empties a program array once uhr no longer has it open.
    _tail_calls: ProgramArray<MapData>,
    reader: Reader,
    finder: Finder,
}

/// A CPU's sampling events: at its clock, and at its page faults if asked
/// for.
struct Events {
    clock: Attached,
    faults: Option<Attached>,
}

impl Sampler {
    /// Samples as `sampling` says, and sees the target's threads woken if
    /// `wakeups`.
    pub(super) fn start(
        ebpf: &mut Ebpf,
        sampling: &Sampling,
        wakeups: bool,
        layout: Layout,
    ) -> Result<Self, Error> {
        let mut rings = vec![(samples_ring(ebpf)?, true)];
        if wakeups {
            rings.push((wakeups_ring(ebpf)?, false));
        }
        load(ebpf, SAMPLER).map_err(Error::or_not_permitted)?;
        if sampling.fault_period.is_some() {
            load(ebpf, FAULT_SAMPLER).map_err(Error::or_not_permitted)?;
        }
        let mut tail_calls = tail_calls(ebpf)?;
        for (place, walker) in WALKERS {
            load(ebpf, walker).map_err(Error::or_not_permitted)?;
            let walker = typed::<PerfEvent>(ebpf, walker)?
                .fd()
                .map_err(|e| Error::Program(walker.name, e))?;
            tail_calls
                .set(place, walker, 0)
                .map_err(|e| tail_calls.error(e))?;
        }
        // Before the CPUs' events, so no step of a CPU's goes unseen.
        let mut attached = vec![attach(ebpf, HOTPLUG).map_err(Error::or_not_permitted)?];
        // A kernel can be built without BTF, or without the trampolines
        // that fexit programs run from, as arm64 before Linux 6.0.
        match attach(ebpf, MAPPING) {
            Ok(mapping) => attached.push(mapping),
            Err(error) => warn!(
                error = with_causes(&error),
                "a runtime loaded after the exec gets its frames read only a while later"
            ),
        }
        let mut events = BTreeMap::new();
        for cpu in online_cpus().map_err(|(_, e)| Error::Cpus(e))? {
            // Before the event opens, so a CPU that goes offline and back in
            // between is seen to.
            let opened = monotonic_ns();
            let of_cpu = Events::open(ebpf, cpu, sampling.period_ns, sampling.fault_period)?;
            events.insert(cpu, (of_cpu, opened));
        }
        let finder = Finder::start(finder_maps(ebpf)?, sampling.stack_bytes.is_none());
        let reader = Reader::start(rings, &sampling.path, finder.sender())?;
        // After the reader, which reads their ring buffer with the samples'.
        let wakeups = Outcome::of(wakeups, || {
            let waker = watch_wakeups(ebpf, layout)?;
            attached.push(waker);
            Ok(())
        });
        Ok(Self {
            sampling: sampling.clone(),
            sampled_cpus: events.keys().copied().collect(),
            events,
            attached,
            wakeups,
            late_cpus: 0,
            unsampled_cpus: BTreeSet::new(),
            restarted_cpus: BTreeSet::new(),
            unsampled_ns: 0,
            down_since: BTreeMap::new(),
            tells_guests: layout.task_flags.is_some(),
            _tail_calls: tail_calls.map,
            reader,
            finder,
        })
    }

    /// Keeps every online CPU sampled. The kernel samples none at an event
    /// opened while its CPU was offline, and drops that of a CPU going
    /// offline, which can go and come back between two of uhr's looks, as
    /// across a suspend.
    pub(super) fn follow_cpus(&mut self, ebpf: &mut Ebpf) {
        let Ok(online) = online_cpus() else {
            return;
        };
        let now = monotonic_ns();
        let (down, up) = (cpu_steps(ebpf, "WENT_DOWN"), cpu_steps(ebpf, "CAME_UP"));
        let opened: Vec<(u32, u64)> = self
            .events
            .iter()
            .map(|(&cpu, &(_, opened))| (cpu, opened))
            .collect();
        for (cpu, opened) in opened {
            let went = down.get(&cpu).copied().filter(|&ns| ns > opened);
            if went.is_some() || !online.contains(&cpu) {
                if let Some((of_cpu, _)) = self.events.remove(&cpu) {
                    of_cpu.close(ebpf);
                }
                self.down_since.entry(cpu).or_insert(went.unwrap_or(now));
            }
        }
        for cpu in online {
            // Not before it is back up from its last step down.
            if self.events.contains_key(&cpu) || down.get(&cpu) > up.get(&cpu) {
                continue;
            }
            // A CPU can show online before perf can sample on it, so one
            // that fails is tried again.
            let Sampling {
                period_ns,
                fault_period,
                ..
            } = self.sampling;
            let opened = monotonic_ns();
            let Ok(of_cpu) = Events::open(ebpf, cpu, period_ns, fault_period) else {
                self.unsampled_cpus.insert(cpu);
                continue;
            };
            self.events.insert(cpu, (of_cpu, opened));
            self.unsampled_cpus.remove(&cpu);
            if let Some(went) = self.down_since.remove(&cpu) {
                self.restarted_cpus.insert(cpu);
                self.unsampled_ns += now.saturating_sub(went);
            } else if self.sampled_cpus.insert(cpu) {
                self.late_cpus += 1;
            }
        }
    }

    /// Detaches its programs, and adds them to `ran`.
    pub(super) fn detach(&mut self, ebpf: &mut Ebpf, ran: &mut Vec<Program>) -> Result<(), Error> {
        ran.push(SAMPLER);
        ran.extend(self.sampling.fault_period.map(|_| FAULT_SAMPLER));
        ran.extend(WALKERS.map(|(_, walker)| walker));
        for (of_cpu, _) in std::mem::take(&mut self.events).into_values() {
            detach(ebpf, of_cpu.clock)?;
            if let Some(faults) = of_cpu.faults {
                detach(ebpf, faults)?;
            }
        }
        for attached in self.attached.drain(..) {
            ran.push(detach(ebpf, attached)?);
        }
        Ok(())
    }

    /// What it sampled, and the wakeups that found their ring buffer full,
    /// or why it saw none, once detached.
    pub(super) fn read(self, ebpf: &mut Ebpf) -> Result<(Samples, Outcome<u64, Error>), Error> {
        self.reader.finish()?;
        let samples = Samples {
            sampling: self.sampling,
            dropped: sum(ebpf, "DROPPED")?,
            interpreters: self.finder.finish(),
            late_cpus: self.late_cpus,
            unsampled_cpus: self.unsampled_cpus.len() as u32,
            restarted_cpus: self.restarted_cpus.len() as u32,
            unsampled_ns: self.unsampled_ns,
            tells_guests: self.tells_guests,
        };
        // After the reader, which has the last of them.
        let wakeups = match self.wakeups {
            Outcome::Ran(()) => Outcome::Ran(sum(ebpf, "WAKEUPS_DROPPED")?),
            Outcome::Failed(error) => Outcome::Failed(error),
            Outcome::NotAsked => Outcome::NotAsked,
        };
        Ok((samples, wakeups))
    }
}

impl Events {
    /// Samples `cpu` once every `period_ns`, and at one in every
    /// `fault_period` of its page faults.
    fn open(
        ebpf: &mut Ebpf,
        cpu: u32,
        period_ns: u64,
        fault_period: Option<u64>,
    ) -> Result<Self, Error> {
        let clock = attach_cpu(ebpf, SAMPLER, cpu, SoftwareEvent::CpuClock, period_ns)?;
        let Some(period) = fault_period else {
            return Ok(Self {
                clock,
                faults: None,
            });
        };
        match attach_cpu(ebpf, FAULT_SAMPLER, cpu, SoftwareEvent::PageFaults, period) {
            Ok(faults) => Ok(Self {
                clock,
                faults: Some(faults),
            }),
            // So the CPU is sampled at both or neither.
            Err(error) => {
                let _ = detach(ebpf, clock);
                Err(error)
            }
        }
    }

    fn close(self, ebpf: &mut Ebpf) {
        let _ = detach(ebpf, self.clock);
        if let Some(faults) = self.faults {
            let _ = detach(ebpf, faults);
        }
    }
}

/// Has the kernel run the program that sees the target's threads woken.
fn watch_wakeups(ebpf: &mut Ebpf, layout: Layout) -> Result<Attached, Error> {
    if layout.woken.is_none() {
        return Err(Error::NoTaskLayout);
    }
    if layout.preempt_count.is_none() {
        return Err(Error::NoPreemptCount);
    }
    attach(ebpf, WAKER)
}

/// Copies samples, and wakeups, from their ring buffers to a file while
/// recording, each after its length as a 32-bit number.
struct Reader {
    stop: Arc<AtomicBool>,
    /// `None` once joined.
    thread: Option<JoinHandle<io::Result<()>>>,
    path: PathBuf,
}

impl Reader {
    fn start(
        rings: Vec<(RingBuf<MapData>, bool)>,
        path: &Path,
        walked: Sender<Walked>,
    ) -> Result<Self, Error> {
        let error = |source| Error::Samples {
            path: path.to_owned(),
            source,
        };
        let file = create_private(path).map_err(error)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            thread::spawn(move || {
                copy(
                    rings,
                    BufWriter::with_capacity(256 * 1024, file),
                    &stop,
                    &walked,
                )
            })
        };
        Ok(Self {
            stop,
            thread: Some(thread),
            path: path.to_owned(),
        })
    }

    /// Copies what is left.
    fn finish(mut self) -> Result<(), Error> {
        self.stop.store(true, Ordering::Release);
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        let copied = thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        copied.map_err(|source| Error::Samples {
            path: self.path.clone(),
            source,
        })
    }
}

/// Left running, the thread would copy until uhr exits.
impl Drop for Reader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Only its owner may read it, as perf's data: samples give away where the
/// kernel and the target keep their code, and copies of the target's
/// stack.
fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600).open(path)
}

fn copy(
    mut rings: Vec<(RingBuf<MapData>, bool)>,
    mut out: BufWriter<File>,
    stop: &AtomicBool,
    walked: &Sender<Walked>,
) -> io::Result<()> {
    loop {
        // Before the last read, so that it gets every sample from before.
        let stopping = stop.load(Ordering::Acquire);
        for (ring, inspect_walked) in &mut rings {
            while let Some(sample) = ring.next() {
                out.write_all(&(sample.len() as u32).to_le_bytes())?;
                out.write_all(&sample)?;
                if *inspect_walked && let Some(found) = walked_frames(&sample) {
                    // Gone only once uhr stops sampling.
                    let _ = walked.send(found);
                }
            }
        }
        if stopping {
            return out.flush();
        }
        thread::sleep(READ_EVERY);
    }
}

/// What a sample says of its interpreter frames. `None` for a wakeup, which
/// walks none, and can be of any process.
fn walked_frames(sample: &[u8]) -> Option<Walked> {
    // The conversion says why one can't be read.
    let sample = Sample::parse(sample).ok()?;
    if sample.wakeup.is_some() {
        return None;
    }
    let header = sample.header;
    Some(Walked {
        pid: header.tgid,
        exec: header.exec,
        mapped: header.mapped,
        time_ns: header.time_ns,
        status: header.walk,
        record_bytes: sample.walked.record_bytes,
        records: sample.walked.records.to_vec(),
        awaited: header.awaited,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn creates_the_samples_file_for_its_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("samples");
        create_private(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
