//! Has the kernel take the programs' object file, sized and set for this
//! host and its kernel.

use aya::util::{nr_cpus, online_cpus};
use aya::{Ebpf, EbpfLoader};
use uhr_ebpf::NO_OFFSET;

use super::{CAN_SAMPLE, Error, Sampling};
use crate::btf;

/// The object file of the programs, which a uhr built without the toolchain
/// for them has not.
#[cfg(uhr_ebpf)]
static OBJECT: Option<&[u8]> = Some(aya::include_bytes_aligned!(concat!(
    env!("OUT_DIR"),
    "/uhr-ebpf"
)));
#[cfg(not(uhr_ebpf))]
static OBJECT: Option<&[u8]> = None;

/// Room for samples while uhr is between reads, a few milliseconds apart.
const SAMPLE_BUFFER: u32 = 16 << 20;

/// Room for each CPU's samples with stack copies, for a few times as long.
const COPY_BUFFER_PER_CPU: u32 = 2 << 20;

/// The most kernel memory, which it can't swap out, that samples with
/// stack copies take.
const MAX_COPY_BUFFER: u32 = 1 << 30;

/// Where the kernel keeps what the programs read of its tasks, from its BTF.
#[derive(Clone, Copy, Default)]
pub(super) struct Layout {
    /// `task_struct.flags`, which say whether a thread runs a guest.
    pub(super) task_flags: Option<u32>,
    /// `task_struct.signal`, and `signal_struct.live`, how many threads a
    /// process has live.
    pub(super) exits: Option<(u32, u32)>,
    /// `task_struct.self_exec_id`, how many times the process exec'd.
    pub(super) exec_id: Option<u32>,
    /// Where a `task_struct` keeps the user thread pointer, which
    /// thread-locals are found from.
    pub(super) thread_pointer: Option<u32>,
    /// `task_struct.tgid` and `pid`: whose a woken thread is.
    pub(super) woken: Option<(u32, u32)>,
    /// `task_struct.softirq_disable_cnt`, which only `PREEMPT_RT` has.
    pub(super) softirqs: Option<u32>,
    pub(super) preempt_count: Option<PreemptCount>,
}

/// Where the kernel keeps the preempt count, which says whether the CPU
/// runs an interrupt.
#[derive(Clone, Copy)]
pub(super) struct PreemptCount {
    /// The address of `__per_cpu_offset`, which holds each CPU's area by
    /// CPU, or 0 for a count kept in each task.
    per_cpu_offsets: u64,
    /// How far into the CPU's area, or the task, it is.
    at: u64,
}

impl Layout {
    /// With where the preempt count is if `wakeups`, which can take reading
    /// the kernel's symbols.
    pub(super) fn read(wakeups: bool) -> Self {
        let [
            task_flags,
            signal,
            live,
            exec_id,
            thread_pointer,
            tgid,
            pid,
            softirqs,
            in_task,
            in_cpu,
        ] = btf::kernel_member_offsets([
            ("task_struct", "flags"),
            ("task_struct", "signal"),
            ("signal_struct", "live"),
            ("task_struct", "self_exec_id"),
            ("task_struct", btf::THREAD_POINTER),
            ("task_struct", "tgid"),
            ("task_struct", "pid"),
            ("task_struct", "softirq_disable_cnt"),
            ("task_struct", "thread_info.preempt_count"),
            ("pcpu_hot", "preempt_count"),
        ]);
        Self {
            task_flags,
            exits: signal.zip(live),
            exec_id,
            thread_pointer,
            woken: tgid.zip(pid),
            softirqs,
            preempt_count: wakeups.then(|| preempt_count(in_task, in_cpu)).flatten(),
        }
    }
}

/// arm64 keeps the count in the task.
#[cfg(target_arch = "aarch64")]
fn preempt_count(in_task: Option<u32>, _in_cpu: Option<u32>) -> Option<PreemptCount> {
    Some(PreemptCount {
        per_cpu_offsets: 0,
        at: in_task?.into(),
    })
}

/// x86-64 keeps the count in each CPU's area: as a variable of its own, or
/// from Linux 6.2 in `pcpu_hot`, at `in_cpu`.
#[cfg(target_arch = "x86_64")]
fn preempt_count(_in_task: Option<u32>, in_cpu: Option<u32>) -> Option<PreemptCount> {
    let [offsets, alone, hot] =
        crate::kallsyms::addresses(["__per_cpu_offset", "__preempt_count", "pcpu_hot"]);
    let at = match alone {
        Some(at) => at,
        None => hot? + u64::from(in_cpu?),
    };
    Some(PreemptCount {
        // 0 where the kernel hides its addresses.
        per_cpu_offsets: offsets.filter(|&a| a != 0)?,
        at,
    })
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn preempt_count(_in_task: Option<u32>, _in_cpu: Option<u32>) -> Option<PreemptCount> {
    None
}

/// The ring buffer's size for samples with stack copies from `cpus` CPUs,
/// a power of two as the kernel wants.
fn copy_buffer(cpus: usize) -> u32 {
    let size = (cpus as u64).saturating_mul(COPY_BUFFER_PER_CPU.into());
    let size = size.clamp(SAMPLE_BUFFER.into(), MAX_COPY_BUFFER.into());
    size.next_power_of_two() as u32
}

/// Loads the programs, with room in their ring buffers for `sampling`, and
/// for wakeups if `wakeups`.
pub(super) fn load_all(
    sampling: Option<&Sampling>,
    wakeups: bool,
    has_skipped: bool,
    layout: Layout,
) -> Result<Ebpf, Error> {
    let object = OBJECT.ok_or(Error::NotBuilt)?;
    let stack_bytes = sampling.and_then(|s| s.stack_bytes);
    // A copy of the stack for each CPU, which the kernel wants room for in
    // every one it may bring online.
    let copies = match stack_bytes {
        Some(_) => nr_cpus().map_err(|(_, e)| Error::Cpus(e))? as u32,
        None => 1,
    };
    let size = match (sampling, stack_bytes) {
        // By the CPUs online: the kernel may say it could bring up many
        // more, and one it brings up later shares the room.
        (Some(_), Some(_)) => copy_buffer(online_cpus().map_err(|(_, e)| Error::Cpus(e))?.len()),
        (Some(_), None) => SAMPLE_BUFFER,
        // Without sampling, the smallest size the kernel allows, a page.
        (None, _) => rustix::param::page_size() as u32,
    };
    // As many as samples, at most.
    let wakeup_size = match wakeups {
        true => size,
        false => rustix::param::page_size() as u32,
    };
    let max_stack = sampling.map_or(uhr_ebpf::MAX_FRAMES as u32, |s| s.max_stack);
    let stack_bytes = stack_bytes.unwrap_or(0);
    let task_flags = layout.task_flags.unwrap_or(NO_OFFSET);
    let exec_id = layout.exec_id.unwrap_or(NO_OFFSET);
    let thread_pointer = layout.thread_pointer.unwrap_or(NO_OFFSET);
    let (signal, live) = layout.exits.unwrap_or((NO_OFFSET, NO_OFFSET));
    let (tgid, pid) = layout.woken.unwrap_or((NO_OFFSET, NO_OFFSET));
    let softirqs = layout.softirqs.unwrap_or(NO_OFFSET);
    let (per_cpu_offsets, preempt_count) = layout
        .preempt_count
        .map_or((0, u64::MAX), |p| (p.per_cpu_offsets, p.at));
    let has_skipped = u32::from(has_skipped);
    check_namespace()?;
    EbpfLoader::new()
        .map_max_entries("SAMPLES", size)
        .map_max_entries("WAKEUPS", wakeup_size)
        .map_max_entries("COPIES", copies)
        .map_max_entries("WOKEN_COPIES", copies)
        .override_global("HAS_SKIPPED", &has_skipped, true)
        .override_global("MAX_STACK", &max_stack, CAN_SAMPLE)
        .override_global("STACK_BYTES", &stack_bytes, CAN_SAMPLE)
        .override_global("TASK_FLAGS", &task_flags, CAN_SAMPLE)
        .override_global("TASK_EXEC_ID", &exec_id, CAN_SAMPLE)
        .override_global("TASK_THREAD_POINTER", &thread_pointer, CAN_SAMPLE)
        .override_global("TASK_TGID", &tgid, true)
        .override_global("TASK_PID", &pid, true)
        .override_global("TASK_SOFTIRQS", &softirqs, CAN_SAMPLE)
        .override_global("PER_CPU_OFFSETS", &per_cpu_offsets, CAN_SAMPLE)
        .override_global("PREEMPT_COUNT", &preempt_count, CAN_SAMPLE)
        .override_global("TASK_SIGNAL", &signal, true)
        .override_global("SIGNAL_LIVE", &live, true)
        .load(object)
        .map_err(|e| Error::Load(e).or_not_permitted())
}

/// The inode of the kernel's first PID namespace, which is fixed.
const FIRST_PID_NAMESPACE: u64 = 0xEFFF_FFFC;

/// The programs see processes by their ids in the kernel's first PID
/// namespace, and uhr knows them by their ids in its own.
fn check_namespace() -> Result<(), Error> {
    let namespace =
        rustix::fs::stat("/proc/self/ns/pid").map_err(|e| Error::Namespace(e.into()))?;
    if namespace.st_ino != FIRST_PID_NAMESPACE {
        return Err(Error::PidNamespace);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_the_buffer_for_stack_copies_within_bounds() {
        assert_eq!(copy_buffer(1), SAMPLE_BUFFER);
        assert_eq!(copy_buffer(12), 32 << 20);
        for cpus in [1025, 1536, 2048, usize::MAX] {
            assert_eq!(copy_buffer(cpus), MAX_COPY_BUFFER);
        }
    }
}
