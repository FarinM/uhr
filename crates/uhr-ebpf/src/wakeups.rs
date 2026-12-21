//! Sees the kernel wake the target's threads: when, and what woke them, with
//! its stack.

use core::mem::size_of;

use aya_ebpf::bindings::BPF_F_USER_STACK;
use aya_ebpf::helpers::{
    bpf_get_current_comm, bpf_get_current_task, bpf_get_smp_processor_id, bpf_get_stack,
    bpf_probe_read_kernel,
};
use aya_ebpf::macros::{map, raw_tracepoint};
use aya_ebpf::maps::{Array, PerCpuArray, RingBuf};
use aya_ebpf::programs::RawTracePointContext;
use aya_ebpf::{EbpfContext, Global};
use uhr_ebpf::{
    MAX_FRAMES, MAX_STACK_COPY, NO_OFFSET, SampleHeader, UserRegisters, Wakeup, event, mode,
};

use crate::samples::{
    FRAME, FRAME_WORDS, PAGE, STACK_BYTES, copy_stack, header, kernel_stack, saved_user_registers,
    stack_limit, write,
};
use crate::targets::{active, current, ids, running};

/// Apart from the samples, so that a target that wakes its threads often
/// can't crowd them out. uhr sets its size at load.
#[map]
static WAKEUPS: RingBuf = RingBuf::with_byte_size(16 << 20, 0);

/// Wakeups that found `WAKEUPS` full.
#[map]
static WAKEUPS_DROPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Where a `task_struct` keeps its softirq count, which only `PREEMPT_RT` has
/// and where it counts them instead of in the preempt count. uhr sets it at
/// load from the kernel's BTF.
#[unsafe(no_mangle)]
static TASK_SOFTIRQS: Global<u32> = Global::new(NO_OFFSET);

/// Where the kernel keeps the preempt count, which says whether the CPU
/// runs an interrupt: this far into each CPU's area, whose addresses the
/// array at `PER_CPU_OFFSETS` holds by CPU, or into the current task where
/// that is 0. uhr sets them at load.
#[unsafe(no_mangle)]
static PREEMPT_COUNT: Global<u64> = Global::new(u64::MAX);
#[unsafe(no_mangle)]
static PER_CPU_OFFSETS: Global<u64> = Global::new(0);

/// Cached per-CPU address of `preempt_count` (`__per_cpu_offset[cpu] + PREEMPT_COUNT`),
/// populated lazily on each CPU's first wakeup to save a kernel probe read.
#[map]
static PREEMPT_ADDR: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// A wakeup, as `samples::Sample` without interpreter frames.
#[repr(C)]
pub struct Woken {
    header: SampleHeader,
    wakeup: Wakeup,
    frames: [u64; FRAME_WORDS],
}

/// Where a wakeup is put together, as it is too big for the stack. Apart
/// from the sampler's, which can interrupt this program.
#[map]
static WOKEN: PerCpuArray<Woken> = PerCpuArray::with_max_entries(1, 0);

/// A wakeup with a copy of the waker's user stack, as `samples::Copy`.
#[repr(C)]
pub struct WokenCopy {
    header: SampleHeader,
    wakeup: Wakeup,
    data: [u8; MAX_FRAMES * FRAME + size_of::<UserRegisters>() + MAX_STACK_COPY + PAGE],
}

/// By CPU, as `samples::COPIES`. uhr sets how many CPUs at load.
#[map]
static WOKEN_COPIES: Array<WokenCopy> = Array::with_max_entries(1, 0);

/// The kernel's frames a raw tracepoint's stack starts with, which this
/// program and the kernel's way into it take: the program,
/// `bpf_trace_run1` and the tracepoint's `__bpf_trace_*`.
const OWN_FRAMES: u64 = 3;

#[raw_tracepoint(tracepoint = "sched_waking")]
pub fn sched_waking(ctx: RawTracePointContext) -> i32 {
    if !running() {
        return 0;
    }
    // The task woken. Not only those off a run queue: this runs before the
    // kernel locks the queue, so one still on it is often just about to sleep,
    // and uhr tells them apart by its switch out.
    let task: u64 = ctx.arg(0);
    let Some((tgid, tid)) = ids(task as *const u8) else {
        return 0;
    };
    if !active(tgid) {
        return 0;
    }
    let Some(interrupt) = in_interrupt() else {
        return 0;
    };
    let waker = current();
    let wakeup = Wakeup {
        tgid,
        tid,
        interrupt: u32::from(interrupt),
        pad: 0,
        // Userspace ignores `comm` for interrupt wakeups.
        comm: if interrupt {
            [0; 16]
        } else {
            bpf_get_current_comm().unwrap_or_default()
        },
    };
    // What an interrupt interrupted did not wake the thread, and uhr can
    // name the user frames of the target's threads only.
    let user = !interrupt && (waker.0 == tgid || active(waker.0));
    let waker_id = (u64::from(waker.0) << 32) | u64::from(waker.1);
    let stack_bytes = (STACK_BYTES.load() as usize).min(MAX_STACK_COPY);
    if stack_bytes > 0 {
        woken_with_copy(&ctx, &wakeup, waker_id, user, stack_bytes);
    } else {
        woken(&ctx, &wakeup, waker_id, user);
    }
    0
}

/// Whether the CPU runs an interrupt: a hard one, an NMI, or the kernel's
/// work deferred from one, a softirq.
fn in_interrupt() -> Option<bool> {
    // The kernel's `SOFTIRQ_OFFSET`, which only serving a softirq sets, not
    // holding them off.
    const SOFTIRQ: u32 = 0x100;
    // And its `NMI_MASK` and `HARDIRQ_MASK`.
    const INTERRUPT: u32 = 0x00f0_0000 | 0x000f_0000 | SOFTIRQ;
    let offsets = PER_CPU_OFFSETS.load();
    let softirq_off = TASK_SOFTIRQS.load();
    let task = if offsets == 0 || softirq_off != NO_OFFSET {
        unsafe { bpf_get_current_task() }
    } else {
        0
    };
    let at = if offsets == 0 {
        task.wrapping_add(PREEMPT_COUNT.load())
    } else {
        let slot = PREEMPT_ADDR.get_ptr_mut(0)?;
        let cached = unsafe { *slot };
        if cached != 0 {
            cached
        } else {
            let cpu = u64::from(unsafe { bpf_get_smp_processor_id() });
            let base_at = offsets.wrapping_add(cpu * 8) as *const u64;
            let base = unsafe { bpf_probe_read_kernel(base_at) }.ok()?;
            let addr = base.wrapping_add(PREEMPT_COUNT.load());
            unsafe { *slot = addr };
            addr
        }
    };
    let count = unsafe { bpf_probe_read_kernel(at as *const u32) }.ok()?;
    let softirqs = match softirq_off {
        NO_OFFSET => 0,
        at => {
            let at = task.wrapping_add(u64::from(at)) as *const u32;
            unsafe { bpf_probe_read_kernel(at) }.ok()?
        }
    };
    Some(count & INTERRUPT != 0 || softirqs & SOFTIRQ != 0)
}

/// Writes a wakeup with the kernel's frames, and the user's if `user`.
fn woken(ctx: &RawTracePointContext, wakeup: &Wakeup, waker_id: u64, user: bool) {
    let waker = ((waker_id >> 32) as u32, waker_id as u32);
    let Some(woken) = WOKEN.get_ptr_mut(0) else {
        return;
    };
    let woken = unsafe { &mut *woken };
    let frames = woken.frames.as_mut_ptr();
    let limit = stack_limit();
    let kernel = kernel_stack(ctx, frames.cast(), OWN_FRAMES, limit);
    // As the sampler's, the user frames get the room the kernel's leave.
    let room = (limit - kernel).min(MAX_FRAMES);
    let user = match room {
        _ if !user => 0,
        0 => 0,
        _ => unsafe {
            bpf_get_stack(
                ctx.as_ptr(),
                frames.add(kernel).cast(),
                (room * FRAME) as u32,
                BPF_F_USER_STACK as u64,
            )
        },
    };
    let user = (user.max(0) as usize / FRAME).min(room);
    woken.header = SampleHeader {
        kernel_frames: kernel as u32,
        user_frames: user as u32,
        ..header(event::WAKEUP, mode::KERNEL, waker)
    };
    woken.wakeup = *wakeup;
    // Never past the room for frames, which the verifier needs to see.
    let bytes = ((kernel + user) * FRAME) & (FRAME_WORDS * FRAME - 1);
    output(
        (woken as *const Woken).cast(),
        size_of::<SampleHeader>() + size_of::<Wakeup>() + bytes,
    );
}

/// Writes a wakeup with the kernel's frames, and if `user` the user
/// registers and up to `stack_bytes` of the user stack, for uhr to unwind.
fn woken_with_copy(
    ctx: &RawTracePointContext,
    wakeup: &Wakeup,
    waker_id: u64,
    user: bool,
    stack_bytes: usize,
) {
    let waker = ((waker_id >> 32) as u32, waker_id as u32);
    let cpu = unsafe { bpf_get_smp_processor_id() };
    let Some(woken) = WOKEN_COPIES.get_ptr_mut(cpu) else {
        return;
    };
    let woken = unsafe { &mut *woken };
    let data = woken.data.as_mut_ptr();
    let kernel = kernel_stack(ctx, data, OWN_FRAMES, stack_limit()) & MAX_FRAMES;
    let registers = if user { saved_user_registers() } else { None };
    let mut copied = 0;
    if let Some(registers) = registers {
        let at = kernel * FRAME;
        unsafe {
            data.add(at)
                .cast::<UserRegisters>()
                .write_unaligned(registers)
        };
        let at = at + size_of::<UserRegisters>();
        copied = copy_stack(registers.sp, unsafe { data.add(at) }, stack_bytes);
    }
    woken.header = SampleHeader {
        kernel_frames: kernel as u32,
        stack_bytes: copied as u32,
        copy: u32::from(registers.is_some()),
        ..header(event::WAKEUP, mode::KERNEL, waker)
    };
    woken.wakeup = *wakeup;
    // Bounded by the most of each part, which the verifier needs to see.
    let bytes = kernel * FRAME
        + match registers {
            Some(_) => size_of::<UserRegisters>() + (copied & 0xffff),
            None => 0,
        };
    let len = size_of::<SampleHeader>() + size_of::<Wakeup>() + bytes;
    if len <= size_of::<WokenCopy>() {
        output((woken as *const WokenCopy).cast(), len);
    }
}

/// Writes a wakeup of `len` bytes to the ring buffer.
fn output(wakeup: *const u8, len: usize) {
    write(&WAKEUPS, &WAKEUPS_DROPPED, wakeup, len);
}
