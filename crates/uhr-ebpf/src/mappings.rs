//! Counts the times each of the target's processes maps a file's code,
//! which its samples say, so that uhr looks for its runtime again once it
//! may have loaded one.

use aya_ebpf::macros::fexit;
use aya_ebpf::programs::FExitContext;
use uhr_ebpf::ACTIVE;

use crate::targets::{current, get_ptr_mut};

const PROT_EXEC: u64 = 0x4;
const MAP_ANONYMOUS: u64 = 0x20;

/// Counts once the call returns, so that a sample with the count is taken
/// once uhr can find what it mapped. At the kernel's function behind the
/// mmap syscall, rather than the syscall's tracepoints, which would make
/// every process's every syscall take the kernel's slower path for traced
/// ones.
#[fexit(function = "ksys_mmap_pgoff")]
pub fn mmap_return(ctx: FExitContext) -> i32 {
    // ksys_mmap_pgoff(addr, len, prot, flags, fd, pgoff), then what it
    // returned: an address, or an error from -4095 to -1.
    let prot: u64 = ctx.arg(2);
    let flags: u64 = ctx.arg(3);
    let returned: i64 = ctx.arg(6);
    if prot & PROT_EXEC == 0 || flags & MAP_ANONYMOUS != 0 || (-4095..0).contains(&returned) {
        return 0;
    }
    let (tgid, _) = current();
    let Some(target) = get_ptr_mut(tgid) else {
        return 0;
    };
    if unsafe { (*target).state } != ACTIVE {
        return 0;
    }
    let count = unsafe { &raw mut (*target).mapped };
    // Atomic, so that threads mapping at once all count, which Rust's
    // atomics can't do here, as BPF has no compare-and-swap.
    unsafe {
        core::arch::asm!(
            "lock *(u64 *)({count} + 0) += {one}",
            count = in(reg) count,
            one = in(reg) 1u64,
        );
    }
    0
}
