//! Counts of what the programs could not do, which uhr reads once they
//! have stopped.

use aya_ebpf::maps::PerCpuArray;

/// Adds one to `counter` on this CPU.
#[inline(always)]
pub(crate) fn count(counter: &PerCpuArray<u64>) {
    if let Some(count) = counter.get_ptr_mut(0) {
        unsafe { *count += 1 };
    }
}
