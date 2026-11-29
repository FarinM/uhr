//! What is known of samples whichever collector takes them, as the stream
//! of each says it.

use uhr_core::recording::Unwinding;

pub(crate) const TIMER_BIAS: &str = "cpu-clock samples come from a timer interrupt, so code \
     that runs with interrupts disabled is under-sampled and samples can land a few instructions \
     late.";
pub(crate) const FAULTS_BIAS: &str = "Page faults show where threads first touched memory, \
     not how much they use: one fault can map many pages, as a huge page or the pages of a file \
     around the one touched, memory touched before the capture faults no more, and freeing it is \
     not seen. One fault in every period is sampled, and stands for the period's faults, so code \
     that faults fewer times than that shows only by chance.";
const FRAME_POINTER_BIAS: &str = "Frame-pointer unwinding cuts stacks short in code \
     built without frame pointers, and misses the caller of a leaf function that has no frame \
     setup.";
const DWARF_BIAS: &str = "DWARF unwinding falls back to frame pointers in code without unwind \
     tables, such as JIT code, and stops at the end of each sample's stack copy.";

/// How user stacks were walked where `stack_copy_bytes` of each were copied,
/// if any were, and what that way of walking them leaves out.
pub(crate) fn unwinding(stack_copy_bytes: Option<u32>) -> (Unwinding, &'static str) {
    match stack_copy_bytes {
        Some(_) => (Unwinding::Dwarf, DWARF_BIAS),
        None => (Unwinding::FramePointers, FRAME_POINTER_BIAS),
    }
}
