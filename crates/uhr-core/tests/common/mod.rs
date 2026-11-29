//! What the tests of the results build their recordings from.

// Each test file uses a different part of this module.
#![allow(dead_code)]

use uhr_core::recording::*;

/// Of a recording of `app` that uhr launched on Linux, with no times and
/// no streams.
pub fn manifest() -> Manifest {
    Manifest::new(
        Platform {
            os: "linux".into(),
            arch: "x86_64".into(),
        },
        Target {
            command: vec!["app".into()],
            launched: true,
            runtime_support: Some(Vec::new()),
            exit: None,
        },
        KernelSymbols::Saved,
    )
}

/// A frame of the file mapped as `mapping`, which starts at address 0.
pub fn binary_frame(address: u64, mapping: u32) -> Frame {
    Frame {
        origin: Origin::Binary,
        mapping: Some(mapping),
        file_offset: Some(address),
        ..frame(Origin::Binary, address)
    }
}

/// A frame of no file: the kernel's, or one of no known origin.
pub fn frame(origin: Origin, address: u64) -> Frame {
    Frame {
        origin,
        address,
        mapping: None,
        file_offset: None,
        return_address: false,
        interpreted: None,
    }
}

/// A sample with the recording's first stack.
pub fn sample(pid: u32, tid: u32, time_ns: u64, mode: Mode, cpu_ns: u64) -> Sample {
    Sample {
        time_ns,
        pid,
        tid,
        cpu: None,
        mode,
        stack: Some(0),
        cpu_ns,
    }
}

/// A name of a thread of process 1.
pub fn name(tid: u32, time_ns: Option<u64>, name: &str) -> ThreadName {
    ThreadName {
        pid: 1,
        tid,
        time_ns,
        name: name.into(),
    }
}

/// How a stream walked no stacks yet, by frame pointers.
pub fn stacks() -> StackCoverage {
    StackCoverage {
        unwinding: Unwinding::FramePointers,
        stack_copy_bytes: None,
        samples: 0,
        page_fault_samples: None,
        off_cpu_intervals: None,
        throttle_events: Some(0),
        max_stack_depth: 127,
        stacks_at_stack_limit: 0,
        stacks_cut_at_stack_copy: None,
        stacks_not_unwound: None,
        interpreters: Vec::new(),
    }
}

/// The coverage of a stream that lost nothing and took `stacks`.
pub fn coverage(stacks: StackCoverage) -> StreamCoverage {
    StreamCoverage {
        lost_events: 0,
        stacks: Some(stacks),
        overhead_ns: None,
        known_biases: Vec::new(),
    }
}
