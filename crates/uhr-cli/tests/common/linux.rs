//! What needs uhr's eBPF programs, or asks the Linux kernel.

use std::path::PathBuf;
use std::ptr;

use super::{compile, require, scratch, uhr_as_root};

/// Builds `program` of the test programs in a scratch directory `name` and
/// records it, run with `args`, as root with `flags`. `None`, having
/// skipped, where the host lacks root, or uhr its eBPF programs.
pub fn record_as_root(name: &str, program: &str, flags: &[&str], args: &[&str]) -> Option<PathBuf> {
    if !require::ebpf() {
        return None;
    }
    let dir = scratch(name);
    let binary = dir.join(program);
    compile(program, &binary, "-O2");
    let recording = dir.join("rec");
    let rec = recording.to_str().unwrap();
    let command = [&[binary.to_str().unwrap()], args].concat();
    uhr_as_root(
        &[&["record", "-o", rec][..], flags, &["--"], &command].concat(),
        &recording,
    );
    Some(recording)
}

/// Whether processes can name their memory, as on Linux 5.17 and later
/// built with CONFIG_ANON_VMA_NAME.
pub fn kernel_names_memory() -> bool {
    let length: libc::size_t = 4096;
    let protection = libc::PROT_READ | libc::PROT_WRITE;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    unsafe {
        let page = libc::mmap(ptr::null_mut(), length, protection, flags, -1, 0);
        assert_ne!(page, libc::MAP_FAILED);
        let name = c"uhr probe".as_ptr();
        let named = libc::prctl(
            libc::PR_SET_VMA,
            libc::PR_SET_VMA_ANON_NAME,
            page,
            length,
            name,
        );
        libc::munmap(page, length);
        named == 0
    }
}
