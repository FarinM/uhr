# Recording format

The on-disk form of the [model](model.md). This is version 0: it can change
in any commit, and readers reject other versions. Compatibility starts at
version 1.

A recording is a directory:

| File | Contents |
|---|---|
| `manifest.json` | Format version, target, clock and streams. Written last |
| `threads.parquet` | Every thread seen, with its lifetime |
| `thread_names.parquet` | Name history per thread |
| `mappings.parquet` | Executable memory mappings, for resolving addresses |
| `frames.parquet` | Unique frames, before symbol resolution |
| `stacks.parquet` | Unique stacks as lists of frames |
| `samples.parquet` | CPU samples |
| `page_faults.parquet` | Samples of the page faults threads took, with their stacks |
| `off_cpu.parquet` | Times threads spent off CPU, with why and where |
| `kernel_symbols.parquet` | The kernel functions kernel frames fall in, read while recording |
| `jit_symbols.parquet` | The code runtimes compiled that frames fall in, named in the runtimes' perf maps while recording |
| `interpreted_code.parquet` | The code interpreted frames ran, read from the interpreters' memory while recording |
| `syscall_calls.parquet` | How often each thread called each syscall, and how long the calls took |
| `memory.parquet` | How much memory each process had, read at intervals |
| `regions.parquet` | The regions of each process's memory, as it mapped them |
| `region_memory.parquet` | How much memory each process had resident in each kind of region, read at intervals |
| `system_symbols.parquet` | The functions of the system's own code that frames fall in, which an update of the system replaces, read while recording |
| `symbols.parquet` | Function name per frame, after symbol resolution |
| `symbol_sources.parquet` | Files the names came from, and why some frames have none |
| `inline_frames.parquet` | Inlined calls and source lines per frame, from debug info |

A directory without `manifest.json` is a recording that did not finish. The
three symbol files are the only ones that change: resolving symbols again
replaces them.

## Conventions

- Times are nanoseconds on the clock named in the manifest.
- Ids count up from 0 in row order, so an id is also a row number.
- Null never stands for zero. Each nullable column says what null means.
- Only standard Parquet types: unsigned integers, UTF-8 strings, booleans and
  lists of unsigned integers. Pages are zstd-compressed.

## manifest.json

| Field | Meaning |
|---|---|
| `format_version` | `0` |
| `platform.os`, `platform.arch` | The system the target ran on, as Rust names them, such as `linux`, `macos`, `x86_64` and `aarch64`. It says how to read what was recorded: uhr finds syscalls in stacks recorded on Linux from its kernel's function names, and on macOS from the function of `libsystem_kernel` a stack ends in, and frames' `file_offset` counts from the start of a Mach-O image's `__TEXT` on macOS |
| `target.command` | Command and arguments. Empty for an attached process without a command line, such as a kernel thread |
| `target.launched` | True if the recording started the target, false if it attached |
| `target.runtime_support` | The runtimes whose perf maps were on in the target's environment, so that they named the code they compiled: `python`, `node`. Empty on macOS, where uhr turns on none. Null for a process uhr attached to, whose environment it did not see |
| `target.exit` | `{"code": n}`, `{"signal": n}`, `{"unknown": reason}` when uhr could not see the status, as for a process it attached to, or null if it was still running |
| `clock` | `CLOCK_MONOTONIC` |
| `start_ns`, `end_ns` | When the capture started and stopped: the first and last event or memory reading, or when perf began sampling a process uhr attached to if that came earlier, and when uhr stopped the recording if that came later, at an interrupt or the end of `--duration`. The end is not before the start. Null if nothing was recorded |
| `wall_clock` | CLOCK_REALTIME read against `clock` as the capture started and as it stopped, as `start` and `end`, each a `time_ns` on `clock` and a `realtime_ns` in nanoseconds since 1970 began in UTC. They tell times on `clock` as times of day. Where they put the two clocks more than 1 ms further apart at the end than at the start, the system clock was set during the capture, and times of day are not known. Null in a recording from before uhr read it |
| `streams` | One per collector that ran |
| `missing_signals` | The signals of collectors that could not run, each with a `reason`, as `syscall_calls` without the privileges to load eBPF |
| `kernel_symbols` | `{"status": "saved"}` if the kernel's symbols were read while recording, or `{"status": "unavailable", "reason": ...}` if not, and then kernel frames have no names. Unavailable on macOS, whose recordings have no kernel frames |

Each stream has:

| Field | Meaning |
|---|---|
| `id` | Unique within the recording |
| `collector` | `name` plus the collector's version and settings. For perf: `version`, `sampling`, `page_faults`, `context_switches` (whether perf recorded every context switch). uhr's eBPF programs are `ebpf`, with `programs`, their tags in hex, as in the kernel's names for their code: `bpf_prog_<tag>_<name>`, `sampling`, `page_faults`, `call_interval_ns`, how long the intervals are they counted syscalls in, which is more than none, null if they counted none, and `skipped_syscalls`, the names of the syscalls `uhr record --skip-syscall` had them leave uncounted. uhr reading `/proc` is `procfs`, with `interval_ns`, how often it read. uhr's sampler on macOS is `mach`, with `sampling`, whose event is `thread-poll`, and uhr reading memory there with `task_info` is `task_info`, with `interval_ns` |
| `collector.page_faults` | How the collector sampled page faults: `event` and `period`, one fault in every that many, which each sample stands for. Null for one that did not |
| `collector.sampling` | How the collector sampled CPU time: `event`, `frequency_hz` (what it sampled at, above zero), `requested_frequency_hz`. Null for one that did not |
| `signals` | What was captured: `user_cpu_samples`, `kernel_cpu_samples`, `user_stacks`, `kernel_stacks`, `off_cpu_time` (when threads went off CPU and came back, and whether they were preempted), `off_cpu_stacks` (where they went off CPU), `wakeups` (when each thread that blocked was woken, and what woke it), `syscall_calls` (how often threads called each syscall and how long the calls took), `resident_memory` (how much memory each process had resident and in swap, over time), `memory_regions` (the regions of each process's memory, as it mapped them), `region_memory` (how much each process had resident and in swap in each kind of region, over time), `page_faults` (samples of the page faults threads took, with their stacks) |
| `missing_signals` | Signals requested but not captured, each with a `reason`. Without `kernel_cpu_samples`, CPU time spent in the kernel is not in the samples at all, not merely unnamed. Threads go off CPU in the kernel, so without kernel sampling `off_cpu_stacks` is missing too |
| `coverage.lost_events` | Events the kernel dropped |
| `coverage.stacks` | For a collector that takes stacks, the counts below. Null for one that takes none |
| `coverage.stacks.unwinding` | How user stacks were walked: `frame_pointers`, `dwarf`, or `unwind_tables`, as `mach` walks them: from the stack in the process's memory while its thread is held still, with the unwind tables of its images as loaded there, Apple's compact unwind info, then DWARF CFI, then frame pointers for code with neither |
| `coverage.stacks.stack_copy_bytes` | User stack copied with each stack, as the collector used it. Null without `dwarf` |
| `coverage.stacks.samples` | CPU samples written |
| `coverage.stacks.page_fault_samples` | Page-fault samples written. Null without page faults |
| `coverage.stacks.off_cpu_intervals` | Off-CPU intervals written. Null without `context_switches` |
| `coverage.stacks.throttle_events` | Times the kernel throttled sampling. Null where the collector does not see it, as for `ebpf`, whose events have no buffer for the kernel to say so in, and for `mach`, which no kernel throttles: its known biases say how many of its polls came late |
| `coverage.stacks.max_stack_depth` | Stacks deeper than this were cut |
| `coverage.stacks.stacks_at_stack_limit` | Stacks that reached that depth. This and the next two count every stack: one per CPU or page-fault sample, one per switch out and one per wakeup, and for `mach`, one per walk, which a poll's samples and time off CPU share |
| `coverage.stacks.stacks_cut_at_stack_copy` | Stacks that went on past the end of their stack copy, so their outer callers are missing. A copy the kernel ended early, where it could read no further, does not count. Null without `dwarf` |
| `coverage.stacks.interpreters` | For each runtime and version whose interpreter frames the collector read, over the samples, of CPU time and page faults, of the processes that ran it: `runtime`, `version`, `processes`, `samples`, `before_found` (samples taken before uhr found the runtime, without its frames), `no_thread` (of threads it keeps no state for), `unsearched` (of threads whose state was past the 256 the collector searches), `failed` (whose frames could not be read), `cut` (whose frames went on past the 127 uhr reads), `frames`, `unread_frames` (whose code could not be read) and `unmatched`. For a runtime that keeps its frames in its memory, each call native code made into the interpreter ran a group of its frames, which goes just above that call's frames of the eval loop. An interpreter that keeps where each call starts on the native stack has each group go by where that is. For one that does not, groups are matched to the eval loop's frames in the stack, and `unmatched` counts the samples whose native stack lost some of those, so where a group went is a guess. For one that keeps them on the native stack, each takes the place of the native frame that ran it, and `unmatched` is 0. Empty for a collector that reads none |
| `coverage.stacks.stacks_not_unwound` | Stacks of 32-bit code, which `dwarf` unwinding cannot walk. They keep only the instruction they were taken at. Null without `dwarf` |
| `coverage.overhead_ns` | Profiler overhead. Null until it is measured. For `ebpf`, the target's CPU time in uhr's programs, from its samples, which leaves out the sampling program itself, as no sample lands in it. Null without kernel stacks, or their names, to find them by. For `procfs`, uhr's own CPU time reading `/proc`. For `mach`, the CPU time of uhr's thread that polls, but for what it spent reading memory, which is `task_info`'s |
| `coverage.known_biases` | Biases of this collector, in words |

## Tables

`threads`, one row per thread lifetime. The kernel reuses ids, so `pid` and
`tid` can repeat; `start_ns` tells the rows apart.

| Column | Type | Meaning |
|---|---|---|
| `pid`, `tid` | uint32 | |
| `parent_pid`, `parent_tid` | uint32, nullable | The thread that created it. Null if it started before the recording |
| `start_ns` | uint64, nullable | Null if the thread started before the recording |
| `end_ns` | uint64, nullable | Null if the thread outlived the recording, or its exit was not seen |
| `main` | bool | Whether it is the thread its process started with: on Linux, the one with the pid as its tid. A recording from before the column has it so |

On macOS, `tid` is the kernel's id for the thread, unique since boot, which
the main thread's is too, and `parent_tid` is null: uhr sees which process
started a thread, not which of its threads. An exec gives a process new
threads, whose rows start at its first poll after. A thread uhr first sees
after its process's first poll, which polls find within one period of its
start, starts at that poll. Its main thread is the first the kernel lists
then, as it lists them oldest first.

`thread_names`:

| Column | Type | Meaning |
|---|---|---|
| `pid`, `tid` | uint32 | |
| `time_ns` | uint64, nullable | When the name was set. Null if before the recording |
| `name` | string | |

On macOS a thread that gave itself no name has its process's, as on Linux:
the name of the program it runs, up to 32 bytes. A rename shows at the next
poll.

`mappings`:

| Column | Type | Meaning |
|---|---|---|
| `mapping_id` | uint32 | |
| `pid` | uint32, nullable | Null for kernel mappings. A forked process shares its parent's mappings of files, but has its own copy of other memory its frames fall in, such as a JIT's, which each process fills in its own way |
| `start`, `end` | uint64 | Address range, end exclusive. Kernel mappings end where the next one starts: perf gives a module the start of its code and its total size, but its data can lie elsewhere |
| `file_offset` | uint64 | File offset of `start` |
| `path` | string | File path, or a name such as `[vdso]` or `//anon`. `[kernel]` for the kernel, and the module name in brackets for a kernel module, as in `[ext4]` |
| `build_id` | string, nullable | Hex. Null if the kernel could not read it |
| `time_ns` | uint64, nullable | When it was mapped. Null if before the recording |

On macOS a mapping is an executable segment of a Mach-O image, as dyld
lists the images it loaded, which also holds the images of its shared cache
that have no file of their own. `path` is the image's path as dyld has it,
and for the program the kernel's path of it, which is absolute. `build_id` is
the image's UUID, in lowercase hex. `file_offset` is the segment's offset
from the image's `__TEXT` segment, which starts it, so a frame's
`file_offset` is its address relative to the image's base. That is where the
code is in the image's file too, as `__TEXT` starts it, and the same for an
image of the shared cache, whose segments the cache moved apart. `time_ns`
is null for the images already loaded at the process's first poll, and else
the poll at which uhr found the image in dyld's list.

`frames`:

| Column | Type | Meaning |
|---|---|---|
| `frame_id` | uint32 | |
| `origin` | string | `binary`, `kernel`, `jit`, `interpreted` or `unresolved`. See [frames](model.md#frames). `jit` is code a runtime compiled in anonymous memory, which its perf map names. `interpreted` is a frame of the program's code that uhr read from its runtime, such as CPython's from its memory, or V8's from the native stack, whether the runtime interpreted that code or compiled it |
| `address` | uint64 | Address in the process, or in the kernel |
| `mapping_id` | uint32, nullable | Region containing the address. Null if none is known |
| `file_offset` | uint64, nullable | Offset in the mapped file, as the mapping's `file_offset` counts. Null without a file mapping |
| `return_address` | bool | True if the address is a return address, which points one instruction past the call |
| `code_id` | uint32, nullable | For an `interpreted` frame, its row in `interpreted_code`, and null for any other. Its `address` is where in the code it was, as the interpreter keeps it |
| `line` | uint32, nullable | For an `interpreted` frame, the source line it was at. Null if the interpreter does not say |

`stacks`:

| Column | Type | Meaning |
|---|---|---|
| `stack_id` | uint32 | |
| `frame_ids` | list of uint32 | Leaf first |

`samples`:

| Column | Type | Meaning |
|---|---|---|
| `time_ns` | uint64 | |
| `pid`, `tid` | uint32 | |
| `cpu` | uint32, nullable | Null if not recorded |
| `mode` | string | `user`, `kernel` or `unknown` (hypervisor, guest) |
| `stack_id` | uint32, nullable | Null for CPU time whose stack was not seen: on macOS, what a thread used in a mode after the last poll that found it running in that mode, before it exited or the capture ended. Never null on Linux |
| `cpu_ns` | uint64 | CPU time this sample stands for |

On macOS a sample stands for the CPU time a thread used in one mode since
its last sample of that mode, which the kernel counts to the microsecond,
and has the stack the thread had at a poll that found it running in that
mode, where it is timed: in a syscall or a page fault for kernel time, and
in its own code for user time. A poll that finds the thread waiting samples
none of its time, as it ran its code before it waited, not where it waits,
so a sample can hold time the thread used before an earlier wait, as a
CPU-clock sampler's does. The stack has no kernel frames: time in the
kernel is under the user code that entered it. `cpu` is null. A thread
first seen after its process's first poll has its CPU time until then in
the first sample of each mode after.

`page_faults`, one row per sample of the page faults a thread took. The
collector samples one fault in every period, its `page_faults.period`, and
takes the thread's stack at it.

| Column | Type | Meaning |
|---|---|---|
| `time_ns` | uint64 | |
| `pid`, `tid` | uint32 | |
| `cpu` | uint32, nullable | Null if not recorded |
| `mode` | string | What the fault came from: `user` code, or the `kernel`, as when a syscall copied to or from the process's memory |
| `stack_id` | uint32 | |
| `faults` | uint64 | The faults the sample stands for |
| `address` | uint64 | Where the fault was: the memory touched |

`off_cpu`, one row per time a thread was switched out, sorted by
`start_ns`. A thread still off CPU when the capture ends stays off until
then. One already off CPU when an attached capture starts is off from then
until it first runs, or all along if it never does. A new thread's wait for
its first run is not included, nor is a time off CPU whose switch back in
the kernel dropped, since when it ended is unknown. With the `wakeups`
signal, each time a blocked thread was woken comes with when and by what.

| Column | Type | Meaning |
|---|---|---|
| `start_ns`, `end_ns` | uint64 | When it was switched out and back in |
| `pid`, `tid` | uint32 | |
| `state` | string | `runnable` if it was preempted and waited for a CPU, `blocked` if it gave up the CPU to wait, for a lock, I/O, a timer or another thread. Once woken, a blocked thread waits for a CPU too, from `woken_ns` where that is known. `unknown` if it was off CPU already when an attached capture started, so its switch out was not seen, unless a wakeup ended it, which says it was `blocked` |
| `stack_id` | uint32, nullable | The stack it was switched out at. Null if the stack was not recorded: without kernel sampling, when the kernel dropped it, or when the switch out came before the capture |
| `woken_ns` | uint64, nullable | When a `blocked` thread was woken: from then on it waited for a CPU. Never before `start_ns`: the kernel can wake a thread on its way off the CPU before its switch out shows, so a wakeup up to 1 ms before `start_ns` counts as at `start_ns`. One further back is taken for one the thread ran on from, and within 1 ms a thread that did run on and slept, with its own wakeup dropped, gets that wakeup instead. Null without its wakeup: without the `wakeups` signal, where uhr's eBPF programs dropped it, in the few milliseconds at each end of the capture when perf ran but they did not, or for a thread still asleep at the end |
| `woken_by` | string, nullable | `thread` if a thread woke it, as by releasing a lock it waited for or writing to a pipe it read, or `interrupt` if an interrupt or softirq did, as a timer's at the end of a sleep or a timeout, or a device's. A packet is delivered in a softirq, so one over loopback is `interrupt` too, though its sender's send ran it. Null without `woken_ns` |
| `waker_pid`, `waker_tid` | uint32, nullable | The thread that woke it, the target's or another process's. Null unless `woken_by` is `thread` |
| `waker_name` | string, nullable | That thread's name then |
| `waker_stack_id` | uint32, nullable | Where it was woken: the kernel's frames, leaf first from `try_to_wake_up`, then the waking thread's user frames if it is one of the target's. An interrupt's end at the kernel's entry for it, and a softirq's at the function that runs softirqs, as the code they ran on top of had no certain part in it. Null if not recorded |

On macOS the times off CPU come from polls, not switches. A thread that did
not run between two polls was off CPU all that time: `blocked`, with the
stack it had, if it waited for something other than a CPU at the later
poll, `runnable` if it could run, and `unknown` if it was stopped. One that
ran was off CPU for the rest of the time, which goes to the wait it was in
at the earlier poll, if it was in one, and else is a row in an `unknown`
state without a stack. A wait that goes on across polls is one row. So a row
starts and ends at polls, or where its thread's CPU time ends, and can hold
several waits shorter than a period between polls.

`kernel_symbols`, sorted by `start`, with ranges that don't overlap. The
kernel moves to a random address on every boot, and modules come and go, so
`/proc/kallsyms` is read right after recording and the functions kernel
frames fall in are kept. A module can list stale names at addresses another
module now holds, so a frame in a mapping takes its function from the
mapping's module only. A frame outside every mapping, such as in a BPF
program, takes it from the modules without a mapping. Of a module's names at
one address, the one perf shows is kept, and the markers that ARM and RISC-V
put between code and data are skipped, as the kernel's own lookups skip
them.

| Column | Type | Meaning |
|---|---|---|
| `start`, `end` | uint64 | Address range, end exclusive. A function ends where the next one of its module starts, or where its mapping ends. Outside every mapping, it ends where the next such function or the next mapping starts |
| `name` | string | |
| `module` | string, nullable | The module, as in `ext4`, or `bpf` for a BPF program. Null for the kernel itself |

`jit_symbols`, sorted by `pid` and `start`, with ranges that don't overlap
in a process. A runtime that compiles code as it runs, such as Python 3.12
and later or Node, can name it in a perf map, `/tmp/perf-<pid>.map`, which
uhr reads right after recording and keeps the code frames fall in from. A
map written before its process started belongs to an earlier process with
the pid, and is left out. Where code took the place of older code, the
newer name holds, so samples of the older code there get the newer name.

| Column | Type | Meaning |
|---|---|---|
| `pid` | uint32 | The process the code ran in |
| `start`, `end` | uint64 | Address range, end exclusive |
| `name` | string | As the runtime wrote it, as in `py::inner:/app/spin.py` or `JS:*parse /app/x.js:42:7` |

`interpreted_code`, one row per piece of code interpreted frames ran in a
process, such as a Python function's code object or a JavaScript function's
`SharedFunctionInfo`. uhr reads it from the process's memory while
recording, the only time it can. A process can free code and put other code
at its address later. uhr tells the two apart for CPython, V8 and
JavaScriptCore, see [runtimes](collection.md#runtimes), and each has a row
of its own, with the same `address`. For the other runtimes the later code
keeps the name of the first.

| Column | Type | Meaning |
|---|---|---|
| `code_id` | uint32 | |
| `pid` | uint32 | The process that ran it |
| `runtime` | string | As in `python` |
| `address` | uint64 | Where the process kept it |
| `name` | string, nullable | The function's name, as in `Pool.acquire`, empty for an anonymous one. Null if the code could not be read, as when the process freed it before uhr read it |
| `file` | string, nullable | Its source file. In this and `name`, `\` is written `\\`, and what the runtime keeps that is no character, as CPython keeps the bytes of a file name that are not UTF-8, as `\u` and four hex digits. A runtime that keeps bytes has each byte that is not UTF-8 written as CPython keeps it, from `\udc80` to `\udcff` |
| `first_line` | uint32, nullable | The line it starts at |
| `first_column` | uint32, nullable | The column it starts at, from 1, where the runtime says |

`syscall_calls`, one row per thread, name it had, syscall and interval of
time, from uhr's eBPF programs. They count the target's processes and
those they start, from the first syscall after the target's exec, and
when attached from the attach on, by when each call returned, in
intervals of the eBPF collector's `call_interval_ns` on the recording's
clock, which start at its multiples.

| Column | Type | Meaning |
|---|---|---|
| `pid`, `tid` | uint32 | |
| `thread_name` | string, nullable | The thread's name when the calls returned. Null in a recording from before uhr kept it, for a name the programs had no room for, and in every row if they missed a rename of a thread by another, without the kernel's BTF |
| `number` | uint32 | In the syscall table of the recording's `platform.arch` |
| `name` | string, nullable | Null for a number the table has no name for |
| `interval_start_ns` | uint64, nullable | When the interval starts that the calls returned in. Null in a recording from before uhr counted by interval, whose rows are of the whole capture |
| `calls` | uint64 | Calls that returned in the interval |
| `time_ns` | uint64 | Their time from entry to exit, on CPU or not |
| `latency` | list of uint64 | Those calls by time: entry `i` counts the ones of at least 2^i ns and less than 2^(i+1), and the last also every longer one. Sums to `calls` |
| `unfinished_ns` | uint64, nullable | The time so far of a call the thread was still in when the capture ended, in the row of the last interval. Null if it was in none |

`memory`, one row per reading of a process, sorted by `time_ns`, from
uhr reading `/proc/<pid>/status`. Each of the target's processes is read
at every interval, from when the capture starts or the process does, until
the capture ends or the process does. The counts are the kernel's, which
it keeps per CPU, or per thread before Linux 6.2, and adds up lazily, so
they are approximate. A process gets a row per reading while it has memory
of its own, which a zombie does not. One whose main thread has ended is read
through a thread that still runs.

| Column | Type | Meaning |
|---|---|---|
| `time_ns` | uint64 | When it was read |
| `pid` | uint32 | |
| `rss_anon_bytes` | uint64 | Resident memory of the process's own, such as its heap and stacks |
| `rss_file_bytes` | uint64 | Resident pages of files it mapped, such as its code |
| `rss_shmem_bytes` | uint64 | Resident shared memory. The three add up to its resident memory, which counts pages shared with other processes in each of them |
| `swap_bytes` | uint64 | Its own memory the kernel moved out to swap |
| `peak_rss_bytes` | uint64 | The most it had resident since it started, or last exec'd, as the kernel tracks it: between readings too |
| `footprint_bytes` | uint64, nullable | What macOS counts against the process, as Activity Monitor shows it and the system reclaims memory by: its own memory that is not a clean page of a file, resident or compressed. Null on Linux, which does not count it, and in a recording from before the column |

On macOS uhr reads each process's counts with `task_info` every 100 ms,
from its first poll until the capture ends or the process does.
`rss_anon_bytes` is what the kernel calls the process's internal memory,
`rss_file_bytes` its external memory, pages of files, and the two add up to
the resident memory `ps` shows. `rss_shmem_bytes` is 0: macOS counts shared
memory in the other two. `swap_bytes` is its memory the kernel compressed,
which macOS keeps in RAM, in less room, until it moves it out to disk, and
`peak_rss_bytes` the most it had resident.

`regions`, one row per region of memory a process mapped, from perf's
records of mapping memory, which it writes when page faults are sampled.
A process's regions don't overlap at any one time. A region is mapped from
`time_ns` until a region mapped over it, or its process's exec, ends it at
`unmapped_ns`. The kernel reports no unmapping, so a region unmapped with
nothing mapped in its place stays mapped here. A region mapped over part of
another ends that part, and the rest stays mapped as rows of their own, with
the same `time_ns`.

A region that grows in place, keeping its permissions, file and offset, is
one row, as far as it reached: up, as a heap or a thread's malloc arena
grows, or down, as the main thread's stack does. It grows only where no
region was mapped, or over memory reserved that can't be touched (`---p`),
as an arena grows over. The kernel reports a heap's first `brk` without its
name, so the heap is `heap` once it grows again, and `anonymous` if it never
does. A forked process starts with copies of its parent's regions, mapped as
it forked. The kernel reports no region moved or grown with `mremap`, as
`realloc` does with large blocks.

The kernel's reports don't name the memory a process named, so at each
reading of `region_memory` the regions in what the process had named then
take its names. A process names memory right after mapping it, so a region
has its name from when it was mapped. One whose name the process changed or
took away ends at the reading, and a region with the new name, or none,
starts there. A region keeps its name as it grows if the last reading had
it. A region gone before the next reading, as when its process ended first,
has no name.

| Column | Type | Meaning |
|---|---|---|
| `pid` | uint32 | |
| `start`, `end` | uint64 | Address range, end exclusive |
| `permissions` | string | As `/proc/<pid>/maps` lists them, as in `r-xp`: whether it can be read, written and run, and `p` for private or `s` for shared |
| `file_offset` | uint64 | Offset in the file of `start` |
| `path` | string, nullable | The file mapped, or the kernel's name for the region, as `[heap]` or `[vdso]`, or the name its process gave it, as in `region_memory`. Null for memory that maps no file and has no name |
| `kind` | string | `heap` (grown with `brk`, where malloc starts), `stack` (the main thread's: other threads' are `anonymous`), `anonymous` (the process's own memory that maps no file, as what malloc maps for large or per-thread allocations, or a runtime's garbage-collected heap), `anonymous_code` (anonymous memory that can run code, as what a JIT compiles into), `shared` (memory shared with other processes, as shared memory and files in memory), `code` (a file's code), `file` (the rest of a file mapped), `kernel` (what the kernel maps into every process, as `[vdso]`) |
| `time_ns` | uint64, nullable | When it was mapped. Null if before the recording |
| `unmapped_ns` | uint64, nullable | When a region mapped over it, its process's changing or taking away its name, or its process's exec, ended it. 0 if before the recording. Null if it was still mapped at the end, as far as the kernel's reports tell |

A page fault was in the region of its process that held its address when it
faulted, if one did: mapped at or before then, and not yet unmapped. In none
if the region was moved or grown with `mremap`, or perf lost its record.

`region_memory`, one row per reading of a process, kind of region and name
with memory resident or in swap, sorted by `time_ns`, from uhr reading
`/proc/<pid>/smaps`. It walks the process's page tables, so after a read
that took a while uhr waits a hundred times as long, and at least as long
as between readings of `memory`: a large process's is read less often.

| Column | Type | Meaning |
|---|---|---|
| `time_ns` | uint64 | When it was read |
| `pid` | uint32 | |
| `kind` | string | As in `regions` |
| `name` | string, nullable | The name the process gave the memory, as `[anon:name]` in its `maps`, without a number that ends it, as the id of the thread whose stack glibc names. Null for memory it gave none |
| `rss_bytes` | uint64 | Resident in the process's regions of that kind and name |
| `swap_bytes` | uint64 | In swap, of those regions |

## Symbols

Written by `uhr symbolize`, which `uhr record` runs unless told not to. Names
are matched to files by build-id, and come from the binary or from a separate
debug file found by build-id or debug link. Kernel frames are named from
`kernel_symbols`, JIT frames from `jit_symbols`, and frames of the system's
own code from `system_symbols`, which the recording saved.

On macOS a build-id is a Mach-O UUID. A universal file holds code for
several architectures, and the slice with the recorded UUID is the one that
ran. Debug info comes from the binary's dSYM beside it,
`<binary>.dSYM/Contents/Resources/DWARF/<name>`, or without one from the
object files the binary was linked from, which it names, as builds keep them
by default. Those give lines, but not where functions are declared. An image
of the dyld shared cache, which has no file of its own, is read from the
cache on this machine, which has names only for the functions an image
exports: the others get placeholders. Functions in a section of code other
than `__text`, as JavaScriptCore keeps its interpreter in `__jsc_int`, are
named from the symbol table of the dSYM or the binary, which samply-symbols does not
read there. Mach-O names start with an underscore that C does not write,
which names leave out.

Each file is copied to a private temporary snapshot before reading its identity
or symbols. Subsequent reads use that snapshot while debug-file lookup retains
the original path. Snapshots are released after resolving each binary. This
uses temporary disk space and copy I/O proportional to that binary and its debug
files, without requiring their entire contents to stay in RAM. An in-place
write detected during copying fails resolution for that file. The dyld
shared cache, gigabytes on the sealed system volume that only an update
changes, is mapped as it is.

Function queries group by build-id, or by module path for a file without one,
and relative function start. So distinct functions sharing a name stay
separate, while remappings of a function and copies of its binary at other
paths combine. JSON rows expose `build_id` and `function_address`; the
readable output includes the address beside the name. Kernel code outside
every mapping has no start to count from. A BPF program groups by the tag
and name in its kernel symbol, `bpf_prog_<tag>_<name>`, and has the id
`bpf+<tag>_<name>`: the tag hashes its instructions, so loading the program
again keeps the id. Other such code, like BPF trampolines, groups by its
kernel symbol and has no id.

Code a runtime compiled or interpreted moves from run to run, so it groups
by what the runtime called it. One of the program's functions, from a name
uhr can read, groups by its runtime, file, name and the line and column it
starts at, where known, across processes, whether a perf map named it or
uhr read it from the interpreter. Where it starts tells apart functions of
one name in a file, as two classes' methods can be. Python's perf maps don't
say, so a Python function groups by its name alone, which its qualified
name keeps apart. Its id is `jit+<runtime>:<name>@<start>:<file>`, as in
`jit+node:parse@42%3A3:/app/x.js`, without `@<start>` where it is not
known, as in `jit+python:inner:/app/spin.py`. The start is `<line>` or
`<line>:<column>`. The name and start have `%`, `:` and `@` escaped as
`%25`, `%3A` and `%40`, so no two functions share an id. An anonymous one
has no name, as in `jit+node:@12%3A7:/app/x.js`. Its module is its runtime
in brackets, as in `[python]` or `[node]`, and its
file is the source file. Other code, such as V8's builtins, groups by its
name in the map, with the id `jit+<runtime>+<name>`, as in
`jit+node+Builtin:ArrayPrototypePush`, or `jit:<name>` for a runtime uhr
does not know. Interpreted code uhr could not read groups into one function
per runtime, with no name or id. V8 inlines functions into
the code it optimizes, and its map cannot say so, so their time counts for
the function they were inlined into.

Queries expand each frame's inlined calls from `inline_frames`, so time in
inlined code counts for the inlined function. An inlined function has no
address: it groups by build-id (or path), name and declaration (file and
line), across every function it was inlined into. The declaration stays the
same where the code itself reports other files, as code from macros or
`#line` directives does. A copy of it that was called rather than
inlined is a separate function. Code without debug info cannot be expanded,
and results list the files that have none.

Grouped by line, a row is a function and a line from `inline_frames`. Self
time goes to the innermost line, and total time to every line on the stack,
which for a caller is the line of the call. Code without line info keeps its
time in a row with no line.

Grouped by file, a row is a source file path within a module (by build-id, or
by module path without one), so a header inlined into two binaries keeps a row
per binary. Paths resolve `.` and `..` segments lexically so headers included
by different relative paths combine. Where a function has no declared file (as
in a Mach-O binary without a dSYM), the frame's line-info file is used instead.
Interpreted and JIT frames of the same file in one runtime merge into one
row, with `origin` null. Code without a source file falls back to its module,
with `file` null and `origin` set.

`system_symbols`, sorted by `path`, `build_id` and `start`, with ranges that
don't overlap in an image. The system's own code changes only with an update
of the system, which replaces it, so uhr reads the functions frames fall in
right after recording, the only time it surely can, for images an update
replaces: on macOS those of the dyld shared cache, which have no file of
their own, and those System Integrity Protection protects, as `dyld`.
Resolving symbols names their frames from these, on any machine.

| Column | Type | Meaning |
|---|---|---|
| `path`, `build_id` | string, nullable `build_id` | The image, as its mappings have it |
| `start`, `end` | uint64 | The function's range, end exclusive, as frames' `file_offset` counts. On macOS that is from the start of the image's `__TEXT`, so `start` is also where the function starts relative to the image's base. A range is the function's, where the image says where it ends, and else reaches as far as the frames in it |
| `name` | string, nullable | Null for a function the image has no name for, as the shared cache has none for functions its images do not export |

`symbols`:

| Column | Type | Meaning |
|---|---|---|
| `frame_id` | uint32 | One row per frame |
| `function_address` | uint32, nullable | Function start relative to the binary's image base, including functions with placeholder labels. For kernel code, relative to the start of the kernel's or the module's mapping. Null when no function boundary was resolved |
| `function` | string, nullable | Null if no name was found. The frame's source says why |
| `placeholder` | string, nullable | A label samply-symbols made up from the address when the code has no symbol, such as `fun_1200` in a stripped binary. It tells functions apart, but is not a name. Null when `function` is set |

Real names are identified from DWARF or the symbol tables of the binary and
verified debug artifacts, including MiniDebugInfo. A genuine name that resembles
a placeholder still counts as named; rejected debug candidates supply no names.

`symbol_sources`, one row per file. A frame's source is the row whose `path`
and `build_id` match the frame's mapping. Kernel frames share one row with
path `[kernel]`, JIT frames one with path `[jit]`, and interpreted frames
one per runtime, as in `[python]`.

| Column | Type | Meaning |
|---|---|---|
| `path` | string | |
| `build_id` | string, nullable | As recorded. Null if the kernel could not read it |
| `status` | string | See below |
| `detail` | string, nullable | For example how many frames got a name, or the error |

| Status | Meaning |
|---|---|
| `resolved` | The file's build-id matches the recording, or the names came from `system_symbols`, or from the dyld shared cache's image with the recorded UUID |
| `unverified` | Resolved, but there was no recorded build-id to check |
| `missing_file` | The file is gone, and no shared cache here has the image |
| `build_id_mismatch` | The file changed since recording, or the shared cache did, with an update of the system. No names are taken from it |
| `unsupported` | `[vdso]` and other code that is not read from a file |
| `failed` | Reading the file failed |
| `unavailable` | The names could not be read while recording, the only time they could be. The kernel's, when the manifest's `kernel_symbols` is unavailable |

`inline_frames`, one row per frame and function at the frame's address, from
debug info. A frame inside inlined code has a row for each inlined call and
one for the function the machine code belongs to; a frame without debug info
has none. uhr reads it from the DWARF with addr2line, and demangles names by
their source language, so ELF names keep their leading underscores. A
Mach-O binary without a dSYM has its DWARF in the object files it was linked
from, which samply-symbols reads instead: its rows have no `decl_file` or
`decl_line`. Symbols resolved before this table existed have to be resolved
again.

| Column | Type | Meaning |
|---|---|---|
| `frame_id` | uint32 | Rows of a frame are together |
| `depth` | uint32 | 0 for the innermost inlined call, counting up to the function the machine code belongs to |
| `function` | string, nullable | Null if the debug info has no name |
| `file` | string, nullable | Source file, as written in the debug info. Null if unknown |
| `line` | uint32, nullable | Line in `file`. For a caller's frame, the line of the call. Null if unknown |
| `decl_file` | string, nullable | Source file the function is declared in. Null if the debug info does not say |
| `decl_line` | uint32, nullable | Line of the declaration in `decl_file`. Null if unknown |
