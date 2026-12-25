# Collection

How observations get into the [model](model.md). This doc lists what
collectors must do and the candidate tools for each signal. What uhr records
today is in the [README](../README.md#status), and the runtimes whose frames it
reads, with their limits, in [runtimes](#runtimes). What comes next is not
decided.

## Collector contract

A collector is an adapter around an existing profiler or OS facility. Each
collector must:

- declare the signals it can capture per platform, and what it needs
  (permissions, build flags, runtime flags)
- report what it actually captured, not what it was asked for
- write observations in the model's shapes and dimensions, on the shared clock
- keep unresolved addresses and the mappings needed to resolve them later
- report its own overhead and losses (dropped events, truncated stacks)
- clean up everything it started (processes, probes, temp files) and report
  when cleanup failed

## Collector interface

Collectors sit behind one interface in the core, so adding one touches no
analysis tool. Each platform's collectors live in a crate of their own, such
as `uhr-linux`, so the core builds everywhere. A collector:

- checks a target on this host: which signals it can capture, what blocks
  the rest, and how to fix that. `doctor` shows this, and `record` plans with
  it
- prepares the launch: environment variables or flags the target needs, such
  as `PYTHONPERFSUPPORT=1`
- starts on a running process and, once stopped, writes one stream through a
  shared recording builder, which interns frames and stacks and keeps the
  thread table

Behind the interface, a collector can call a Rust crate in uhr's own process
or run an existing tool and convert its output. Either way it states whether
its samples have times. A stream without them, such as a tool's stack
totals, cannot be filtered by time or lined up with other streams, and its
coverage says so.

## Choosing collectors

`doctor` takes the target and lists, for each collector, what it would
capture and what it lacks. `record` uses a default for the target, or the
collectors or signals the caller names. Selection is deterministic, and the
recording states which collectors ran and why. A named collector that cannot
run is an error with the fix. Nothing silently falls back to a weaker
collector.

For now a recording has at most one stack sampler per process: two samplers
on one process distort each other, and py-spy, for one, pauses its target to
read it. The model does not depend on this. Observations name their stream,
frames, stacks and threads are shared across streams, and queries pick data
by signal, so merging stacks from several samplers can come later without a
format change.

## Signals

Signals are opt-in per recording. A cheap default set runs unless the caller
asks otherwise. Deeper signals are added when the question needs them.

| Signal | Answers | Linux candidates | macOS candidates | Windows candidates |
|---|---|---|---|---|
| Per-thread CPU time, user and kernel | time level 0, cheap | `/proc/<pid>/task/<tid>/stat` | thread info APIs | `GetThreadTimes` |
| Resident memory by category | memory level 0 | `status`, `smaps_rollup`, `smaps` | `task_info`, `vmmap` | working set APIs |
| On-CPU stack sampling, user and kernel | time levels 2-5 | perf, eBPF | uhr's own sampler, user stacks only; samply, xctrace Time Profiler | ETW, samply |
| Off-CPU and thread state | time level 0, locks, I/O | perf context switches, eBPF on scheduler tracepoints and wakeups | uhr's own sampler, by thread state at each poll; xctrace System Trace | ETW context switches |
| Syscalls | time level 1 | eBPF on `raw_syscalls` tracepoints, `perf trace` | xctrace System Trace | ETW syscall events |
| Mixed native and runtime stacks | time levels 2-4 for runtimes | uhr's eBPF collector, perf with runtime perf maps, py-spy `--native` | runtime profilers (limited) | runtime profilers |
| Runtime CPU profiles | time levels 2-4 | async-profiler, V8 `--cpu-prof`, Go pprof, rbspy, dotnet-trace | same | same |
| Page faults with stacks | memory level 2: where memory is first touched | perf `page-faults`, eBPF at the page-fault event | xctrace | ETW page fault events |
| Allocations | memory level 2 | heaptrack-style `LD_PRELOAD`, memray, async-profiler alloc, V8 sampling heap profiler, Go heap profile | xctrace Allocations, runtime profilers | ETW heap events, runtime profilers |
| Heap snapshots | memory level 3 | V8 heap snapshot, hprof, gcdump | same | same |
| Hardware counters | time level 5 | perf_event | xctrace CPU Counters | ETW PMC sampling |
| GPU | later | Nsight Systems, rocprof | xctrace Metal System Trace | Nsight Systems |
| Browser | later | Chrome DevTools Protocol tracing | same | same |
| Production data, read-only | later | Pyroscope, Parca, pprof endpoints | same | same |

Platform depth will differ:
- Linux gets full depth through perf_event and eBPF.
- Windows ETW covers context switches, syscalls and kernel stacks.
- macOS is the most restricted (SIP limits DTrace), so uhr samples it with a
  sampler of its own through the task and thread APIs, which see no kernel
  stacks, and xctrace is the candidate for what they don't see.

The coverage matrix must state this per signal instead of promising parity.

### On-CPU sampling on Linux

The first collector runs the `perf` CLI and reads its perf.data file with
`linux-perf-data`, which keeps raw addresses and mappings for resolving
symbols later. Calling `perf_event_open` directly is the alternative. The CLI
keeps the first collector small, at a cost: perf must be installed, and on
Debian and Ubuntu its package must match the running kernel.

- `cpu-clock` at 999 Hz. Its sample period is in nanoseconds, so a sample's
  weight is CPU time.
- Page faults, unless `uhr record --no-page-faults`: the `page-faults` event
  takes the stack and the address of one fault in every period, which the
  sample stands for. The address needs `--data`, which has perf write a
  0 address with each CPU sample too.
- With `--data`, perf also records each region of memory the target maps,
  not only code, with when it did, as it does whichever sampler samples
  the faults. The kernel reports a heap or a thread's arena growing too,
  and a stack each time it grows by a page, but not a region's unmapping,
  nor one moved or grown with `mremap`. uhr keeps a region that grows in
  place as one row. Attached, perf lists the regions there already. From
  these uhr keeps each process's regions as they were at each moment, a
  region mapped over another ending it, so a fault was in the region that
  held its address then. A process's `maps` read at intervals would miss
  what it maps between two readings, which is most of a short program's
  growth: a Python program that grew its heap in its last 100 ms had 97% of
  its faults in no region. The reports carry no name a process gave its
  memory, so uhr names its regions from the readings of its `smaps` below,
  and a region gone by the next reading, as at its process's exit, has
  none: a PHP program that grew to 450 MiB, read twice, had 7% of its
  faults in its own memory unnamed, and 92% in memory named
  `[anon:zend_alloc]`.
  A fault is where a thread first touched memory, so they show the code that
  made the process grow, not what holds its memory: one fault can map many
  pages, as a huge page or a file's pages around the one touched, and
  freeing memory is not seen. The period is fixed, as faults come in bursts
  that throw off the kernel's frequency mode, which raises the period by
  part of the gap at each sample: a Python program's 43,000 faults got 14
  samples. With frame pointers it is 64 faults, where counting every fault
  costs more than the samples. A copy of the stack costs most of a sample,
  so with `--unwind dwarf` the period is the copy's size over 128 bytes, at
  least 64: 256 for 32 KB, so the copies come to at most 128 bytes a fault.
  A program that did nothing but touch 2 GiB, a page at a time, took
  524,288 faults, and uhr took 8,193 samples with frame pointers, or 2,048
  with copies, 64 MB of them. The program ran up to 7% longer than without
  them, under perf or uhr's eBPF programs.
- Off CPU, unless `uhr record --no-off-cpu`: the `context-switches` event
  with a period of 1 takes the stack of each thread going off CPU, and
  `--switch-events` records when it went and came back, and whether it was
  preempted, which tells runnable from blocked. Neither needs root: the
  switch records come wherever perf can record, and the stacks need kernel
  sampling, so a `perf_event_paranoid` of 2 or more leaves them out.
  Where uhr's eBPF programs sample, they add when each blocked thread was
  woken and what woke it, see [below](#ebpf-on-linux).
- The cost of context switches grows with how often the target switches. A
  pipe ping-pong between two threads, 125,000 switches a second, ran 1.6
  times as long under CPU sampling alone and 2.2 times with context
  switches, and perf wrote about 260 bytes per switch. With `--unwind
  dwarf` each switch also copies the user stack, and bursts of switches can
  overflow perf's buffer: the switch is kept, but its stack is lost and
  counted among the lost events.
- `--clockid=CLOCK_MONOTONIC` puts samples on the shared clock.
- uhr reads CLOCK_REALTIME between two readings of CLOCK_MONOTONIC, the
  closest of five tries, as the capture starts and as it stops, so the
  recording's times can be told as times of day. NTP slews both clocks
  alike, so they keep their offset unless the system clock is set, by hand,
  by a step of NTP or at a leap second, which the second reading shows.
  uhr reads the clocks in its own time namespace, which perf's timestamps
  don't follow, so in a container with one of its own, times of day are off
  by its offset.
- `--buildid-mmap` has the kernel record each mapping's build-id, so symbols
  are matched to the exact file that ran.
- Frame-pointer call graphs by default. With `--unwind dwarf`, perf copies
  each sample's user stack (32 KB unless `--stack-size` says otherwise) and
  compresses it with zstd. Right after recording, while the binaries are at
  hand, uhr unwinds the copies with `framehop` from the files' unwind tables,
  and keeps only the frames. perf's dwarf mode leaves the frame-pointer chain
  out, so stacks deeper than the copy lose their outer callers; coverage
  counts them. Rules come from `.eh_frame`, and from `.debug_frame` for code
  only it describes. perf marks the registers of each sample as 32- or
  64-bit; samples of 32-bit code are not unwound, and coverage counts them.
  The recording states which unwinding it used. Frame pointers stay the
  default: with every core of a 32-core host busy, perf's writer fell behind
  compressing the stack copies and dropped 0.3% of events, where
  frame-pointer recording dropped none.
- uhr starts the target held before it runs any of its own code and
  attaches perf with `--pid`, sampling off (`--delay=-1`). Once perf says
  over its control pipe (`--control`, perf 5.10 or later) that it samples,
  uhr lets the target run, so the recording starts at its first instruction.
  Until then perf follows the target with a dummy event, and the held
  process still runs uhr's code, which the recording leaves out.
- When it launches a target, uhr sets the variables that make runtimes name
  the code they compile in perf maps, unless `uhr record
  --no-runtime-support`: `PYTHONPERFSUPPORT=1` for Python 3.12 and later,
  and `--perf-basic-prof --interpreted-frames-native-stack` in
  `NODE_OPTIONS` for Node. Every process the target starts inherits them,
  and programs that don't read them ignore them. A variable the user set is
  left alone, except that each of Node's flags is added to the options
  already there, unless they hold it or turn it off. It makes those
  runtimes a little slower. uhr reads the maps right after recording, if
  they belong to root, to the user the target started as, or to one the
  process ran as when its map appeared or still runs as. A process can
  change user first, as one `sudo -u` runs does, so uhr watches `/tmp`
  while recording. Once the recording is written, uhr removes the maps of
  the processes it launched. Node also writes V8's log,
  `isolate-0x<isolate>-<pid>-v8.log`, in its working directory, which no
  option in its environment can move. uhr removes those it finds in the
  directory the target started in, and says when a Node process left its
  log elsewhere.
- Unless `--no-runtime-support` or `--no-memory`, uhr also adds
  `glibc.mem.decorate_maps=1` to a launched target's `GLIBC_TUNABLES`,
  unless that says whether to already, so that glibc 2.39 and later name
  the memory malloc maps, threads' stacks and what its loader allocates,
  which each process's `smaps` then says. That costs a syscall each time
  malloc maps memory or a thread starts. The kernel merges no memory named
  apart with its neighbors, so a process can have more regions than it
  would, against the kernel's limit of 65530 by default.
- With `--pid`, uhr attaches perf the same way to a running process, and
  follows the threads and processes it starts. It never signals the
  process: the capture ends at an interrupt, at the end of `--duration`, or
  when the process and all it started exit. uhr is not its parent, so its
  exit status is unknown. A thread that was off CPU already when the capture
  started is counted off CPU from then until it first runs, in a state that
  is unknown: it may have been preempted or blocked.
- perf shares uhr's stderr. When that is a pipe or socket, uhr gives perf a
  pipe instead and copies it through, so a reader that stops early, as
  `head` does, can't kill perf with SIGPIPE. Terminals and files are passed
  straight through. The target has uhr's stderr itself, as it would without
  uhr.
- The capture ends when the target exits; processes it leaves running are
  not followed after that. A SIGINT or SIGTERM ends it too: uhr stops perf at
  once and counts the signal as the end of the capture, then waits for the
  target, so the recording has its exit status. Terminal Ctrl-C reaches the
  target itself, and uhr passes on a signal another process sent it. That
  includes one sent to uhr's whole process group, which the target then gets
  twice. A second interrupt kills the target. If perf stops first, uhr asks
  the target to stop with SIGTERM. An interrupt before the capture starts
  ends uhr without a recording, and a target to launch never runs.
- Another perf that watches the same processes, such as that of a uhr that
  uhr records, can have some of its records land in uhr's data. uhr reads
  only the records of its own perf, and logs how many others it left out.

### eBPF on Linux

The second Linux collector is uhr's own eBPF programs, written in Rust with
aya. They run at each sample in the context of the interrupted thread, so
they can walk an interpreter's frames in its memory without runtime flags,
also in processes uhr attaches to. They can also capture what perf gets only
from tracepoints, such as wakeups and syscall latency.

- On x86-64 and arm64, they sample CPU time in place of perf, at a timer on
  each CPU, 999 times a second by default (`-F`), and take the kernel and
  user stacks of the target's threads. The timer fires whichever process
  runs on the CPU, and they return at once for others. They walk user stacks
  with frame pointers, or with `--unwind dwarf` on x86-64 copy the user
  registers and stack, as perf does, for uhr to unwind. perf then records
  only the processes' mappings and threads, and the context switches. It
  samples instead with `--sampler perf`. The kernel runs no program at a
  perf event while one at a kprobe or a tracepoint runs on the same CPU, so
  the time in those, which other tools load, has no samples. uhr's own that
  run at every syscall are at raw tracepoints, which don't stop it, and the
  rest at rarer events, as a process starting or mapping code. A thread
  running a virtual machine's guest has its time in unknown mode and without
  frames, as with perf, told apart by the task flag the kernel's own
  accounting uses, which uhr finds in the kernel's BTF. The kernel drops the
  sampling event of a CPU going offline, as across a suspend, so they see
  CPUs go and come back, and uhr starts sampling each again once it is back.
- They sample page faults in place of perf too, with the period perf would
  use, at the page-fault event on each CPU, and walk the same frames,
  interpreters' too, so a fault in Python code names the Python function.
  The event counts the faults of every process on its CPU, so the target's
  count is right on average, but less sure the more others fault there.
  Samples taken before uhr finds a process's runtime, from its first
  samples, have none of its frames, and a program faults most as it starts,
  so its faults lose more of them than its CPU time does.
- They walk the frames of the interpreters uhr finds in the target's
  processes, and count the times each maps a file's code, so uhr knows when
  to look for one again, see [runtimes](#runtimes). They count at the
  return of the kernel's function behind mmap, which runs them at its calls
  only, where a tracepoint of the syscall would make every syscall of every
  process take the kernel's slower path for traced ones.
- They count and time the target's syscalls. At each syscall's entry and
  exit they add, per thread, the name it has then, syscall and interval of
  2^30 ns, about 1.07 s, that the call returns in, the call, its time and
  a log2 histogram of times in the kernel, so nothing is written per call.
  Each thread's name is read at its first call and kept as the kernel
  renames it, at the `task_rename` raw tracepoint, so the calls a thread
  made before it named itself, as threads do right after they start, count
  under the name they had. The task renamed says which thread it is, read
  with the kernel's BTF. Without it they can't follow a thread renamed by
  another, so if one was, the calls have no thread names. Each name is
  kept once, by its hash, which the thread's entry holds, so a call that
  returns as another thread renames this one counts under the old name or
  the new, not part of each. As the capture goes on, uhr takes each
  interval out of the programs' map half an interval after it ends, when
  no call adds to it any more, so the map holds two at most, with room for
  65536 threads, names and syscalls with calls in each. That costs uhr
  about 3 µs for each it takes out, as it reads the next interval's too:
  for 1500 threads that made 23 syscalls each, about 100 ms at each
  interval. Each call still runs
  them, which a program making millions of quick calls notices, and while
  they run every process's syscalls take the kernel's slower path for
  traced ones.
- With context switches, they see the kernel wake each of the target's
  threads that slept, at the scheduler's `sched_waking` raw tracepoint,
  which runs in the waker. They take when, the thread that woke it and its
  name, and its stack: the kernel's frames, and its user frames if it is
  one of the target's, walked or copied as samples' are. A thread or an
  interrupt wakes a thread: a timer's at the end of a sleep or a timeout, or
  a device's, which runs in whatever thread it interrupted. To tell them
  apart they read the kernel's preempt count, in each CPU's own area on
  x86-64, which they find from `__per_cpu_offset` in `/proc/kallsyms` and
  the count's place in the kernel's BTF, and in the task on arm64. An
  interrupt's stack ends at the kernel's entry for it, as the code it
  interrupted had no part in it, and has no user frames. The kernel also
  wakes a thread about to sleep that is still on its run queue, which then
  runs on without sleeping; they leave those out. uhr ends each blocked
  thread's time off CPU with the last wakeup since it last ran. Wakeups
  have a ring buffer of their own, as big as the samples', so a target that
  wakes its threads often can't crowd samples out; those that find it full
  are lost events. They see wakeups only where they sample, not with
  `--sampler perf`, and `--no-wakeups` leaves them out.
- They follow the processes the target starts until the last thread of
  each exits, and sample and count a launched target from its exec on.
  They start before perf, so that uhr falls back to perf where they can't
  load, but sample and count only from when perf records until uhr stops
  the capture.
- `uhr record` runs them when it may load eBPF, as root or with CAP_BPF and
  CAP_PERFMON. They know processes by their ids in the kernel's first PID
  namespace, so uhr also has to run there, not in a container's own.
  Otherwise perf samples, and the recording says why it has no syscall
  counts. `--no-syscalls` leaves the counting out, and `--skip-syscall`
  that of the syscalls it names, whose time is then in the stacks only.
- Their overhead in a recording is the target's CPU time in them, from its
  samples, and a query gives the share of its own time in them. That leaves
  out the sampling program itself, as no sample lands in the program that
  takes it, the kernel's way into them, and their cost to other processes.
  The kernel's run-time stats measure each program's time, but they make
  every traced syscall slower again, so uhr leaves them off. With them on,
  on x86-64, a sample took about half a microsecond, frame walks included,
  which at 999 a second is about 0.05% of a CPU. Counting made each call of
  16 threads calling getppid in a loop 110 ns slower, in a virtual machine
  with 32 CPUs, which is 11% of a CPU at a million syscalls a second, about
  6 ns of it for keying the counts by the thread's name and the interval.
  Nearly
  half of that is reading the kernel's clock as each call enters and
  leaves, which takes 23 ns a read with the virtual machine's kvm-clock.
  A skipped syscall's calls took 38 ns longer, as they still run the
  programs, which then return at once. Without counting, syscalls take no
  longer. A wakeup of the target's took 2.6 µs, 1.3 of it walking the
  kernel's stack and 0.8 the waker's user stack, and 3.4 µs with
  `--unwind dwarf`. Two threads handing a byte back and forth through pipes,
  two wakeups a round trip, took 15.8 µs a round trip alone, 22 µs under
  uhr without wakeups and 27.7 µs with them. Other processes' wakeups
  return at once.
- Building them needs nightly Rust with `rust-src`, and `bpf-linker`.
  Without those uhr builds without them.

### Memory on Linux

uhr reads each of the target's processes' `/proc/<pid>/status` every 100
ms, unless `uhr record --no-memory`: how much it has resident, split into
its own memory, pages of files and shared memory, how much it has in swap,
and the most it has had resident, which the kernel tracks between readings
too. These are counts the kernel keeps, so reading them walks no page
tables and needs no privileges beyond reading the files, unlike `smaps`,
which takes the process's memory lock and costs by its size.

- Reading starts when the capture does: for a launched target once it has
  exec'd, so the first reading is of its own program, not of uhr's copy
  held before. A last reading is taken when the capture ends.
- uhr knows a process by its pid and when it started, and checks the start
  after each reading, so a pid given to a later process is not taken for
  the earlier one. It holds no file open for a process, so however many
  processes the host runs, they can't use up uhr's files.
- The files are read as bytes: a process's name in them is any bytes, cut
  at 15 even within a character.
- A process whose main thread has ended, while others still run, is read
  through one of those: its own file describes the main thread, which no
  longer has memory.
- It follows the processes the target starts from then on, as perf does,
  by their parent. The kernel gives out pids in turn, and `/proc/loadavg`
  says the last, so at each reading uhr probes the pids given out since
  the one before, and lists `/proc` only when there are more than 128. The
  kernel skips pids still in use, so once they wrap around, those given out
  since can include older processes, which uhr leaves out by their start.
  A forking process gets its pid before it shows in `/proc`, so a pid
  without a process is probed again at the next reading, and a listing is
  taken again too. Probing costs by the processes and threads the host
  starts, listing by those it runs, and reading the children of each of
  the target's threads by its threads. On a 2,000-thread process, on a
  host running 415 processes, reading the children took 6% of a CPU,
  listing 0.8% and probing 0.1%.
- A process that ends between readings, or whose parent ends before uhr
  finds it, is left out, and so is one whose fork takes longer than a
  reading to show it in `/proc`. Whether a new process uhr can't read is
  the target's is unknown, and the recording counts those.
- How much of each kind of region, as the heap, anonymous memory, files and
  code, each process has resident comes from its `/proc/<pid>/smaps`, which
  walks its page tables and so costs by its size. After a read that took a
  while, uhr waits a hundred times as long, and at least 100 ms, so it
  spends at most about 1% of a CPU on each process: one with 4 GiB
  resident took 58 ms to read, and was read again 5.8 s later. Only root
  can read the `smaps` of a process that can't be dumped, as one running a
  setuid program. Once reading a process's `smaps` fails other than by the
  process ending, uhr stops reading it, and the recording counts those
  processes.
- `smaps` also says how much each process has resident under each name it
  gave its memory, since Linux 5.17, as PHP names its heap
  `[anon:zend_alloc]`, and glibc, which uhr has do so at launch, what malloc
  maps `[anon: glibc: malloc]`. A number that ends a name, as the id of the
  thread whose stack glibc names, is dropped, so that memory used alike has
  one name.
- The stream's overhead is uhr's own CPU time reading `/proc`, which the
  kernel spends on the target's counts but not in the target.

### uhr's sampler on macOS

On macOS uhr samples with a sampler of its own, in uhr's process, through
the task port of each of the target's processes. It polls every thread of
them 999 times a second by default (`-F`), at fixed deadlines.

- At each poll it reads each thread's CPU time, in user and in kernel mode,
  and its run state, with one `thread_info` through the port uhr holds for
  it. It lists the task's threads again only when the kernel counts other
  threads than uhr follows, which `proc_pidinfo` says, or one could not be
  polled, as one that exited, so it finds a new thread at the first poll
  after the thread starts.
- A thread's CPU time is sampled at a poll that finds it running, with the
  stack it has then, as a CPU-clock sampler samples a thread only while it
  runs: a sample has the time the thread used in its mode since its last
  one. A thread that waits at a poll ran its code before it waited, not
  where it waits, so its time waits for the next poll that finds it
  running. Each mode's time waits for a poll that finds the thread running
  in that mode, kernel time for one in a syscall or a page fault, neither
  of which runs user code. One in a syscall is held at an instruction that
  follows an `svc` on arm64 and a `syscall` on x86-64. The kernel handles a
  page fault before it lets the thread stop, at the instruction that
  faulted, and the exception state it saved of the thread says so: on
  arm64 an abort with the address that faulted, which it clears for an
  interrupt, and on x86-64 the trap number of a page fault, which is from
  XNU's source and not checked on an Intel Mac. Polls come at fixed times,
  so the stacks of those that find a thread running in a mode are a fair
  sample of where its time in that mode goes. Totals are what the kernel
  counts, to the microsecond. What a thread used in a mode after the last
  poll that found it running in that mode, before it exited or the capture
  ended, is sampled without a stack: in a Bun program, 0.6% of its CPU
  time, next to none of it on its main thread. Putting the time since the
  last poll on the stack the poll found instead gave the event loop of the
  same program, which ran short bursts between waits, a third of its user
  time in `kevent64`, its wait, and taking kernel time only at polls in a
  syscall put a program's page faults in the syscall it was next found in,
  as its `munmap`. A thread first seen after its process's first poll has
  its CPU time so far sampled at the first poll that finds it running.
- The rest of the time between two polls the thread was off CPU: all of it
  for a thread that did not run, with its stack, `blocked` if it waited and
  `runnable` if it could run, and for one that ran, the part it did not,
  which goes to the wait it was in at the earlier poll, or else is time off
  CPU in an unknown state, without a stack.
- A waiting thread whose CPU time did not move since the last poll ran none
  of its code, so its stack is the one it had: the kernel brings a thread's
  count up to date as it blocks, and an idle thread costs one call. A thread
  that stays waiting with unchanged CPU time backs off its polling interval up
  to 10 ms (staggered across ticks), snapping back to every tick at the first
  poll that sees it run; a completely idle process skips per-thread polls
  altogether while `PROC_PIDTASKINFO` shows no running threads and unchanged
  CPU time, context switches and thread count, resuming per-thread polls on
  the first tick those counters move. A thread
  that can run is held still and walked at every poll, whether or not its
  count moved: the kernel counts the time of a thread on a CPU only as it
  enters the kernel. On an M5, a quarter of 1 ms polls of a thread that
  spun found its count unchanged, and it jumped by up to 10.4 ms, a
  scheduler quantum. Held still, its count is up to date.
- To walk a stack, uhr holds the thread still with `thread_suspend`, reads
  its registers, and walks with `framehop`, from each image's unwind tables
  as loaded in the process: Apple's compact unwind info, then DWARF CFI,
  then frame pointers for code with neither, as JIT code. framehop takes
  the caller of an innermost function without tables from the link
  register, as if it had set up no frame. One that did, as libm's `sin`,
  written in assembly, has pushed that address in its frame record, where
  the walk would find its caller a second time, so uhr leaves a record that
  holds the link register's address before it walks on. Each image's
  `__TEXT` is mapped from the target with one copy-on-write `mach_vm_read`,
  which covers the images of the dyld shared cache, which have no file of
  their own. On arm64 the pointer authentication bits of return addresses
  are stripped. A walk reads the stack in 4 KiB chunks, at most 64 of them,
  and up to 512 frames, and keeps where each frame ends on the stack, its
  caller's stack pointer. The frames of a runtime the thread runs are then
  read while it is still held, through the same chunks, up to 128 in all,
  as the frames a runtime keeps lie near each other and each read is a
  call that keeps the thread held longer ([runtimes](#runtimes)). A thread
  of a busy C program was held 16 µs on average, and with 8 of them busy,
  38 µs; one running CPython 20 µs, and Node 26 µs. Should uhr be killed
  while it holds a thread, which no handler can catch, the thread stays
  held.
- uhr reads the images dyld loaded from the list it keeps for debuggers,
  `dyld_all_image_infos`, at each process's first poll, then checks its
  stamp every 50 ms (or after 10 ms when a walk sees an address outside
  known code or fails), avoiding an 8-byte cross-process read on every poll.
  Each executable segment of an image is a mapping, by the image's path and
  UUID, and the program's path is the kernel's, which is absolute.
- There are no kernel stacks: time in the kernel is under the user code
  that entered it, whose stack, on a thread in a syscall, ends in the
  function of `libsystem_kernel` that made the call, named for it, as
  `read` or `__psynch_cvwait`. Grouping by syscall takes the name from
  there. Kernel time at a stack that ends elsewhere, as in a page fault, is
  in no known syscall. Wakeups, syscall counts, page faults and the regions
  of memory are not recorded.
- Its overhead is the CPU time of uhr's thread that polls. With one thread
  of the target busy, it took 31 ms of CPU in 2 s, 1.5% of a CPU, and with
  500 idle threads beside it, 477 ms. samply took about 30 and 560 ms on
  the same programs. With 8 busy threads it took 219 ms, and 159 of 2,000
  polls came late. A poll that comes late puts the time since the last on
  fewer, later stacks, and the recording counts them.
- Threads that start and exit between two polls are not seen, and the CPU
  time a thread used after its last poll, before it exited, is not counted.
- To launch a target without root, uhr registers a Mach service under a
  random name, and starts the program with `DYLD_INSERT_LIBRARIES` naming a
  small library of its own, written once to `$TMPDIR` and never removed, as
  processes the target leaves running keep the variable, and dyld ends a
  process whose inserted library is missing. The library's constructor
  sends the service `mach_task_self()`, which a process can always give
  away, and waits for an answer, so uhr polls the process first before its
  own code runs. Every process the target starts inherits the variables, so
  each says hello as it starts: a forked child at once, from a handler the
  library registers with `pthread_atfork`, and a program it execs from its
  constructor. An exec gives the process a new task and new threads, whose
  hello ends the old ones. Each waits up to a period for uhr. Once the
  capture ends, a process that says hello goes on unrecorded.
- dyld ignores the variables in programs System Integrity Protection
  protects, as those in `/bin`, `/usr/bin` and `/System`, and in all they
  run, as a script that starts with `#!/usr/bin/env`, and in programs that
  are restricted, set-user-ID, or signed for the hardened runtime without
  both the `allow-dyld-environment-variables` and
  `disable-library-validation` entitlements. uhr reads all this from the
  program's file, and the interpreter of a script, before it launches, and
  fails with how to fix it, as to run a script with an interpreter
  Homebrew installed, or to sign a build again without the hardened
  runtime, with `codesign -s - -f <program>`. A program that exits without
  saying hello fails the recording too, and one that runs 5 s without, a
  warning.
- With `--pid`, uhr attaches with `task_for_pid`, which macOS allows only to
  root, or to a program signed with the debugger entitlement, and for no
  process that System Integrity Protection or the hardened runtime
  protects. It follows no process the attached one starts, which load no
  library of uhr's, and never signals it: the capture ends at an interrupt,
  at the end of `--duration`, or when the process exits, whose status is
  then unknown.
- Interrupts end a launched target's capture as on Linux: the first stops
  it and waits for the target, a signal sent to uhr alone is passed on, and
  a second kills the target.
- The system's own code changes only with an update of the system, which
  replaces the shared cache and the files System Integrity Protection
  protects, as `dyld`, so uhr reads the names of their functions that
  frames fall in right after recording, and the recording keeps them.

### Memory on macOS

uhr reads each of the target's processes' counts with
`task_info(TASK_VM_INFO)` every 100 ms, unless `uhr record --no-memory`:
its own memory resident, which the kernel calls internal, its pages of
files, which it calls external, and which add up to the resident memory
`ps` shows, the memory the kernel compressed, which macOS keeps in RAM in
less room until it moves it to disk, the most it had resident, and its
footprint, what Activity Monitor shows and the system reclaims memory by:
its memory that is not a clean page of a file, resident or compressed. A
program whose heap grew by 200 MiB, and which then read a 71 MiB file, had
273 MiB resident, as `ps` said too, and a footprint of 201 MiB. The
stream's overhead is uhr's own CPU time reading the counts.

## Cost control

- Aggregate in the kernel by default: counts, total time and latency
  histograms in BPF maps keyed by thread, syscall and stack. Read them out
  every window (candidate: 100 ms), so a coarse timeline still works. Stream
  individual events only when an exact timeline is requested.
- Prefer sampling for allocation tracing. Full `malloc`/`free` tracing is
  opt-in.
- Measure overhead (profiled vs unprofiled run time, eBPF program run time) and
  report it.

## Code origin resolution

This is what makes "profile anything" work. Every sample lands on an address.
Resolution decides what kind of memory the address is in and how to name it.

| Origin | Candidate resolution |
|---|---|
| Binary or library | ELF/Mach-O/PE symbols and DWARF/dSYM/PDB, matched by build-id. debuginfod when local debug info is missing |
| Kernel and modules | `kallsyms`, vmlinux BTF/DWARF |
| eBPF programs | `bpf_prog_<tag>_<name>` symbols in `kallsyms` (needs `net.core.bpf_jit_kallsyms=1`). BTF line info maps back to program source. `kernel.bpf_stats_enabled` gives per-program run time and run count |
| JIT code with a map | perf map files, read right after recording: Python 3.12+ and Node, which uhr turns on at launch. Candidates: jitdump (Node `--perf-prof`, Python 3.13+ `-X perf_jit`), JVM through async-profiler, .NET `DOTNET_PerfMapEnabled=1`, Wasmtime `--profile` |
| JIT code without a map | Name the region (address range, thread, likely runtime), copy its code bytes so instruction views still work, and count it as unresolved |
| Interpreted frames | A collector that reads the interpreter's frames, or the runtime's own profiler. See [runtimes](#runtimes) |

Requirements:
- Resolution must be able to run after recording, from the stored mappings.
  A missing symbol file can then be supplied later without recording again.
- JIT tier and JIT compile time are recorded when the runtime exposes them.
- The profiler's own eBPF programs keep their names in the samples and count
  toward reported overhead.

## Runtimes

For code on a runtime, such as Python, JavaScript or Lua, the frames that
matter are the program's, not the interpreter's. A runtime can name its code
for a native sampler, in perf map files or jitdump; a collector can read the
interpreter's frames from its memory; or the runtime's own profiler can
record them. Which way a runtime uses is decided when it is supported, and
each supported runtime gets a test program. Python 3.12 and later and Node
name their code in perf maps. uhr detects the runtimes in a target and
records their versions. What it knows about a runtime's frames is kept apart
from how it reads memory, so other platforms can use it too. uhr's eBPF
programs read the frames of:

- CPython 3.11 to 3.15 with the GIL, in a `python3` program or a
  `libpython` another program embeds it with, from offsets 3.13 and later
  publish and from the headers of 3.11 and 3.12. Off-CPU stacks come from
  perf's context switches, which read no frames, so only perf maps name
  Python's code in them. 3.12 and later keep the frame that starts each
  call into the interpreter in the call's native frame, and mark the state
  each thread runs in, among those of its interpreters. 3.11 does neither.
- V8 11 to 14, as Node 20 to 26 run them, without pointer compression, in a
  `node` program or a `libnode`, from the offsets their `v8dbg_` symbols
  publish and their headers for what those don't. V8 keeps its frames on
  the native stack, each JavaScript function's frame with its `JSFunction`,
  whose `SharedFunctionInfo` the programs read at the sample, as V8's
  garbage collector moves functions. That names its functions and their
  files, and the line and column each starts at, from the script's source.
  Lines within a function are not read yet. The builtin that resumes an
  async function runs in the context of its `await`, which holds the
  function's `JSAsyncFunctionObject`, and each of those the promise of its
  result, whose reaction leads to that of the function that waits for it,
  as V8's own async stack traces follow them. What `.then` or a
  `Promise.all` waits for ends there. Checked on Node 24, 25 and 26 only.
- JavaScriptCore as Bun runs it. Bun's releases keep no symbols and
  JavaScriptCore publishes no offsets, so uhr learns where each build keeps
  what it reads by running it, once for each build it records, by its build
  id: a build without one is not read. The build runs `probe.mjs`, uhr's
  script, which holds functions, strings and promises uhr knows, says where
  they are, as `bun:jsc`'s `describe` gives them, and waits in frames of
  global, module, eval and function code while uhr reads its stack and
  memory. Each offset is the only one that leads from what the probe holds
  to what uhr knows of it, as a function's name, its frame or the promise of
  its result: where none does, or more than one, uhr reads no frames of that
  build, and says why. It takes about 40 ms on an Apple M5, with uhr built
  for release, and gives up after 10 s. uhr learns before it starts a
  program that is Bun's binary, which runs as uhr's user. For a process uhr
  finds that runs a build it has not run, as one it attaches to or that
  another program starts, it learns while the process runs, and what that
  runs meanwhile has no frames of its runtime. Where uhr runs as root and
  the process does not, the probe runs as the process's user and group, so
  that it can do no more than they can, and what uhr learns from it is only
  for that user's processes, as they could change what it says. On Linux it
  runs the process's `/proc/<pid>/exe`, which is the file it runs even where
  its path holds another since, or is in a container's mount namespace. It
  runs there with the host's libraries, so a build for musl, as Alpine's,
  runs only where the host has musl. Checked with Bun 1.2.23, 1.3.0, 1.3.14,
  1.4.0, 1.4.3, 1.4.4, 1.4.5 and 1.5.0 for arm64 macOS, and 1.2.23, 1.3.14,
  1.4.3 and 1.4.5 for x86-64 Linux. Each JavaScript function's frame holds its
  `CodeBlock`, whose executable names it and its script, and whose type says
  what code it is. The interpreter's code, whose frames JavaScript frames
  take the place of, is on macOS the section `__jsc_int`, and on Linux where
  the build with symbols says, where the system keeps it as debug info by
  build id, or else from the code of the first of its opcodes to that of the
  last, in the table of them JavaScriptCore fills as it starts. That leaves
  out the code that enters it, 16 KB in 1.4.3, whose frames stay native
  ones, and where the opcodes are not all in one mapping of Bun's code, uhr
  takes none of it for the interpreter's. Lines are not read yet. From Bun
  1.4, an async function that is resumed gets its `JSAsyncFunctionGenerator`
  as an argument, which holds the promise of its result, and a pending
  promise that of the function that waits for it, or the promise of the
  `Promise.all`, `allSettled` or `any` it is one of, as JavaScriptCore's own
  async stack traces follow them. What `.then` or `Promise.race` waits for
  ends there, and so does a promise more than one function waits for.
  Earlier releases keep no waiting function in a promise, so uhr finds none
  of theirs. Bun's own functions are named from the build with symbols it
  publishes with each release: on macOS the dSYM, the single file
  `bun-profile.dSYM` in `bun-darwin-aarch64-profile.zip`, which goes in a
  bundle beside `bun`, as `bun.dSYM/Contents/Resources/DWARF/bun`; a file
  named `bun.dSYM` is not read.
- CRuby 3.2, in a `ruby` program or a `libruby`, from the headers of 3.2.
  CRuby keeps its frames in an array in each thread's execution context,
  which the thread-local `ruby_current_ec` points to, and says the line of
  each instruction. Its eval loop, which says where the frames go in the
  native stack, is a static function, which only the debug info of a
  stripped `libruby` names, where the system keeps it by build id. Without
  it they go just above the function that calls the eval loop, inside it.
- PHP 8.3 built without thread safety, as its command line is, from the
  headers of 8.3: a list from `executor_globals`, with each function's name,
  class and file, and the line of each instruction. PHP's VM keeps the
  instruction it runs in a register and saves it to the frame only when it
  calls, so the innermost frame's line is not known.
- Lua 5.4 as its `lua` program runs it, from the headers of 5.4. The program
  keeps the state it runs a script in, for its signal handler, in a static
  variable, which only its debug info names, as its eval loop. Lua
  functions have no names, so each is named as Lua's tracebacks name it, as
  in `function <app.lua:12>`, and the line of each instruction is read. As
  PHP's, Lua's VM saves the instruction it runs to the frame only before
  some instructions, such as calls, so the innermost frame's line is not
  known. The frames of coroutines other than the one the script runs in are
  not read.
- HotSpot's interpreter, as OpenJDK's `libjvm` runs it, from the offsets of
  the tables HotSpot publishes for its serviceability agent, which uhr reads
  from the process, and, for where in its frame the interpreter keeps the
  bytecode it runs, HotSpot's x86-64 headers. That names each method, its
  class and file, and the line of each bytecode, but the interpreter saves
  where the innermost frame is to it only around calls, so that frame's line
  is not known. Code HotSpot compiled keeps no method in its frame, and
  without `-XX:+PreserveFramePointer` no frame pointer, so its frames are
  not read, and with the JIT on most of a program's time is in them.

uhr's eBPF programs walk interpreters' frames at each CPU sample, and know
no runtime. Each runtime uhr supports is a module of `uhr-core`. One whose
frames uhr reads finds its interpreter in a process from the files it maps,
and gives the programs a description in numbers of where the frames are and
what to copy of each. The programs implement each way to find frames once,
and a runtime picks one and gives its offsets:

- In the runtime's memory, from the sampled thread's state to its innermost
  frame, then from each frame to the next by a pointer at an offset, as
  CPython keeps them, or to the next in an array, which ends where the state
  says, as CRuby keeps them. The state is at the end of a path of pointers
  from the thread pointer, for a runtime that keeps it in a thread-local, at
  a fixed address, for one that runs on one thread, as PHP built without
  thread safety and Lua's `lua` program, or is found by searching lists that
  start at a global, as
  CPython keeps one
  for each interpreter, for the entries with the thread's id in the
  process's PID namespace. A thread can have a state in several lists, and
  the one it runs in is marked so where the runtime marks it, or else is the
  first with frames. Where a thread's frames end at one that runs no code, as
  CPython's do from 3.15, a state at that one has none. They search the first
  256 states. uhr reads the rest from the process's memory, where samples say
  they did not find a thread's, and tells them.
- On the native stack, as V8, JavaScriptCore and HotSpot's interpreter
  keep them: each frame the programs' walk of the frame pointers finds, at
  its frame pointer. This needs that walk, which they take on x86-64, and
  not `--unwind dwarf` yet.

A function that waits for another's result, as an async function does at an
`await`, is on no stack when the other is resumed: the runtime's loop calls
that one. For a runtime that keeps a state for each such function, with
frames on the native stack, the programs also follow the functions that wait
for the outermost frame of the program, up to 32, and uhr puts them just
above it, as its callers, so their time has what they waited for. The
programs know no runtime here either: a runtime describes paths through its
memory, each of up to 8 steps that read a word at an offset, end the path
unless it, or a word it points to, is a value under a mask, and go on from
it or stay. One path leads from that frame to its function's state, one
tells a state, one leads from a state to its code, and up to four from a
state to that of the function that waits for it, of which the first that
does not end is taken. Nothing in a recording says yet which callers were
on no stack. In Bun and in Node, a sample of about 9.5 microseconds took 2
to 3 more, and 0.1 more for each function that waited.

Of each frame they copy the bytes at an offset from it, and up to two words
read at the time of the sample at an offset from a pointer the copy holds,
as for objects a garbage collector can move before uhr reads them. The
offsets come from what the runtime publishes, such as CPython's
`_Py_DebugOffsets` and V8's `v8dbg_` symbols, from debug info, from tables
by version, or, for Bun, from running its build with a script of uhr's. A
thread-local's path from the thread pointer comes from where glibc keeps the
thread-locals of each module, and what the dynamic linker writes where the
module's relocations say: the index it gave the module, or, for a TLS
descriptor, as arm64 builds use, the variable's offset from the thread
pointer or the module's index. Until it has written them, uhr looks again
later.

uhr looks for a process's runtime at its first sample, and again each time
the process maps more code, as a runtime's library can be mapped after the
exec, as by `dlopen`. The programs count the times each process maps a
file's code, at the return of the kernel's function behind mmap, and each
sample says the count. uhr also looks again a while later until it finds
one, for code they don't see mapped, as where a mapping is made executable
after, or where they can't count, without the kernel's BTF or the
trampolines that programs at a kernel function's return run from, as on
arm64 before Linux 6.0. Where a process maps a file of a runtime but none
that names what uhr finds its frames by, as a build without those symbols,
the stream's known biases say so, and uhr looks again only as the process
maps more code, or after the longest wait. A runtime uhr can't read does
not keep it from finding another the process runs. Samples taken before have only the interpreter's
native frames, and coverage counts them. Each sample says how many times its
process had exec'd, as the kernel counts in its task, so each program a
process runs is looked at and counted apart. While the process runs, uhr
reads the code its frames run from its memory, and turns them into functions
and lines. A runtime frees code and puts other code at its address, as
CPython does with the code of a module's top level once it has run, so uhr
keeps what it read of the code at an address only while what tells that
code from other code stays the same, which it reads again for each sample,
in one read for each code on the stack, or two for JavaScriptCore: for
CPython, all a code object holds before its instructions but its count of
references, which from 3.12 has a version CPython gives no other code
object, and for 3.11, which numbers none and can put all a code object
points to where it kept that of the one before, its name and its file too,
in six more reads; for V8, all of the `SharedFunctionInfo`; and for
JavaScriptCore, which numbers no code, the `CodeBlock`'s executable and
what that keeps its name and its script's URL in, so code whose executable
and those are all where the ones before were is still taken for the code
before. The other runtimes' code at an address keeps what uhr read of it
first. uhr takes the samples out of the programs' buffer every 20 ms, so it
reads the code a sample ran up to that long after, by when the runtime can
have put other code there. uhr takes that to have happened half way between
its last two reads there, and code that is gone by then to have been there
still for the sample: of six Python functions, each freed after 50 ms and
the next made in its place, the last five had between 11% and 19% of the
time, for 16% each. Each time native code called into the interpreter, that
call ran a group of the frames, which go into the native stack just above
the call's run of eval-loop frames. An interpreter can keep the frame that
starts each call in the call's native frame. Then, on x86-64, the programs
walk the
frame pointers themselves, rather than with the kernel's walk, keeping where
each frame ends on the stack, as uhr's unwinding of the stack copy does too,
and each group goes just above the native frame its call started in, the
eval loop's or that of the function it was inlined into. That holds where
the walk of the native stack lost frames, as it loses the caller of a leaf
that set up no frame, which is often the eval loop itself, and where it
ended early, as in code without frame pointers. On arm64 a function's frame
record can be anywhere in its frame, so where it is says nothing of where
the frame ends, and there, as for an interpreter that keeps no such frame,
groups are matched to runs from the end of the stack that stayed whole.
Coverage counts the samples where one had no run. A frame on the native
stack takes the place of the native frame that ran it, where that runs the
runtime's interpreter or code it compiled, which no file holds, and else
goes just above it: a function that sets up no frame keeps its caller's
frame pointer, so that the walk lost the caller, whose frame it is. One
whose code could not be read stays the native frame. Frames of a version
uhr does not know stay the interpreter's own, and the recording says why.

On macOS uhr's sampler walks the same descriptions in user space, while it
holds the thread still after walking its native stack, with the same
searches and limits as the eBPF programs, and writes what it found as they
do, so each runtime reads both alike. The ends of native frames come from
the unwind tables, so a group goes just above the native frame its call
started in, and a frame on the native stack takes the place of the one that
ran it, whether or not the code has frame pointers. uhr looks for a
process's runtime at its first poll, and again each time dyld lists more
images, in the Mach-O files the process maps, by the slice with the recorded
UUID. Mach-O symbols say nothing of where they end, so each ends where the
next function, as `LC_FUNCTION_STARTS` lists them, or symbol starts. A
runtime keeps the kernel's id of each thread, as CPython keeps its native
id, which on macOS is the id the sampler polls the thread by. The code each
frame ran is read once the thread runs again, and with it what tells that
code from other code at its address, within microseconds of the sample.
With 60 functions on the stack, a sample then took uhr's thread about 120
microseconds, up from 55, in CPython, 130, up from 70, in Node, and 135, up
from 50, in Bun, and held the target's thread no longer. The stack a thread
waits at is walked alike, so time off CPU has the runtime's frames too.
Between a
process's exec and the next program's hello, the program's memory is gone,
and walks that fail then count as none. Checked with Homebrew's CPython
3.13, a framework build whose library is named `Python`, uv's builds of 3.14
and 3.15, and Node 24, 25 and 26 from nodejs.org, on arm64. Bun's are read as
on Linux, by what uhr learns of each build running it, as it launches a target,
with its library. A runtime's separate debug info is the DWARF in the dSYM
bundle beside its file, whose UUID is the file's, where the single file Bun
publishes with each release goes. Bun's builds for x86-64 Macs are not checked.
The other runtimes' frames are not read on macOS yet: CRuby's state is in a
thread-local, which uhr finds only in ELF files, HotSpot's library is looked
for as `libjvm.so`, and PHP and Lua are not checked.

## Unwinding and symbols

Most bad profiles come from here, not from the sampler.

- Frame pointers are fast but often missing in release builds. DWARF unwinding
  works without them at a higher cost. `doctor` must tell the user the exact
  build flags to fix this for each language.
- GCC 13 leaves frame setup out of leaf functions that don't use the stack,
  even with `-fno-omit-frame-pointer -mno-omit-leaf-frame-pointer`, so
  frame-pointer stacks skip the caller of such a function. Clang 18 keeps it.
- Inlined frames must be shown, or time gets blamed on the caller.
- Kernel names come from `/proc/kallsyms`, read right after recording: the
  kernel moves to a random address on every boot and modules come and go.
  The recording keeps the functions its kernel frames fall in, so symbols
  can still be resolved again later. The kernel shows these addresses only
  to processes with CAP_SYSLOG, such as root, unless `kernel.kptr_restrict`
  is 0 and `kernel.perf_event_paranoid` at most 1; at a `kptr_restrict` of 2
  it shows them to no one. Without them kernel frames stay unnamed, and
  coverage says why.
- In containers, binaries can have different paths inside the target's mount
  namespace. Resolve by build-id.
- On macOS, build-ids are Mach-O UUIDs, which pick the slice of a universal
  file that ran. Debug info comes from a dSYM beside the binary, or without
  one from the object files it names, which keep the DWARF of builds by
  default, as Rust's. The system's libraries are in the dyld shared cache,
  which has names only for the functions they export, and changes with each
  update of the system, so the recording keeps the names of the system's
  functions frames fall in. See [format](format.md#symbols).
- Building blocks: samply's crates (`framehop` for unwinding,
  `samply-symbols` for symbols) and `linux-perf-data` for perf.data.

## Targets

Launch a command, attach to a PID, profile a test or benchmark command, profile
a service under generated load, a container, or a remote host over ssh. Order
is not decided.

uhr launches a target itself: it starts the program stopped before any of its
own code runs, attaches each collector, then lets it go. Launching and
attaching then share one path, several collectors can watch one target, and
uhr can stop everything it started, which cancellation needs.

## Privileges and doctor

- Common blockers: `perf_event_paranoid`, `kptr_restrict`, CAP_PERFMON and
  CAP_BPF, container capabilities, macOS code signing for attaching, missing
  debug info and frame pointers.
- On macOS, launching needs no privileges, and `doctor` checks it by
  launching uhr's own executable with its library and waiting for its task
  port. Attaching needs root, or uhr signed with the
  `com.apple.security.cs.debugger` entitlement, and `doctor` says which uhr
  has. It also says what macOS lets no recording have: kernel stacks,
  wakeups, syscall counts, page faults and the regions of memory, and which
  programs dyld leaves uhr's library out of.
- `doctor` must report exactly what is missing for the requested signals on
  this target and host, and how to fix it.
- The current `doctor` tests the selected perf executable by recording `true`
  at 1 Hz with the collector's flags, then reads the event attributes to learn
  whether kernel sampling was excluded. It does not infer permission from
  uhr's UID or capabilities: the perf executable can have different credentials.
  `record` runs it only when perf fails to start, to say why.
- It also checks whether `/proc/kallsyms` shows the kernel's addresses. uhr
  reads that file itself, so there its own credentials are the ones that
  count. Without them kernel frames have no names, and the fix depends on
  `kptr_restrict` and `perf_event_paranoid`: recording as root works unless
  `kptr_restrict` is 2, and every user sees them only with `kptr_restrict`
  at 0 and `perf_event_paranoid` at most 1.
- eBPF needs root, or CAP_BPF and CAP_PERFMON. For now that means running
  `uhr record` under sudo.
- The agent-facing server must not run as root. Privileged work (eBPF, perf)
  goes through a narrow helper with a fixed set of operations. Its shape is
  not decided.
