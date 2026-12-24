# Agent interface

The same operations are exposed over MCP and a CLI. Tool names and
parameters below are a sketch to show the shape. The requirements are the
behaviors.

## Principles

- Answer questions, never dump raw profiles. Recordings stay on disk. Results
  are compact and carry IDs to drill down. A function's id is its build-id,
  or its path when there is none, and its start address. Starts come from
  symbols or the binary's unwind tables, so the id stays the same in every
  result and after symbols are resolved again. A kernel function's start
  counts from the kernel's or its module's mapping, so its id stays the same
  across boots, which move the kernel. An inlined function has no start: its
  id is its build-id or path and a hash of its name and the file and line it
  is declared at. A BPF program's id is `bpf+` and the tag and name of its
  kernel symbol: the tag hashes its instructions, so the id stays the same
  when the program is loaded again. Code a runtime compiled or interpreted
  has its runtime, name, file and, where known, where it starts, as in
  `jit+node:parse@42%3A3:/app/x.js` or `jit+python:inner:/app/spin.py`. Other code
  without a known start has no id: other kernel code outside every mapping, such as BPF trampolines, a
  recording not yet symbolized, and the range a stripped binary's
  `EntryPoint` placeholder covers.
- Prefer a few tools composed through filters and grouping over many
  single-purpose tools.
- Every result carries coverage. See [model](model.md#coverage).
- Results are structured (JSON with a published schema) with a short readable
  form.
- Large results are paged, and truncation is always reported.
- Times in results are nanosecond offsets from the recording start, which
  `overview` gives once as a clock value, and with its window as times of
  day in UTC. Raw clock values are large numbers that are easy to get wrong.
  Filters take offsets, or times of day as logs write them, in RFC 3339 with
  a date and a UTC offset, so a moment in a log can be found in a
  recording. A time of day before the start is the start, but a range that
  ends before the recording or starts after it is refused, as more likely a
  mistake of date or time zone than a question.

## Sketch of the tool surface

| Tool | Purpose |
|---|---|
| `record` | Launch or attach, choose signals or collectors, threads and duration. Returns a recording ID, which collectors ran and why, and the overview |
| `overview` | Time and memory level 0 plus coverage. The first call of any investigation |
| `query` | Group and filter observations at any level: metric, group_by, filters, time range, top N |
| `call_paths` | Callers and callees of a selected node |
| `flamegraph` | Draw the stacks that pass a filter as a flame graph, for a person to open, from the start of each thread or from one function |
| `annotate` | Per-line and per-instruction cost of one function, with hardware counters when captured |
| `timeline` | Thread state intervals with reasons, for selected threads and a time range. Aggregated signals show one value per window |
| `sql` | Later: direct SQL over a recording's Parquet files. See [storage](model.md#storage) |
| `export` | Write files for human review: [Firefox Profiler](export.md) is implemented; Perfetto and speedscope remain candidates |
| `doctor` | For a target on this host: what each collector would capture, what blocks the rest and how to fix it, and which ones `record` would use |

`overview` gives each process's memory from its readings in the window: the
first, the last and the one with the most resident, each with its split into
the process's own memory, files and shared memory, its swap, and the most it
had resident as the kernel tracked it, between readings too. With it comes
the last reading of how much was resident in each kind of region, as the
heap, anonymous memory, files and code, and under each name the process
gave its memory, which is read less often. Memory is read
per process, so only filters by process and time apply to it, and a filter
by thread, mode, stack or syscall leaves it out, as the result says. Only
page faults have regions, so `overview` refuses a filter by region.

`call_paths` takes a function by its id, by a name only one function has, or
as the text of a result shows it, where `@0x` and its start, or `(inlined)`,
after the name tell functions of one name apart: a reader of the text has no
ids, and copies a function as it is written there. It returns two trees from
the function outward: its callers and its callees. Both stop at a depth limit
and keep the top children of each node, and they report the time of what they
cut. Where a function recurses, each sample counts from
its outermost call, so the callers show where the function is entered.

`flamegraph` takes the metric and filters `query` takes, and a function to
start at, picked as `call_paths` picks one, from its outermost call. It writes
an interactive SVG, or the folded stacks other flame graph tools read, and
returns how much of the time it shows, with coverage. Each function is a
block as wide as its time, on top of its caller: red to yellow for native
code, blue for the kernel, green for a runtime's code, aqua for inlined calls
and grey for code without a name. Functions of one name say where they are
from, by the first of their file and start, module, file or id that tells
them apart, as `(anonymous) (app.js:12:7)`, and any label still shared after
that gets the function's id, so no two functions share a block. A `;` or
control character in a label is written as `\u` and four hex digits, as
recordings write what is no character, so that it neither ends a frame of
the folded stacks nor breaks the SVG.

`query` groups by function, source line, source file, module, syscall, or
region of memory, which only page faults have: its kind, as the heap, anonymous
memory, a file or code, and its file or name. Grouping by `file` aggregates
functions by their source file from debug info or the runtime, falling back to
the module where a function has no source file. Groupings with self and total
amounts (`function`, `line`, `file`, `module`, `waker_function`) sort by `self`
by default and accept `--sort total` (`sort: "total"` in MCP) to rank by
inclusive time first. Call-stack groupings (`function`, `line`, `file`,
`module`) also accept `--root` (`root` in MCP) to keep only stacks containing
a function and trim callers above its outermost call. Unlike `flamegraph
--root` (whose `value` stays the full filtered total), `query --root` sets
`value` to the time under `root` so row shares are relative to `root`, and
reports `root`'s share of the filtered total alongside it (`root_share`). To
narrow displayed rows without changing total time or shares (for instance,
hiding runtime startup frames when using `--sort total`), `query` accepts
`--module` (`modules` in MCP) on groupings with modules and `--file` (`files`
in MCP) on groupings with source files; both take `*` / `?` globs. Patterns
without `/` match the file or module name (and the full path when starting
with `*` or containing `:`, such as `*src*` or `node:*`); relative patterns
with `/` (such as `lib/index.js` or `src/*`) match the full path or any suffix
at a `/` boundary; patterns starting with `/` match the full path. A `region`
filter keeps the page faults in a kind of region, so grouping them by function
shows the code that grew the heap, say. Other metrics refuse it.

Time off CPU also groups by what ended each wait, where uhr saw the
wakeups. `waker` gives the thread that woke each thread that blocked, by its
ids and the name it had then, or an interrupt. `waker_function` gives the
functions on the wakeups' stacks, weighed the same way. Those stacks all
start in the kernel's `try_to_wake_up`, so their self time says little, and
the result's coverage of named frames is of them. A row has the time off CPU of
the waits it ended, until they ran again, and how much of that came after
the wakeup, waiting for a CPU. Waits that no wakeup ended get rows by why:
preempted, blocked with the wakeup not recorded, or off CPU already when an
attached capture started. Filters still pick the waits, not the wakers, so
the waits `under` a lock's function, grouped by waker, show who let go of
the lock. Other metrics refuse both groupings.

A module is a binary or library, by build-id or by path without one, or the
kernel or one of its modules. Its self time is time running its code, and
its total time is time with it anywhere on the stack, which for the libc
that starts most threads is nearly all of it.

A stack's syscall is read from the kernel functions on it: the one the
syscall entered, such as `__x64_sys_read` for `read`. That needs no tracing,
but gives the time in each syscall, not how often it was called or how long
each call took. Where uhr's eBPF programs ran, each syscall's row also has
its `calls`: how many returned, their time, the ranges the median and the
99th percentile call fall in, and the calls still running at the end. A
syscall `uhr record --skip-syscall` left out has none. They count each
thread's calls by the name it had and the interval of about a second
they returned in, so a filter by thread name keeps them, and a filter by
time keeps the intervals it touches whole, which the result gives as
`calls_window`. A filter by mode, stack or region leaves them out. Where only the code every syscall
passes through is on the stack, as on the way back to user space, where
threads are often preempted, the time is in a syscall, but which one is
unknown. Time in uhr's own eBPF programs, which run as syscalls enter and
leave the kernel, is a row of its own. User code, faults and interrupts from
user space, and the start of a thread are not in a syscall.
Where the stack does not show how the kernel was entered, that is unknown:
its kernel functions have no names, or it reached the depth limit, which can
cut a fault or interrupt off from the syscall it happened in, since x86
enters the kernel the same way for one in a syscall as for one in user code.
Time without kernel functions on the stack is unknown too unless the CPU was
in user mode, as a virtual machine's guest code runs inside a syscall of the
host, and so is time without a stack. The kernel functions known are
those of x86-64, arm64 and riscv, so on other architectures all kernel time is
unknown.

`query` and `call_paths` weigh stacks by a metric: CPU time from the CPU
samples, time off CPU from the context switches, or both, which is the
time threads were alive, or page faults from samples of them. A thread goes
off CPU in the scheduler, so off-CPU stacks all end in it and their self
time says little; their total time shows what the threads waited in. Page
faults show the code that first touched memory, as it grew. Results say the
metric's `unit`, `ns` or `faults`, and give its amounts as `value`, `self`
and `total`, with their shares.

A function picked the same way also works as a filter: `under` keeps the
samples whose stack contains it. One recording can then be split by the code
that led to the time, such as one benchmark of several in a run. A
`syscall` filter keeps the samples and off-CPU intervals in a syscall of that
name, so grouping them by function shows the code that made it.

Moving across levels on one recording:

```
query(group_by=mode)                                    kernel 45%, user 55%
query(filter={mode: kernel}, group_by=syscall)          futex 31%, read 9%
query(filter={syscall: futex}, group_by=user_function)  Pool.acquire 28%
timeline(threads="pool-*", filter={syscall: futex})     14 threads waiting on one lock
```

## MCP server

`uhr mcp` serves the tools that read a recording over MCP, on stdin and
stdout: `overview`, `query` and `call_paths`. Recording, and the files for
a person to open, stay with the CLI. A client is told the command to start,
as Claude Code is with `claude mcp add uhr -- uhr mcp`.

- A tool takes the path of a recording and what its CLI command takes, under
  the names results use: `group_by`, `metric`, `sort`, `root`, `modules`,
  `files`, `function`, `depth`, `top`, and a `filter` of `pids`, `tids`,
  `thread_names`, `modes`, `under`, `syscalls`, `regions`, `from` and `to`.
  The client gets them as a schema, so a model needs no `--help`.
- An argument a tool does not know is refused, not dropped: a filter
  dropped would give a result of more than was asked for.
- A result is the text the CLI prints, which a model reads at a fraction of
  the size of the JSON. A program that wants the JSON has the CLI's `--json`.
- A tool that fails says why in its result, where the model reads it and can
  call again.
- `overview` lists the recording-wide coverage details in full: each missing
  signal with its reason, per-stream profiler overhead, zero-count drop
  counters, and the known biases of how the recording was made. In text
  output (both CLI and MCP), `query`, `call_paths`, `flamegraph` and `export`
  summarize `known_biases`, `missing_signals` and binaries without debug info
  compactly and point to `overview`, while still reporting every result-specific
  coverage metric, `unknown` note, symbol problem, and non-zero drop or
  truncation counter. `--json` always includes the full coverage structure.
- The tools are marked as only reading, so a client can run them without
  asking.
- The server keeps the recording it read last in memory, so the next
  question of it takes milliseconds where reading it again, as each CLI
  command does, takes most of a second for a few seconds of a busy program.
  It reads the recording again when its files changed, as `uhr symbolize`
  changes them.
- The server gives the client the method to follow, starting with
  `overview`, as the [agent skill](#agent-skill) does.

## Code on runtimes

Python, Node, Bun and Lua programs are profiled with the same commands as
native ones, and each function in a result says which language it is written
in.

When uhr could not record a program's own frames, the result says so. A
Python program recorded without a collector that sees Python frames gets "0%
of the time in Python functions" and how to fix that, not the interpreter's
own functions, such as `_PyEval_EvalFrameDefault`, presented as the answer.

Python 3.12 and later and Node name their functions for uhr. Stacks still
show the runtime's own functions, such as `_PyEval_EvalFrameDefault` or V8's
builtins, but their time counts as the self time of the innermost of the
program's functions they ran for, so the program's functions come first in a
query by function or module. Native code the program calls, such as libc or
an extension, and the kernel keep their own self time. Whether the
runtime's own functions are hidden from stacks is not decided.

An async function of Node or Bun that was resumed after an `await` has the
functions that wait for it as its callers, though the runtime's loop called
it and they were on no stack: so `call_paths` leads from the work to the
code that asked for it, and each of them has the time of what it waited
for. Where the chain ends, as at a `.then`, the callers are the runtime's
loop, as for any function before this. Python's coroutines are on the stack
within a task, and those of another task are not followed.

## Measurement rigor

Profiling overhead is measured and reported. Instrumenting profilers distort
heavily, and sampling profilers have known biases.

## Agent skill

[skills/uhr/SKILL.md](../skills/uhr/SKILL.md) ships the skill for CLI and MCP
agents. It teaches the method rather than listing tools:

1. Call `overview`: is it computing or waiting?
2. Choose signals and groupings from the answer. CPU-bound: `cpu` by function,
   line, and call paths (or syscall when in the kernel). Waiting: `off_cpu` by
   syscall, function, and `waker`. Growing memory: memory readings and
   `page_faults` by region and function.
3. Narrow with filters (`under`, `syscalls`, `thread_names`, time range) and
   check coverage before trusting a result.
4. Change one thing, record again, and run the same queries.

## Humans review the evidence

Every recording can be exported to a standard viewer, so a person can check
what the agent claims.
