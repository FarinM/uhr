---
name: uhr
description: Profile programs and analyze uhr recordings to find where CPU time, wait time, and memory go. Use when investigating slowness, high CPU, lock or I/O contention, tail latency, memory growth, or reading an existing uhr recording on Linux or macOS.
---

# Profiling with uhr

## CLI and MCP

Use either the CLI or the `uhr` MCP tools (`overview`, `query`, `call_paths`). The MCP server caches two recordings in memory. Recording, `doctor`, `symbolize`, `flamegraph`, `export`, and `--json` are CLI-only.

MCP uses `snake_case` (`call_paths`, `off_cpu`, `page_faults`, `waker_function`, `thread_names`); the CLI uses `kebab-case` (`call-paths`, `off-cpu`, `page-faults`, `waker-function`, `--thread`).

## Recording

Run `uhr doctor` when unsure what a host can observe or why a signal is missing. Output directories must not already exist:

```sh
uhr record -o rec -- ./my-program args
uhr record -o rec --pid 4312 --duration 10s
sudo uhr record -o rec -- python3 app.py     # Linux eBPF: syscalls, wakeups, interpreter frames
```

Defaults capture CPU, off-CPU, memory, and page faults (plus syscalls, wakeups, and interpreter frames under Linux eBPF). Pass `--unwind dwarf` on Linux x86-64 if binaries lack frame pointers, or `--no-off-cpu` / `--no-wakeups` / `--no-syscalls` / `--skip-syscall` if profiler overhead distorts a high-switch or syscall-heavy workload.

## Reading a recording

`overview` is the best starting point for an unfamiliar recording: it separates computing from waiting (`CPUs busy`, `user` vs `kernel`, `on cpu` / `runnable` / `blocked`), lists threads and memory growth, and prints the recording's `coverage` and known biases.

From there, `query` and `call_paths` slice the same recording by metric, grouping, and filter:
- **User CPU**: `cpu` by `function` -> `line` (with `under` or `root`) -> `file` / `module`, plus `call_paths`. Use `--sort total` (`sort: "total"` in MCP) to find which subsystem owns inclusive time in layered code, paired with `--root <fn>` (`root` in MCP) to trim startup/event-loop callers above a function or `--module` / `--file` (`modules` / `files` in MCP, row filters that keep shares out of the full result, e.g. `--module "[bun]"` or `--file "*src/*"`) to hide runtime frames.
- **Kernel CPU**: `cpu` with `modes=[kernel]` by `syscall`, then `syscalls=[<name>]` by `function`.
- **Blocked / waiting**: `off_cpu` by `syscall` and `function`. With Linux eBPF wakeups, `waker` and `waker_function` filtered by `under=[<lock>]` show what ended those waits (filters match the waits, not the wakers).
- **Runnable contention**: compare `CPUs busy` to core count, check `once woken` latency in `overview`, and group `off_cpu` by `function` or `waker`.
- **Memory growth**: check `anon` vs `file` and Linux regions in `overview`, then on Linux `page_faults` by `region` and `function`.
- **Combined CPU + wait**: `wall`.

Narrow with `under`, `syscalls`, `thread_names` (globs matched at sample time), and `from`/`to` (offsets like `1.5s` or RFC 3339 log timestamps) rather than raising `top`. Pass functions to `under`, `call_paths`, or `flamegraph --root` as printed (including `@0x...` or `(inlined)`), or by ID when ambiguous.

When comparing a change, record to a new directory and run the same queries under comparable coverage. For human review, `uhr flamegraph rec -o cpu.svg` and `uhr export rec --format firefox -o profile.json.gz` accept the same filters (`export` refuses to overwrite existing files).

## Traps

- **Check `coverage` before trusting numbers.** Watch for `not symbolized` (`uhr symbolize`), `build_id_mismatch`, `no debug info` (inlined calls billed to callers, no `line` data), cut stacks (frame pointers or `--unwind dwarf`), missing interpreter frames (check `bias`), and high `lost events` or profiler overhead.
- **Off-CPU and `waker_function` sort by `self` first.** Leaf frames (`__schedule`, `libsystem_kernel`, `try_to_wake_up`) appear at the top with high `self`; pass `--sort total` (`sort: "total"` in MCP) to rank callers first, or run `call_paths` on the leaf.
- **Page faults are not allocations.** They show where memory was first touched, not freed-memory reuse or retained objects.
- **macOS launch limits.** `dyld` skips `uhr`'s preload library on SIP-protected binaries (`/usr/bin`, `#!/usr/bin/env`) and hardened-runtime apps; use a local/Homebrew build or `codesign -s - -f <program>`.
