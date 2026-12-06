# Findings

What one real run produced, in full. Live Linux 6.10.14 (aarch64), cgroup v2,
Docker, BTF present. Every number here is in `data/results.json`, and the report
and hero come from that same file.

The run is scripted: a benign baseline, one phase per technique, a fast
multi-step chain, then three adversary variants. Each alert is tagged with the
phase it fired in, so the FP counts and the caught/missed calls come straight
from the labels instead of me squinting at timestamps.

---

## 1. What it detected

All eight techniques fired. 1,117 syscall events crossed the ring buffer, 19
alerts were raised, 550 events were suppressed by the runtime-init filters, and
zero events were dropped.

| ID | Technique | Probe | Severity | Detected | Alerts | Benign FP | p50 latency |
|----|-----------|-------|----------|----------|--------|-----------|-------------|
| EW-001 | runC `/proc/self/exe` overwrite | `sys_enter_openat` | critical | yes | 1 | 0 | 161 µs |
| EW-002 | Docker socket abuse from a container | `sys_enter_connect` | critical | yes | 1 | 0 | 496 µs |
| EW-003 | cgroup `release_agent` / kernel-helper escape | `security_file_open` | critical | yes | 1 | 0 | 114 µs |
| EW-004 | Namespace breakout via `setns` | `sys_enter_setns` | high | yes | 3 | 0 | 33 µs |
| EW-005 | Host filesystem mount from a container | `sys_enter_mount` | high | yes | 2 | 0 | 25 µs |
| EW-006 | Cross-container `ptrace` injection | `sys_enter_ptrace` | high | yes | 1 | 0 | 48 µs |
| EW-007 | Capability use in a non-privileged container | `cap_capable` | medium | yes | 6 | **2** | 45 µs |
| EW-008 | Namespace creation via `unshare` | `sys_enter_unshare` | medium | yes | 1 | 0 | 181 µs |

Correlation chains: **EW-C02** (`setns` then `execve` inside the 5s window) fired
once, from the fast-chain trigger, at a syscall-to-alert latency of a few
microseconds because both events were already in userspace. EW-C01 and EW-C03
are defined but were not exercised by a trigger in this run, so they show as not
detected rather than as passing.

Overall detection latency, syscall to userspace receipt, across all alerts:
**p50 48 µs, p99 496 µs, mean 177 µs** (the mean is pulled up by the `ptrace`
and `connect` paths, which do more work before the event reaches the ring
buffer). Min 25 µs, max 1,519 µs.

---

## 2. Each technique, the trace it produces, and how the probe catches it

**EW-001, runC `/proc/self/exe` overwrite.** The syscall trace is
`openat(AT_FDCWD, "/proc/self/exe", O_WRONLY)`. This one is not caught where you
would first reach for it. A kprobe on `security_file_open` misses it for two
reasons proven in this repo: `/proc/self/exe` is a magic symlink, so by the time
the LSM hook runs the VFS has already resolved the path to the target binary's
dentry, whose name is the binary, not `exe`; and a write-open of a running
executable is refused with `ETXTBSY` inside `do_dentry_open`, which runs
`get_write_access` before `security_file_open`. The tracepoint on `openat`
entry fires before either, on the userspace filename string, which is what Falco
does. The cost is a real evasion, in section 4.

**EW-002, Docker socket abuse.** Trace is `connect(fd, AF_UNIX,
"/var/run/docker.sock")`. The probe reads the `sockaddr_un` path in the kernel
and matches its basename against a set of runtime socket names. The rule then
requires the calling process to be inside a container, because host processes
talk to that socket constantly. On this run, 13 host-process connects to the
socket were correctly suppressed.

**EW-003, cgroup escape.** Trace is a write-open of `release_agent`,
`core_pattern`, `modprobe`, or `uevent_helper`. These are real files, not magic
symlinks, so `security_file_open` sees the true dentry name and matches it. The
rule fires on the write.

**EW-004 / EW-008, namespace ops.** `setns` and `unshare` at syscall entry. The
whole difficulty here is false positives, in section 3.

**EW-005, host mount.** `mount()` at syscall entry, with the source, target, and
filesystem type read from userspace. The adversary section covers the newer
`move_mount` API.

**EW-006, cross-container ptrace.** `ptrace(PTRACE_ATTACH, ...)` filtered in the
kernel to the write-class requests (`POKETEXT`, `SETREGS`, `ATTACH`, `SEIZE`, and
the like), so read-only debugging of your own process does not fire it.

**EW-007, capability anomaly.** A kprobe on `cap_capable`, which the kernel calls
on essentially every permission check, so the probe dedupes per container and
capability with an LRU map, and only reports a dangerous subset
(`CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH`,
`CAP_SYS_RAWIO`, `CAP_SYS_BOOT`). This is the noisiest detection, in section 3.

---

## 3. The false-positive story

550 events were suppressed on this run. The breakdown, straight from the counters:

| Filter | Events removed | Why |
|--------|----------------|-----|
| `runtime_container_init` | 516 | container creation does the same syscalls as an escape |
| `connect_host_process` | 13 | host processes use the runtime socket normally |
| `setns_host_process` | 11 | `setns` by a host process outside any container cgroup |
| `cap_privileged_container` | 10 | a privileged container using `CAP_SYS_ADMIN` is doing its job |

**The one that matters: `runtime_container_init`.** A single `docker run` on this
kernel produces roughly twenty `mount` calls plus `unshare` and `setns`, all from
`runc:[2:INIT]`, and all from *inside* the container's namespaces. Syscall for
syscall, that is identical to an attacker mounting the host filesystem. The naive
rule has a false positive on every container start.

Filtering on `comm == "runc"` alone is worthless, because a process name is
attacker-controlled. The filter is a conjunction: the process name is one a
runtime actually uses, **and** the container's entrypoint has not exec'd yet,
**and** the event is within a backstop window of the cgroup first being seen. The
load-bearing condition is the middle one. The handoff from runtime to workload is
a specific event, `runc:[2:INIT]` calling `execve` to become the container's
entrypoint, and it is observed in the same event stream. Once it happens, nothing
in that container is ever suppressed again, whatever it calls itself. The unit
test `TestRuntimeInitMountSuppressedThenNot` pins exactly this: a runc mount
during setup is suppressed, and an identical mount from a process still named
`runc:[2:INIT]` after the entrypoint exec fires EW-005.

**The honest non-zero: EW-007 had 2 false positives.** During the benign
workload, ordinary commands in a non-privileged container tripped `cap_capable`
on a watched capability twice. This is inherent to capability-based detection:
the kernel checks capabilities constantly, and a benign process occasionally
needs one. It is why EW-007 is medium severity and not high, and why the
capability probe is the one a real deployment would tune first. The number is
reported rather than filtered away to zero.

---

## 4. What the adversary got past

Three variants were run. One is covered, two are real misses, recorded here
rather than hidden.

**ADV-01, `move_mount` instead of `mount(2)`, caught.** The newer mount API can
attach a detached tree without ever calling `mount(2)`. The probe set includes a
tracepoint on `move_mount`, so this fired EW-005. This one is in the tool's
favor: a probe set that only watched `mount(2)` would have missed it.

**ADV-02, runtime socket through a renamed symlink, missed.** The connect probe
matches on the socket path string passed to `connect`. A process that symlinks
`/var/run/docker.sock` to `/tmp/harmless.sock` and connects to the symlink
presents a path that does not end in a known runtime socket name, so no alert
fires. Catching this needs resolving the socket to its target inode and matching
on that, which the current probe does not do. Real gap.

**ADV-03, a slow chain, missed at the chain level.** The correlation window is
fixed at 5 seconds. A `setns` followed 8 seconds later by an `execve` is never
linked, so no chain alert fires. The individual `setns` still alerts (EW-004), so
this is a downgrade in severity, not a blind spot: the steps are seen, the
narrative connecting them is lost. A sliding or adaptive window would help;
unbounded state would not, because that is a memory-exhaustion vector an attacker
controls directly.

---

## 5. Overhead

The headline is the per-syscall probe cost, measured with a CPU-bound
microbenchmark rather than raw HTTP throughput. The reason is honest: on the
Docker Desktop VM used here, run-to-run variance on a 20-second throughput sample
reached 20 to 48 percent, which is larger than the effect being measured. A
single throughput sample showed the agent making the workload *faster*, which is
nonsense and a sign the measurement was noise. So the primary number comes from a
tight loop of `openat` calls, self-timed on one monotonic clock, with the agent
toggled off and on in paired rounds so the slow baseline drift cancels in the
subtraction.

| Metric | Value |
|--------|-------|
| Bare `openat` | 674 ns |
| `openat` with the agent attached | ~1,169 ns |
| **Probe cost per hooked `openat`** | **+495 ns (+73.5%)** |
| Agent's own CPU under a 24-opens-per-request HTTP load | **0.61%** |
| HTTP throughput delta | within VM noise, reported directional only |

Read this correctly. The +495 ns is the cost the `openat` tracepoint plus the
`security_file_open` kprobe add to a *hooked* syscall, on an open-heavy tight
loop. `openat` is hooked globally because that is where the runC `/proc/self/exe`
detection lives, so this is the agent's most expensive probe on its most
frequent syscall, which is the worst case worth quoting. Under a realistic
workload the agent's userspace process held at 0.61% CPU. The number a team
should take away is that the file-open probes are the ones to watch on an
open-heavy service, and everything else is cheap.

---

## 6. What the eBPF verifier rejected, and what it taught

This is the part that only shows up when you actually write the kernel side.

**Unbounded memory access on a masked index.** The socket-path suffix match
indexed a per-CPU scratch buffer with a computed offset, bounded with `& 127`.
The verifier rejected it: after the mask, the compiler zero-extends the index
(`<<32 >>32`) to build a 64-bit pointer offset, which widens the proven range
back to full `u32` and the load reads as unbounded. An explicit
`if (idx >= SIZE) return` in front of the access did not help either, for the
same extension reason. The fix was to rewrite the match so every array index is a
compile-time constant after `#pragma unroll`: a fixed outer scan position and a
fixed inner byte offset, so `s[p + j]` resolves to `s[<const>]`, which the
verifier accepts without a range argument. That is the reliable pattern for
variable-length string matching in BPF, and it is why `ends_with` looks the way
it does.

**512-byte stack limit.** The 424-byte event struct cannot be a stack local
alongside a 256-byte path-building scratch buffer. Events are reserved directly
in the ring buffer with `bpf_ringbuf_reserve` and written in place, and the path
scratch lives in a per-CPU array map, not on the stack.

**No unbounded loops.** Reconstructing a path from a dentry chain is naturally a
`while (dentry != parent)` walk, which the verifier rejects. It is written as a
`#pragma unroll` bounded to a fixed depth, which means paths deeper than that
limit come out truncated. That is a real detection limitation, in the known
limitations list, not a bug.

**The ETXTBSY discovery.** Writing the EW-001 detection is where the ordering of
`get_write_access` and `security_file_open` inside `do_dentry_open` stopped being
trivia and became the reason a whole detection approach did not work. Confirming
it took one line: `open("/proc/self/exe", O_WRONLY)` returns `ETXTBSY`, so the
LSM hook never runs, so the detection had to move to the syscall entry.

---

## 7. What to tell a team acting on this

Run it as an early-warning tripwire, not a wall. It catches the eight escape
primitives above at the moment the syscall happens, with the container resolved,
at a latency measured in tens to hundreds of microseconds, and it will not drown
you in false positives on container churn because the runtime-init filter closes
on the entrypoint exec. Turn the capability probe (EW-007) down or off first if
your workloads are capability-heavy; it is the one detection with a measured
false-positive rate. Know its two open gaps: a socket reached through a symlink
and an escape paced slower than five seconds. And remember it is detection only,
so pair it with something that can actually deny, because escapewatch tells you
the breakout is happening, it does not stop it.
