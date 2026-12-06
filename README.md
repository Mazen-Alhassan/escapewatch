# escapewatch

![escapewatch console: the agent detecting all eight escape techniques in real time, each with its container, probe, and syscall-to-alert latency](docs/hero.png)

Watches for container escapes from inside the Linux kernel with eBPF, so it sees
the syscall as it happens instead of reading a log after the fact. It has probes
for eight techniques, including the runC `/proc/self/exe` overwrite, Docker
socket abuse from inside a container, and cgroup `release_agent` breakouts. On a
scripted run against a live 6.10 kernel it caught all eight and named the
container each one came from. It also raised two false positives, both on the
capability probe, which is the noisy one by nature. Median latency from syscall
to alert is 48 microseconds. It detects, it doesn't block. AI helped write the
eBPF and the Go; it isn't part of the runtime.

<p align="center">
  <img src="docs/detect.gif" alt="live split-pane view: escape techniques running on the left, escapewatch detecting them in real time on the right" width="900">
</p>

## Quick start

The report and the hero regenerate from the committed results without a kernel:

```
python3 -m venv .venv && . .venv/bin/activate
pip install playwright pillow
make test            # unit tests for rules, correlation, enrichment; no kernel needed
make report          # rebuild docs/report.html from data/results.json
```

A full detection run needs Docker and a real Linux kernel (Docker Desktop
provides one on macOS; CI runs it natively):

```
make bpf             # compile the CO-RE eBPF object (uses a pinned clang container)
make build           # build the agent, the trigger helper, and the benchmark
make run             # agent up, benign baseline, every escape, adversary pass -> data/results.json
make bench-run       # attach the overhead numbers to data/results.json
make hero            # results.json -> the console-screenshot hero at docs/hero.png
```

`make run` stands up the agent against the host kernel, runs a benign baseline
followed by one phase per escape technique and a set of adversary variants, then
tears everything down. It asserts the kernel dropped zero ring-buffer events and
records it if it did not.

## What it detects

Eight real escape primitives. Each is a probe plus a rule, and each has a
reproducible trigger in `demos/` and a measured false positive count against a
benign baseline.

| Technique | Probe | How it is caught |
|-----------|-------|------------------|
| runC `/proc/self/exe` overwrite | `openat` tracepoint | write-open of `/proc/*/exe`, matched at syscall entry |
| Docker socket abuse | `connect` tracepoint | connect to a runtime socket from inside a container |
| cgroup `release_agent` escape | `security_file_open` kprobe | write-open of `release_agent`, `core_pattern`, `modprobe`, `uevent_helper` |
| namespace breakout | `setns` tracepoint | namespace switch from a container |
| host filesystem mount | `mount` + `move_mount` | mount from inside a container |
| cross-container ptrace | `ptrace` tracepoint | write-class ptrace request |
| capability anomaly | `cap_capable` kprobe | dangerous capability used in a non-privileged container |
| namespace creation | `unshare` tracepoint | new namespace from a container |

Plus a small correlation engine that raises severity when steps form a chain, for
example a `setns` immediately followed by an `execve`.

## How it works

The agent has a kernel half and a userspace half, and the boundary between them
is the point of the whole project.

```
  USER SPACE  (Go, cilium/ebpf)
  ┌────────────────────────────────────────────────────────────┐
  │  loader   reads events from the ring buffer, stamps recv time │
  │  enrich   cgroup id -> container id -> name, image, pod        │
  │  rules    one event -> alert, plus the false-positive filters │
  │  correlate  windowed state machine -> chain alerts            │
  │  export   NDJSON, live console, results.json                  │
  └───────────────────────▲──────────────────────────────────────┘
                          │ ring buffer (fixed 424-byte events, ordered)
  ════════════════════════╪══════════════════════════════ kernel boundary
                          │
  KERNEL SPACE  (CO-RE eBPF, one object, relocated at load)
  ┌───────────────────────┴──────────────────────────────────────┐
  │  tracepoints:  mount move_mount setns unshare ptrace connect  │
  │                openat openat2 execve chroot pivot_root        │
  │  kprobes:      security_file_open   cap_capable               │
  │  each probe decides in-kernel whether an event is interesting │
  │  and reads the container id off the task before emitting      │
  └────────────────────────────────────────────────────────────────┘
```

Four design decisions do most of the work. Each one is explained below in plain
terms first, then in the detail that makes it true.

**1. The kernel figures out which container an event came from, not userspace.**

Every alert needs to name its container. The obvious way is to report a process
ID and look it up afterward in `/proc/<pid>/cgroup`. That approach fails on the
events that matter most: an escape process often exits before the lookup runs,
and a critical alert with no container attached to it is close to useless.

So the probe reads the container identity inside the kernel instead. It walks the
task's cgroup path, `task -> cgroups -> dfl_cgrp -> kn -> name`, using CO-RE
relocations so the walk works against whatever kernel is running. The container
id is copied out at the moment the syscall happens, so the attribution survives
even if the process dies an instant later.

**2. Only events that already look interesting cross into userspace.**

Each probe decides, in the kernel, whether an event is worth reporting before it
writes anything to the ring buffer. Nothing is sent up to userspace just to be
filtered out there. That single rule is the reason the overhead stays small
enough to be worth measuring.

**3. Telling a real escape apart from container startup is the hard part.**

A container runtime runs the same syscalls an escape does while it is starting a
container. A single `docker run` performs about twenty mounts plus `unshare` and
`setns`, all from inside the container's namespaces, so they look identical to a
breakout.

The filter that separates the two keys on a real event, the entrypoint `execve`
that marks the end of container setup, rather than on a process name, which an
attacker can set to anything. Before that `execve`, runtime activity is treated
as setup; after it, the container is live and nothing in it is suppressed again.
On the committed run this dropped 516 startup events and let every real escape
through. The full story, including the gap that remains, is in
[`FINDINGS.md`](FINDINGS.md).

**4. Detection latency is measured against a single clock.**

The kernel timestamps each event with `bpf_ktime_get_ns`. The agent stamps the
arrival time with the same clock, `CLOCK_MONOTONIC`, the instant it pulls the
event off the ring buffer and before any enrichment runs. The gap between the two
stamps is the syscall-to-userspace latency.

Reading and processing run on separate goroutines, so a slow container-runtime
lookup on one event cannot inflate the measured latency of the next. An earlier
version compared the kernel clock against wall-clock time and reported 37
milliseconds for everything, which turned out to be the offset between two
different clocks, not any work the agent was doing.

## Overhead

Measured with a CPU-bound `openat` microbenchmark. HTTP throughput was useless
here: the shared VM swings more run-to-run than the agent costs, enough that one
sample showed it making the workload faster. The paired off-on loop cancels that.

- The `openat` tracepoint plus the `security_file_open` kprobe add about **495 ns
  to each hooked `openat`**. That's the worst case, since `openat` is hooked
  globally for the runC detection and this test does nothing but open files.
- Under a real file-serving HTTP load the agent held at **0.61% CPU**.

So: watch the file-open probes on an open-heavy service, the rest are cheap.

## Known limitations

This is the part that gets asked about, so it is grouped by what each limitation
means for you: gaps an attacker could use, things the tool does not try to do,
and constraints of how it runs.

### Gaps an attacker could exploit

- **A runtime socket reached through a symlink slips past EW-002.** The Docker
  socket probe matches on the path a process passes to `connect`. Point a symlink
  with a harmless name at `docker.sock`, connect to the symlink, and the path no
  longer matches a known socket name, so no alert fires. Closing this means
  resolving the socket to its real inode, which the probe does not do yet. The
  adversary pass demonstrates the miss.
- **An escape paced slowly slips past correlation.** The window that links
  multi-step escapes is fixed at 5 seconds. A `setns` followed 8 seconds later by
  an `execve` is never joined into a chain. The individual steps still alert, so
  this lowers the severity of the report rather than blinding it. Also shown in
  the adversary pass.

### Things it does not try to do

- **Detection only, no prevention.** It watches and alerts. It does not deny a
  syscall or kill a process. Blocking would need an LSM BPF hook with a deny path,
  and the kernel this was built on does not list `bpf` among its active LSM
  modules, so that mode could not be built here. It is left out rather than
  stubbed to look present.
- **VM-isolated runtimes are out of scope.** gVisor, Kata, and Firecracker
  intercept syscalls before the host kernel ever sees them, so a host-side probe
  watches the sandbox, not the workload inside it. Those runtimes have a different
  escape surface that this tool does not cover.
- **The agent itself is a single point of failure.** It runs privileged and is
  not hardened. An attacker who manages to kill the agent stops the detection.

### How it runs

- **The capability probe (EW-007) has real false positives.** It raised 2 on the
  benign baseline. The kernel checks capabilities constantly during normal work,
  so a `cap_capable` probe will occasionally fire on legitimate activity. That is
  why EW-007 is medium severity and is the first detection a real deployment would
  tune down.
- **Deep file paths are reconstructed only partway.** The eBPF verifier does not
  allow unbounded loops, so the walk that rebuilds a file's path from its dentry
  chain is unrolled to a fixed depth. A path deeper than that limit comes out
  truncated.
- **It depends on the kernel version.** Tested on Linux 6.10.14 aarch64 with BTF
  present. The probes use stable tracepoints and kprobes on `security_*` hooks,
  but the CO-RE field reads depend on struct layouts that BTF resolves when the
  program loads. An untested kernel can attach cleanly and still need its fields
  checked.

## Layout

```
bpf/            the CO-RE eBPF probes (escapewatch.bpf.c) and vmlinux.h
agent/
  model/        the locked event and alert schema as Go types
  loader/       loads the object, attaches probes, owns the ring buffer
  enrich/       cgroup id -> container metadata, with an LRU and negative caching
  rules/        per-event detection and the false-positive filters
  correlate/    windowed multi-step chain detection
  export/       NDJSON, live console, results.json, timeline
cmd/escapewatch/  the agent entrypoint
demos/          the trigger helper, benign workload, orchestrator, benchmark
report/         results.json -> report.html -> hero.png, and the live GIF
docs/           SPEC, ARCHITECTURE, report.html, hero.png, detect.gif
tests/          notes; the unit tests live next to the code they cover
```

## Where to read more

- [`docs/SPEC.md`](docs/SPEC.md), what it does, the locked event schema, the non-goals
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), the design arguments, including why Go over Rust
- [`FINDINGS.md`](FINDINGS.md), what this run found, the false positive story, the adversary misses, and the verifier lessons

## A note on the AI

AI helped write the eBPF C and the Go, which is a fair use of it: eBPF is
genuinely hard, and the verifier rejects programs for reasons that take a while
to spot, so pasting it a rejection and getting a fix back saves real time.
Nothing in the detection path calls a model. The point of the project is that it
works at the kernel boundary, which isn't something you can fake.
