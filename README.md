# escapewatch

![escapewatch console: the agent detecting all eight escape techniques in real time, each with its container, probe, and syscall-to-alert latency](docs/hero.png)

A tool I built that watches for container escapes from inside the Linux kernel
using eBPF. Instead of reading logs after the fact, it sees the syscall as it
happens.

It looks for 8 escape techniques, like the runC `/proc/self/exe` overwrite,
Docker socket abuse, and cgroup `release_agent` breakouts. On a test run against
a real 6.10 kernel it caught all 8, with a median of 48 microseconds from syscall
to alert. It only detects, it doesn't block. I used AI to help write the eBPF and
Go code.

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

- **The kernel tags each event with its container.** Looking it up later in
  `/proc` fails when the escape process exits fast, so the probe reads the
  container id from the cgroup path right when the syscall happens.
- **Filtering happens in the kernel.** Only events that already look suspicious
  get sent to userspace, which keeps the overhead low.
- **Startup noise was the hardest part.** A single `docker run` does about 20
  mounts plus `unshare` and `setns`, which look exactly like an escape. I treat
  everything before the container's first real `execve` as setup and everything
  after as live. That dropped 516 startup events and still caught every escape.
  More in [FINDINGS.md](FINDINGS.md).
- **Latency uses one clock.** The kernel and the agent both timestamp with
  `CLOCK_MONOTONIC`. My first version mixed two clocks and showed 37 ms for
  everything, which turned out to be just the offset between them.

## Overhead

- About 495 ns added per `openat` in the worst case (a benchmark that only opens files)
- 0.61% CPU under a real file-serving HTTP load

## Known limitations

- It detects, it doesn't block. Blocking needs LSM BPF, which my test kernel didn't have enabled.
- A symlink pointing at `docker.sock` gets past the socket rule, since it matches the path, not the inode.
- Escape steps more than 5 seconds apart don't get linked into a chain (each step still alerts on its own).
- The capability rule (EW-007) is noisy: 2 false positives on normal activity.
- gVisor, Kata and Firecracker aren't covered.
- Very deep file paths get cut off because eBPF limits loops.
- The agent runs privileged and isn't hardened, so killing it stops detection.
- Only tested on Linux 6.10 (aarch64).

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

## Read more

- [docs/SPEC.md](docs/SPEC.md): what it does and the event schema
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): design choices, like why Go over Rust
- [FINDINGS.md](FINDINGS.md): results, false positives, and the misses

## About the AI

I used AI to help write the eBPF C and the Go, mostly to get past verifier
errors. Nothing in the detection path calls a model.
