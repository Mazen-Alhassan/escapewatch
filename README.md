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

You don't need a kernel to run the tests or rebuild the report:

```
python3 -m venv .venv && . .venv/bin/activate
pip install playwright pillow
make test
make report
```

For a full run you need Docker and a real Linux kernel (Docker Desktop works on Mac):

```
make bpf         # compile the eBPF code
make build       # build the agent and the test tools
make run         # run a normal workload, then every escape, and save the results
make bench-run   # measure the overhead
make hero        # regenerate the screenshot
```

## What it detects

8 escape techniques. Each one has a script in `demos/` that triggers it, so you
can reproduce every result.

| Technique | Hook | Fires when |
|-----------|------|------------|
| runC `/proc/self/exe` overwrite | `openat` | something opens `/proc/*/exe` to write to it |
| Docker socket abuse | `connect` | a container connects to the Docker socket |
| cgroup `release_agent` escape | `security_file_open` | a container writes to `release_agent`, `core_pattern`, `modprobe` or `uevent_helper` |
| Namespace breakout | `setns` | a container switches namespaces |
| Host filesystem mount | `mount`, `move_mount` | a container mounts something |
| Cross-container ptrace | `ptrace` | a container tries to write into another process |
| Capability abuse | `cap_capable` | a normal container uses a dangerous capability |
| Namespace creation | `unshare` | a container creates a new namespace |

It also raises the severity when steps happen together, like a `setns` right
before an `execve`.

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

Each event gets tagged with its container inside the kernel. If you look it up
afterward in `/proc`, the process might already be gone.

Filtering happens in the kernel too, so only suspicious stuff gets sent up to
the agent. That's what keeps it cheap.

The hardest part was startup noise. `docker run` does about 20 mounts plus
`unshare` and `setns`, which look just like an escape. So I ignore everything
before the container's first real `execve` and watch everything after it. That
filtered out 516 startup events without missing a single escape. More in
[FINDINGS.md](FINDINGS.md).

For latency, the kernel and the agent use the same clock. My first version used
two different clocks and every alert showed 37 ms, which was just the gap
between the clocks.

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
