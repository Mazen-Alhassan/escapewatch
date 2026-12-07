# escapewatch

Containers are supposed to keep a program boxed in. escapewatch watches the Linux kernel for the moment something tries to break out.

![escapewatch console: the agent detecting all eight escape techniques in real time, each with its container, probe, and syscall-to-alert latency](docs/hero.png)

## The result

- Catches **8 known container escape techniques**
- Caught all 8 on a test run against a real Linux 6.10 kernel
- **48 microseconds** (median) from the syscall to the alert
- Adds only **0.61% CPU** under a real web server load

It only detects, it doesn't block.

<p align="center">
  <img src="docs/detect.gif" alt="live split-pane view: escape techniques running on the left, escapewatch detecting them in real time on the right" width="900">
</p>

## What it catches

| Escape | Fires when |
|---|---|
| runC `/proc/self/exe` overwrite | something opens `/proc/*/exe` to write to it |
| Docker socket abuse | a container connects to the Docker socket |
| cgroup `release_agent` escape | a container writes to a kernel helper path |
| Namespace breakout | a container switches namespaces |
| Host filesystem mount | a container mounts something |
| Cross-container ptrace | a container tries to write into another process |
| Capability abuse | a normal container uses a dangerous capability |
| Namespace creation | a container creates a new namespace |

Each one has a script in `demos/` so you can reproduce it.

## How it works

1. Small eBPF programs hook into the kernel at the syscalls escapes rely on (mount, setns, ptrace, connect, and so on).
2. Each event gets tagged with its container right there in the kernel, and boring events get dropped before they leave it. That keeps it cheap.
3. A Go agent reads the events, looks up the container name and image, and checks them against the rules.
4. If steps happen together (like switching namespace and then running a program), the alert gets bumped up as a chain.

**Hardest part:** `docker run` itself does about 20 mounts and namespace changes that look exactly like an escape. So escapewatch ignores everything before a container's first real program starts. That filtered out 516 startup events without missing a single escape.

## Run it

Tests and the report don't need a kernel:

```
make test
make report
```

A full run needs Docker on Linux (Docker Desktop on Mac works):

```
make bpf && make build && make run
```

## Limitations

- Detects only, doesn't block
- The capability rule is noisy (2 false positives)
- A symlink to `docker.sock` gets past the socket rule
- Only tested on Linux 6.10 (arm64)

More detail in [FINDINGS.md](FINDINGS.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Built with

eBPF (C), Go, Docker, Linux

I used AI to help write the eBPF and Go code, mostly to get past verifier errors. Nothing in the detection itself calls a model.
