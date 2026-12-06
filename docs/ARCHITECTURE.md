# escapewatch architecture

Why the design is the way it is, not a tour of the code. Where a choice has a real
cost, I've named it.

---

## 1. Stack decision

**Went with Go and `cilium/ebpf`.** Also looked at Rust + `aya` and C + libbpf.

`cilium/ebpf` is pure Go, no cgo dependency on libbpf, so the agent is one static
binary that cross-compiles without a Linux toolchain on the host. That mattered here
because I was building on macOS, and being able to build the Go side natively and only
containerize the clang step kept the loop fast. The BPF C compiles once into a CO-RE
object that gets embedded in the binary, so the binary carries its own kernel programs
and relocates them against the running kernel's BTF at load. One binary, many kernels,
no `linux-headers` on the target.

Rust + `aya` would have been the flashier answer and is a nicer library in places (its
logging beats hand-rolled ring buffer plumbing). I passed on it for a boring reason: the
neighbors here, Falco, Tetragon, Cilium itself, are all Go, so when a verifier rejection
or a CO-RE relocation blows up, the prior art I'd be reading is Go-adjacent. When the
hard part is the kernel, not the language, picking the language with more examples aimed
at the same kernel problems wins.

C + libbpf for userspace was an easy no. The userspace half is string parsing, HTTP to
the runtime, a cache, and JSON, so writing it in C would be picking the hard language for
the easy half of the job.

**What it costs.** `cilium/ebpf` isn't the full libbpf skeleton. Global-variable
rewriting is more manual and there's no automatic `struct_ops`. Neither is needed here.

## 2. Module boundaries

```
cmd/escapewatch          CLI. Parses flags, owns process lifetime and signal handling.
  │
  ├── agent/loader       Loads the CO-RE object, attaches probes, owns the ring buffer.
  │                      The only package that imports cilium/ebpf.
  │                      Out: chan model.Event
  │
  ├── agent/model        The locked schema as Go types. Imports nothing internal.
  │                      Every other package depends on this and it depends on none.
  │
  ├── agent/enrich       cgroup id -> container metadata. Owns the LRU and the runtime
  │                      client. In: model.Event  Out: model.Event with .Container set
  │
  ├── agent/rules        Stateless per-event evaluation plus FP filters.
  │                      In: model.Event  Out: []model.Alert
  │
  ├── agent/correlate    Windowed state machine over events, emits chain alerts.
  │                      In: model.Event  Out: []model.Alert
  │
  ├── agent/export       NDJSON writer, TTY console writer, results.json assembler.
  │
  └── agent/bench        Overhead measurement. Imports none of the above.
```

The dependency graph is a tree rooted at `model`. `loader` does not know rules exist;
`rules` does not know eBPF exists. That is what makes the rule and correlation logic
testable on a Mac with no kernel, which is why `make test` needs no Docker.

### The pipeline

```
  kernel probe ──▶ ringbuf ──▶ loader ──▶ enrich ──▶ ┬─▶ rules ─────┬─▶ export
                                                     └─▶ correlate ─┘
```

Enrichment sits before both consumers because both need container identity, and doing it
once per event rather than once per consumer keeps the runtime API call count down.

Rules and correlation run in sequence on the same goroutine rather than in parallel. The
throughput is not the constraint (see section 6), and a single ordered consumer means
correlation sees events in the order the kernel produced them, which a fan-out would not
guarantee without resequencing.

## 3. Kernel side

### Probe selection: tracepoints where possible, kprobes where necessary

Raw syscall tracepoints (`sys_enter_*`) are stable ABI and cheap. They are used for
`mount`, `setns`, `unshare`, `ptrace`, `connect`, `execve`, `chroot`, `pivot_root`.

Two detections cannot use them:

- **File writes** (`/proc/self/exe`, `release_agent`). Watching `openat` means matching
  on a userspace-supplied path string, which is trivially defeated by relative paths,
  symlinks, or a `chdir` first. Hooking `security_file_open` instead gives a `struct
  file *`, and the path is reconstructed from the kernel's own dentry, after resolution.
  The kprobe is the more expensive option and it is the correct one.
- **Capability checks** (`cap_capable`). There is no syscall for "used a capability".

### Getting container identity in the kernel

The naive approach emits a PID and resolves it in userspace by reading
`/proc/<pid>/cgroup`. This loses the events that matter most: an escape process can be
gone before the reader gets there, and an unattributed critical alert is close to
useless.

Instead the probe walks, with CO-RE relocations:

```
bpf_get_current_task()
  -> task->cgroups                  (struct css_set *)
  -> ->dfl_cgrp                     (struct cgroup *, the cgroup v2 unified cgroup)
  -> ->kn                           (struct kernfs_node *)
  -> ->name                         (const char *, the directory name)
```

For Docker on cgroup v2 that name is the full 64-character container ID. Copying it in
the kernel costs 72 bytes per event and makes attribution independent of process
lifetime. This is the single most important design decision on the kernel side.

`bpf_get_current_cgroup_id()` is also emitted, as a stable numeric key for the userspace
cache, since it is cheaper to hash than a 72-byte string.

### Verifier constraints that shaped the code

These are not incidental; they changed the structure.

- **No unbounded loops.** Path reconstruction from a dentry chain is naturally a
  `while (dentry != parent)` walk. The verifier rejects it. The walk is written as a
  `#pragma unroll` bounded to a fixed depth, which means paths deeper than that limit are
  truncated. That is a real detection limitation and it is in the limitations list, not
  hidden.
- **512 byte stack limit.** The 328-byte event struct cannot be a stack local alongside
  scratch space for path building. Events are reserved directly in the ring buffer
  (`bpf_ringbuf_reserve`) and written in place, and path scratch lives in a per-CPU array
  map rather than on the stack.
- **No pointer arithmetic on unchecked values.** Every `bpf_probe_read_kernel` result is
  checked before use, which is why the probe code has an early-return after each read
  rather than a single happy path.

### Ring buffer over perf buffer

`BPF_MAP_TYPE_RINGBUF` (5.8+) is used rather than `PERF_EVENT_ARRAY`. It preserves event
ordering across CPUs, which correlation depends on, and it does not require a per-CPU
buffer allocation. 256KB, sized in section 6.

## 4. Enrichment

The hard part of the project, as predicted by the spec.

```
event.cgroup_name ──▶ extract 64-hex container id
                          │
                          ├─ LRU hit ──▶ metadata
                          │
                          └─ miss ──▶ Docker API (unix socket, /containers/<id>/json)
                                          │
                                          ├─ found ──▶ name, image, privileged, labels
                                          │              │
                                          │              └─ k8s labels present?
                                          │                   ──▶ pod name + namespace
                                          └─ not found ──▶ negative cache entry
```

Design points:

- **Negative caching is required.** Without it, every event from a host process, or from a
  container that has already been removed, becomes an API call. Under an escape burst
  that is a self-inflicted denial of service on the runtime. Negative entries expire
  faster than positive ones because a container id that was unknown may become known.
- **The cache is keyed on `cgroup_id`, not container id.** The numeric key avoids hashing
  a string per event on the hot path. Container id is stored in the value.
- **cgroup path shapes differ by runtime.** `/docker/<id>` for Docker,
  `/kubepods/besteffort/pod<uid>/<id>` for kubelet, `/system.slice/docker-<id>.scope` for
  systemd cgroup drivers. The extractor matches on "a 64-character hex run anywhere in
  the path" rather than enumerating shapes, which is why it works across all three
  without a runtime-specific branch. Cost: a 64-hex directory name that is not a
  container would be misread as one. In practice nothing else names directories that way.
- **PID namespace translation is deliberately not done.** The kernel reports host-view
  PIDs. Translating to the container's view requires reading `/proc/<pid>/status`
  `NSpid`, which reintroduces the process-lifetime race the kernel-side cgroup read was
  designed to avoid. Host PIDs are reported and the field is documented as host-view.

## 5. Rules, false positives, and correlation

### Rules are stateless, filters are explicit

Each rule is a function of one enriched event. If a rule needs history, it belongs in
correlation instead. This keeps the false positive story per-probe legible: a rule either
fires on an event or it does not, and any suppression is a named filter with a reason.

The filters that exist are documented in `FINDINGS.md` with their measured effect. The
significant one:

**`setns` and `unshare` fire during legitimate container startup.** `runc` calls both as
part of creating a container, which is exactly the syscall pattern a breakout produces.
Filtering on `comm == "runc"` alone is not sufficient because an attacker controls their
own process name. The filter is a conjunction: the process is in the runtime's own cgroup
(not a workload cgroup), *and* its parent lineage reaches a known runtime binary, *and*
the event falls within a short window of that cgroup first being seen. An attacker would
have to already be executing as the runtime, in the runtime's cgroup, during container
creation, which is a materially harder position than simply renaming a binary.

### Correlation

A fixed-window state machine per `(cgroup_id, tgid)`. Each chain in the spec is a
sequence of probe ids with an ordering requirement and a window. Partial progress is held
in a bounded map with expiry; a chain that does not complete inside its window is
dropped, and the individual step alerts stand on their own.

**Known weakness, by construction.** The window is fixed at 5 seconds. An escape that
paces its steps slower than that is not correlated and is only ever reported as
individual medium-severity events. The adversary pass exercises this deliberately. A
sliding or adaptive window would help; unbounded state would not, because that is a
memory exhaustion vector an attacker controls.

## 6. Sizing and overhead

The ring buffer is 256KB. At 328 bytes per event that is roughly 800 events buffered.
The probe set is chosen so the steady-state rate is low: none of the eight primary probes
attach to a hot path. `openat` is the highest-frequency syscall in the set and it is
*not* attached; `security_file_open` is, and it is filtered in the kernel to a small path
set before any event is emitted.

That in-kernel filtering is the whole overhead story. The rule that keeps overhead low is
that the kernel emits an event only when a probe has already decided it is interesting.
Nothing is shipped to userspace to be filtered there. Measured numbers are in
`FINDINGS.md`.

The lost-event counter from the ring buffer is read and reported. A run that dropped
events says so, rather than quietly reporting fewer detections.

## 7. What a reviewer should read

| Question | File |
|---|---|
| what does it claim to do | `docs/SPEC.md` |
| what did it actually find | `FINDINGS.md` |
| what does the kernel side look like | `bpf/escapewatch.bpf.c` |
| how is a PID turned into a pod | `agent/enrich/` |
| what did it miss | `FINDINGS.md`, adversary section |
