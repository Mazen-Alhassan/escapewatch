# escapewatch spec

Written before any code. The event schema in section 4 is the contract every
module builds against, so it's pinned down here.

---

## 1. What it does

escapewatch is a runtime agent that watches for container escapes from inside the
Linux kernel with eBPF. It hooks the syscalls and LSM points a breakout has to go
through, enriches each event with the
container it came from, correlates multi-step sequences, and emits alerts.

It observes. It does not block.

## 2. Inputs and outputs

**Input.** A running Linux kernel with BTF (`/sys/kernel/btf/vmlinux`) and a container
runtime whose cgroup paths are readable. No configuration file is required to run; the
agent discovers its own environment. Detection rules are compiled in, not user-supplied.

**Outputs.**

| Output | Path | Purpose |
|---|---|---|
| Alert stream | stdout, NDJSON | one JSON object per line, per alert, for piping to a collector |
| Live console | stderr, TTY | human-readable colored stream for the demo and for operators |
| Run summary | `data/results.json` | full run record: every alert, per-probe counters, benign baseline, overhead |
| Report | `docs/report.html` | rendered from `results.json` |
| Hero image | `docs/hero.png` | screenshot of the report, regenerated whenever numbers change |

The agent never writes to a network socket and never phones home. `results.json` is the
only artifact a reviewer needs in order to see what a run found.

## 3. Techniques in scope

Eight escape primitives. Each is one or more probes plus a rule. MITRE IDs are given
where a mapping exists; `T1611` is Escape to Host.

| ID | Technique | Primary probe | MITRE | Severity |
|---|---|---|---|---|
| EW-001 | runC `/proc/self/exe` overwrite (CVE-2019-5736 family) | `security_file_open` kprobe + `openat` | T1611 | critical |
| EW-002 | Docker socket abuse from inside a container | `sys_enter_connect` | T1610 | critical |
| EW-003 | cgroup v1 `release_agent` escape | `security_file_open` kprobe | T1611 | critical |
| EW-004 | Namespace breakout via `setns` | `sys_enter_setns` | T1611 | high |
| EW-005 | Host filesystem mount from a container | `sys_enter_mount` | T1611 | high |
| EW-006 | Cross-container `ptrace` injection | `sys_enter_ptrace` | T1055 | high |
| EW-007 | Capability anomaly (use of a capability outside the container's declared set) | `cap_capable` kprobe | T1611 | medium |
| EW-008 | Namespace creation via `unshare` | `sys_enter_unshare` | T1611 | medium |

Supporting probes that do not raise alerts alone but feed enrichment and correlation:
`sys_enter_execve` (process lineage), `sys_enter_chroot`, `sys_enter_pivot_root`.

### Correlation chains

Some escapes are only suspicious as a sequence. A chain fires at a higher severity than
any of its steps.

| ID | Chain | Window | Severity |
|---|---|---|---|
| EW-C01 | `unshare(CLONE_NEWNS)` then `mount` then `chroot`/`pivot_root` | 5s | critical |
| EW-C02 | `setns` then `execve` | 5s | critical |
| EW-C03 | `mount` of a host path then `execve` of a binary under that path | 5s | critical |

## 4. Event schema (locked)

Two record types cross the kernel boundary and the module boundaries: `Event` and
`Alert`. The kernel emits a fixed-size C struct; userspace decodes it into `Event`,
enriches it, and rules produce `Alert`.

### 4.1 Kernel event (the wire format)

Fixed size, no pointers, little-endian, written to a `BPF_MAP_TYPE_RINGBUF`. Character
arrays are NUL-padded. Total 328 bytes.

```c
struct event {
    __u64 ts_ns;            // bpf_ktime_get_ns(), monotonic
    __u64 cgroup_id;        // bpf_get_current_cgroup_id()
    __u64 caps_effective;   // cred->cap_effective, CO-RE read
    __u64 arg_u64_a;        // probe-specific numeric argument
    __u64 arg_u64_b;        // probe-specific numeric argument
    __u32 pid;              // task->pid   (kernel view, host pid namespace)
    __u32 tgid;             // task->tgid
    __u32 ppid;             // real_parent->tgid
    __u32 uid;
    __u32 gid;
    __u32 probe_id;         // enum probe_id
    __u32 mnt_ns;           // mount namespace inum
    __u32 pid_ns;           // pid namespace inum
    __u32 net_ns;           // net namespace inum
    __s32 retval;           // -1 when unknown at entry
    __u8  comm[16];
    __u8  cgroup_name[72];  // kernfs node name, holds a 64-char container id
    __u8  path[192];        // probe-specific string: path, socket path, or filename
};
```

Rationale for the fields that are not obvious:

- `cgroup_name` is read in the kernel, not userspace. A short-lived escape process can
  exit before userspace gets to `/proc/<pid>/cgroup`, which would lose attribution
  exactly on the events that matter most. Reading `task->cgroups->dfl_cgrp->kn->name`
  via CO-RE means attribution survives the process.
- The three namespace inums are what make "escaped" meaningful. A process whose `mnt_ns`
  differs from its own container's baseline has moved.
- `retval` is `-1` for entry probes. A failed escape attempt is still an escape attempt,
  so the agent alerts on attempt, not on success.

### 4.2 Enriched event (userspace)

```json
{
  "ts": "2026-08-17T14:22:31.481922Z",
  "ts_ns": 884213004417,
  "probe": "connect",
  "pid": 41207,
  "tgid": 41207,
  "ppid": 41190,
  "uid": 0,
  "comm": "curl",
  "path": "/var/run/docker.sock",
  "args": { "family": "AF_UNIX" },
  "namespaces": { "mnt": 4026532567, "pid": 4026532570, "net": 4026532573 },
  "caps_effective": "0x00000000a80425fb",
  "in_container": true,
  "container": {
    "id": "943e4484a0d0993ef0cb56c90c1b08d630e7dc9fc5cb300147af4771e7721e2b",
    "short_id": "943e4484a0d0",
    "name": "payments-api",
    "image": "alpine:3.20",
    "runtime": "docker",
    "privileged": false,
    "pod": { "name": null, "namespace": null }
  }
}
```

`container` is `null` when the event came from a host process. `pod` fields are `null`
outside Kubernetes. Absent metadata is `null`, never an empty string, so a reviewer can
tell "not in Kubernetes" from "lookup failed".

### 4.3 Alert

```json
{
  "alert_id": "EW-002-000004",
  "ts": "2026-08-17T14:22:31.481922Z",
  "technique_id": "EW-002",
  "technique": "Docker socket abuse from inside a container",
  "mitre": "T1610",
  "severity": "critical",
  "rule": "connect_docker_socket",
  "kind": "single",
  "detect_latency_us": 118.4,
  "container": { "...": "as above" },
  "events": [ { "...": "the enriched events that produced this alert" } ],
  "chain": null,
  "notes": []
}
```

For `kind: "chain"`, `chain` carries the chain id, the ordered step names, and the
observed span:

```json
"chain": { "id": "EW-C01", "steps": ["unshare", "mount", "chroot"], "span_ms": 41.2 }
```

`detect_latency_us` is measured from the kernel `ts_ns` on the event to the moment the
rule produced the alert in userspace. It is the number the README quotes, so it is
defined precisely here: it excludes output serialization and excludes enrichment cache
misses that required a runtime API call, both of which are reported separately.

## 5. Non-goals

Stated as explicitly as the goals, because the boundary is the interesting part.

- **No prevention.** escapewatch does not deny a syscall, kill a process, or pause a
  container. Doing so requires an LSM BPF hook with a deny return path. The kernel this
  was built and tested on does not expose `bpf` in its active LSM list, so enforcement
  was not implementable here and is not stubbed out to look implemented.
- **No VM-isolated runtimes.** gVisor, Kata, and Firecracker intercept syscalls before
  the host kernel sees them, so host-side tracepoints observe the sandbox, not the
  workload. Their escape surface is different and out of scope.
- **No image or supply chain scanning.** Runtime only.
- **No cross-host correlation.** One agent, one kernel, no aggregation layer.
- **Not a hardened agent.** The userspace process is a single point of failure. It runs
  privileged, and an attacker who can kill it stops detection. There is no watchdog.
- **No Windows containers.**

## 6. Success criteria

The build is done when all of these hold, measured and committed rather than asserted:

1. Every one of the eight techniques has a trigger in `demos/` that reproduces the
   primitive, and the agent detects it.
2. Every probe has a measured false positive count against a benign baseline workload,
   including the ones where that count is not zero.
3. Overhead under a load-generating web workload is measured with and without the agent,
   reporting CPU and p50/p99 latency, using whatever numbers come out.
4. The adversary pass is run and every technique it got past the agent is written down.
5. `make all` regenerates `results.json`, the report, and the hero from a clean tree.

## 7. Tested environment

| | |
|---|---|
| Kernel | 6.10.14 (`aarch64`), BTF present |
| Runtime | Docker 28.4.0, cgroup v2 unified |
| Go | 1.26 |
| BPF LSM | not available, see non-goals |

Kernel version dependence is real. The probe set uses raw syscall tracepoints and
kprobes on `security_*` helpers, all of which are stable across 5.8+, but the CO-RE
field reads depend on struct layouts that BTF resolves at load time. Untested kernels
may load and attach fine and still need field-level verification.
