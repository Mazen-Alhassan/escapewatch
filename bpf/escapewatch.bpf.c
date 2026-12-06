// SPDX-License-Identifier: GPL-2.0
//
// escapewatch, kernel side.
//
// One rule: a probe only writes an event to the ring buffer once it's already
// decided the event is interesting. Nothing gets filtered in userspace. That's
// what keeps the overhead low.
//
// Struct fields are read through CO-RE, so the object loads against whatever
// BTF the running kernel has, not the headers it was built with.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

// ---------------------------------------------------------------------------
// Wire format. Must stay byte-identical to model.rawEvent on the Go side.
// ---------------------------------------------------------------------------

#define TASK_COMM_LEN 16
#define CGROUP_NAME_LEN 72
#define PATH_LEN 192
#define AUX_LEN 64
#define SCRATCH_SZ 256
#define MAX_PATH_DEPTH 12
#define MAX_NAME_LEN 40

struct event {
	__u64 ts_ns;
	__u64 cgroup_id;
	__u64 caps_effective;
	__u64 arg_u64_a;
	__u64 arg_u64_b;
	__u32 pid;
	__u32 tgid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u32 probe_id;
	__u32 mnt_ns;
	__u32 pid_ns;
	__u32 net_ns;
	__s32 retval;
	__u8 comm[TASK_COMM_LEN];
	__u8 cgroup_name[CGROUP_NAME_LEN];
	__u8 path[PATH_LEN];
	__u8 aux[AUX_LEN];
};

enum probe_id {
	PROBE_MOUNT = 1,
	PROBE_SETNS = 2,
	PROBE_UNSHARE = 3,
	PROBE_PTRACE = 4,
	PROBE_CONNECT = 5,
	PROBE_FILE_OPEN = 6,
	PROBE_CAP_CAPABLE = 7,
	PROBE_EXECVE = 8,
	PROBE_CHROOT = 9,
	PROBE_PIVOT_ROOT = 10,
	PROBE_MOVE_MOUNT = 11,
};

// ---------------------------------------------------------------------------
// Maps
// ---------------------------------------------------------------------------

// 512KB. At 424 bytes per event that buffers roughly 1200 events, which is
// far above the steady-state rate the in-kernel filters allow through.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 512 * 1024);
} events SEC(".maps");

// Path reconstruction scratch. The 512 byte program stack cannot hold a
// 424 byte event plus a 256 byte path buffer, so the buffer lives here.
struct scratch {
	__u8 buf[SCRATCH_SZ];
	__u8 name[MAX_NAME_LEN + 8];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

// Dedupe for cap_capable, which is called on essentially every permission
// check in the kernel. Without this the probe is a firehose. Keyed on
// cgroup id and capability so each container reports each capability once.
struct cap_key {
	__u64 cgroup_id;
	__u32 cap;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct cap_key);
	__type(value, __u64);
} cap_seen SEC(".maps");

// A ring buffer does not drop silently: bpf_ringbuf_reserve returns NULL when
// the buffer is full and the probe gives up. That give-up is counted here so a
// run that lost events reports it, instead of quietly showing fewer
// detections than actually happened.
#define STAT_RESERVE_FAIL 0
#define STAT_EMITTED 1

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

static __always_inline void stat_inc(__u32 key)
{
	__u64 *v = bpf_map_lookup_elem(&stats, &key);
	if (v)
		__sync_fetch_and_add(v, 1);
}

// Rewritten by the loader before the programs are attached. Comparing a
// task's pid namespace against the host's is the cheapest reliable
// in-container test available in the kernel, and skipping our own tgid stops
// the agent from observing itself.
volatile const __u32 host_pid_ns_inum = 0;
volatile const __u32 self_tgid = 0;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

static __always_inline int is_hex(__u8 c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// True when the cgroup directory name looks like a 64 character hex container
// id. Deliberately shape-agnostic: it does not care whether the path came
// from Docker, containerd, or a systemd cgroup driver.
static __always_inline int cgroup_is_container(const __u8 *name)
{
	if (name[63] == 0)
		return 0;
#pragma unroll
	for (int i = 0; i < 12; i++) {
		if (!is_hex(name[i]))
			return 0;
	}
	return is_hex(name[63]);
}

static __always_inline int str_eq(const __u8 *a, const char *b, int n)
{
#pragma unroll
	for (int i = 0; i < n; i++) {
		if (a[i] != (__u8)b[i])
			return 0;
	}
	return a[n] == 0;
}

// SOCK_SCAN caps how far into a socket path the suffix match looks. Runtime
// socket paths are short (/var/run/docker.sock is 20 bytes), so 64 covers every
// realistic case while keeping the unrolled program small.
#define SOCK_SCAN 64
#define SUF_MAX 16

// ends_with reports whether s (length slen) ends with suf (length suflen).
//
// Both loops unroll, so every s[p + j] becomes a constant index, which is the
// one form the verifier accepts here. Computing the index at runtime and
// bounding it with a mask or an if got rejected: the compiler zero-extends the
// index back to full u32 after the check. See FINDINGS.md, verifier section.
static __always_inline int ends_with(const __u8 *s, int slen, const char *suf, int suflen)
{
	if (slen < suflen || suflen <= 0 || suflen > SUF_MAX)
		return 0;
#pragma unroll
	for (int p = 0; p < SOCK_SCAN; p++) {
		if (p != slen - suflen)
			continue;
		int ok = 1;
#pragma unroll
		for (int j = 0; j < SUF_MAX; j++) {
			if (j >= suflen)
				break;
			if (s[p + j] != (__u8)suf[j]) {
				ok = 0;
				break;
			}
		}
		return ok;
	}
	return 0;
}

static __always_inline int has_prefix(const __u8 *s, const char *pre, int prelen)
{
#pragma unroll
	for (int i = 0; i < prelen; i++) {
		if (s[i] != (__u8)pre[i])
			return 0;
	}
	return 1;
}

// Walks the dentry chain to build an absolute path. Written backwards into
// the scratch buffer because that is the direction the chain runs.
//
// The verifier rejects the natural `while (d != parent)` form as an unbounded
// loop, so the walk is unrolled to a fixed depth. Paths deeper than
// MAX_PATH_DEPTH components come out truncated, which is a real detection
// limitation and is documented rather than hidden.
static __always_inline void resolve_path(struct dentry *d, __u8 *out, int out_sz)
{
	__u32 zero = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!s)
		return;

	int pos = SCRATCH_SZ - 1;
	s->buf[pos] = 0;

#pragma unroll
	for (int i = 0; i < MAX_PATH_DEPTH; i++) {
		struct dentry *parent = BPF_CORE_READ(d, d_parent);
		struct qstr q = BPF_CORE_READ(d, d_name);
		__u32 len = q.len;

		if (len == 0 || len > MAX_NAME_LEN)
			break;
		// Leave room for the name plus its leading slash.
		if (pos < (int)len + 2)
			break;

		pos -= len;
		// Redundant for a human, load-bearing for the verifier: it pins
		// pos into a range that provably keeps pos+len inside the buffer.
		if (pos < 1 || pos > SCRATCH_SZ - MAX_NAME_LEN - 1)
			break;

		bpf_probe_read_kernel(&s->buf[pos], len, q.name);
		pos -= 1;
		if (pos < 0 || pos > SCRATCH_SZ - 1)
			break;
		s->buf[pos] = '/';

		if (!parent || parent == d)
			break;
		d = parent;
	}

	if (pos < 0 || pos > SCRATCH_SZ - 1)
		return;
	bpf_probe_read_kernel_str(out, out_sz, &s->buf[pos]);
}

// ---------------------------------------------------------------------------
// Common event population
// ---------------------------------------------------------------------------

static __always_inline int fill_common(struct event *e, __u32 probe_id)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u64 id = bpf_get_current_pid_tgid();
	__u64 ug = bpf_get_current_uid_gid();

	e->ts_ns = bpf_ktime_get_ns();
	e->probe_id = probe_id;
	e->pid = (__u32)id;
	e->tgid = (__u32)(id >> 32);
	e->uid = (__u32)ug;
	e->gid = (__u32)(ug >> 32);
	e->retval = -1;
	e->arg_u64_a = 0;
	e->arg_u64_b = 0;
	e->path[0] = 0;
	e->aux[0] = 0;

	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	e->cgroup_id = bpf_get_current_cgroup_id();
	e->ppid = BPF_CORE_READ(task, real_parent, tgid);

	// kernel_cap_t became a single u64 in 6.3. Reading the struct and taking
	// .val here rather than chaining through BPF_CORE_READ keeps the
	// relocation on cap_effective itself.
	kernel_cap_t caps = BPF_CORE_READ(task, cred, cap_effective);
	e->caps_effective = caps.val;

	e->mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
	e->pid_ns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
	e->net_ns = BPF_CORE_READ(task, nsproxy, net_ns, ns.inum);

	// Read in the kernel, not from /proc, so attribution survives a process
	// that exits immediately after its escape attempt.
	const char *cgname = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, name);
	if (cgname)
		bpf_probe_read_kernel_str(&e->cgroup_name, CGROUP_NAME_LEN, cgname);
	else
		e->cgroup_name[0] = 0;

	return 0;
}

// Cheap pre-filter run before reserving ring buffer space.
static __always_inline int skip_self(void)
{
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	return self_tgid != 0 && tgid == self_tgid;
}

static __always_inline int in_container_now(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	__u32 ns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
	return host_pid_ns_inum != 0 && ns != host_pid_ns_inum;
}

// Scope test for the probes that would otherwise be noisy on a busy host.
// Covers both "still inside a container" and "in a container cgroup but has
// already moved to the host pid namespace", which is the escaped case.
static __always_inline int in_scope(struct event *e)
{
	if (host_pid_ns_inum != 0 && e->pid_ns != host_pid_ns_inum)
		return 1;
	return cgroup_is_container(e->cgroup_name);
}

// ---------------------------------------------------------------------------
// EW-005 / EW-C01 / EW-C03: mount from inside a container
// ---------------------------------------------------------------------------

SEC("tracepoint/syscalls/sys_enter_mount")
int tp_mount(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_MOUNT);
	if (!in_scope(e)) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	const char *src = (const char *)ctx->args[0];
	const char *tgt = (const char *)ctx->args[1];
	const char *fstype = (const char *)ctx->args[2];

	if (src)
		bpf_probe_read_user_str(&e->path, PATH_LEN, src);
	if (tgt)
		bpf_probe_read_user_str(&e->aux, AUX_LEN, tgt);
	if (fstype) {
		__u8 ft[16];
		bpf_probe_read_user_str(&ft, sizeof(ft), fstype);
		e->arg_u64_b = ((__u64)ft[0]) | ((__u64)ft[1] << 8) |
			       ((__u64)ft[2] << 16) | ((__u64)ft[3] << 24) |
			       ((__u64)ft[4] << 32) | ((__u64)ft[5] << 40) |
			       ((__u64)ft[6] << 48) | ((__u64)ft[7] << 56);
	}
	e->arg_u64_a = (__u64)ctx->args[3]; // mount flags

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// Closes the obvious hole next to mount(2): the newer mount API can attach a
// detached tree without ever calling mount(2).
SEC("tracepoint/syscalls/sys_enter_move_mount")
int tp_move_mount(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_MOVE_MOUNT);
	if (!in_scope(e)) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	const char *from = (const char *)ctx->args[1];
	const char *to = (const char *)ctx->args[3];
	if (from)
		bpf_probe_read_user_str(&e->path, PATH_LEN, from);
	if (to)
		bpf_probe_read_user_str(&e->aux, AUX_LEN, to);
	e->arg_u64_a = (__u64)ctx->args[4];

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------------------------------
// EW-004 / EW-C02: setns
// ---------------------------------------------------------------------------

SEC("tracepoint/syscalls/sys_enter_setns")
int tp_setns(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_SETNS);
	e->arg_u64_a = (__u64)ctx->args[1]; // nstype
	e->arg_u64_b = (__u64)ctx->args[0]; // fd

	// setns is rare enough that host events are kept. The runtime's own
	// calls during container creation are filtered in userspace, where the
	// process lineage needed to do it safely is available.
	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------------------------------
// EW-008: unshare into new namespaces
// ---------------------------------------------------------------------------

#define CLONE_NEWNS 0x00020000
#define CLONE_NEWCGROUP 0x02000000
#define CLONE_NEWUTS 0x04000000
#define CLONE_NEWIPC 0x08000000
#define CLONE_NEWUSER 0x10000000
#define CLONE_NEWPID 0x20000000
#define CLONE_NEWNET 0x40000000

#define NS_MASK (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | \
		 CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)

SEC("tracepoint/syscalls/sys_enter_unshare")
int tp_unshare(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	__u64 flags = (__u64)ctx->args[0];
	if (!(flags & NS_MASK))
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_UNSHARE);
	e->arg_u64_a = flags;

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------------------------------
// EW-006: ptrace
// ---------------------------------------------------------------------------

#define PTRACE_POKETEXT 4
#define PTRACE_POKEDATA 5
#define PTRACE_POKEUSR 6
#define PTRACE_SETREGS 13
#define PTRACE_ATTACH 16
#define PTRACE_SETREGSET 0x4205
#define PTRACE_SEIZE 0x4206

static __always_inline int ptrace_is_write(__u64 req)
{
	return req == PTRACE_POKETEXT || req == PTRACE_POKEDATA ||
	       req == PTRACE_POKEUSR || req == PTRACE_SETREGS ||
	       req == PTRACE_ATTACH || req == PTRACE_SETREGSET ||
	       req == PTRACE_SEIZE;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int tp_ptrace(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	__u64 req = (__u64)ctx->args[0];
	if (!ptrace_is_write(req))
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_PTRACE);
	e->arg_u64_a = req;
	e->arg_u64_b = (__u64)ctx->args[1]; // target pid

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------------------------------
// EW-002: connect to a container runtime socket
// ---------------------------------------------------------------------------

#define AF_UNIX 1

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_connect(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	struct sockaddr *uaddr = (struct sockaddr *)ctx->args[1];
	if (!uaddr)
		return 0;

	__u16 family = 0;
	if (bpf_probe_read_user(&family, sizeof(family), &uaddr->sa_family) < 0)
		return 0;
	if (family != AF_UNIX)
		return 0;

	__u32 zero = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!s)
		return 0;

	struct sockaddr_un *un = (struct sockaddr_un *)uaddr;
	long n = bpf_probe_read_user_str(&s->buf, 108, un->sun_path);
	if (n <= 1)
		return 0;

	int slen = (int)n - 1;
	if (slen < 0 || slen > 107)
		return 0;

	// Match on the socket's basename rather than scanning the whole path for
	// a substring. A full substring search over 108 bytes unrolls into
	// thousands of instructions; a suffix compare is a handful.
	int hit = ends_with(s->buf, slen, "docker.sock", 11) ||
		  ends_with(s->buf, slen, "containerd.sock", 15) ||
		  ends_with(s->buf, slen, "containerd-shim", 15) ||
		  ends_with(s->buf, slen, "crio.sock", 9) ||
		  ends_with(s->buf, slen, "podman.sock", 11) ||
		  ends_with(s->buf, slen, "dockershim.sock", 15);
	if (!hit)
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_CONNECT);
	bpf_probe_read_kernel_str(&e->path, PATH_LEN, s->buf);
	e->arg_u64_a = family;

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------------------------------
// EW-001 / EW-003: opens of the files that matter
// ---------------------------------------------------------------------------

#define FMODE_WRITE 0x2

SEC("kprobe/security_file_open")
int BPF_KPROBE(kp_file_open, struct file *file)
{
	if (skip_self())
		return 0;
	if (!file)
		return 0;

	struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
	if (!d)
		return 0;

	// Hot path. Every open in the system reaches this point, so the work
	// here is one string read and a few fixed compares before bailing out.
	__u32 zero = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!s)
		return 0;

	const unsigned char *nm = BPF_CORE_READ(d, d_name.name);
	if (!nm)
		return 0;
	if (bpf_probe_read_kernel_str(&s->name, MAX_NAME_LEN, nm) <= 1)
		return 0;

	__u64 f_mode = (__u64)BPF_CORE_READ(file, f_mode);
	int writing = (f_mode & FMODE_WRITE) != 0;

	// Note: the runC /proc/self/exe overwrite (EW-001) is NOT handled here.
	// /proc/self/exe is a magic symlink, so by the time execution reaches
	// security_file_open the VFS has already resolved it to the target
	// binary's dentry, whose name is the binary, not "exe". On top of that
	// get_write_access returns ETXTBSY before this hook for a live
	// executable. EW-001 is caught at syscall entry instead, in tp_openat /
	// tp_openat2 below, which is the same place Falco watches it.
	__u32 kind = 0;
	if (str_eq(s->name, "release_agent", 13)) {
		if (!writing)
			return 0;
		kind = 2;
	} else if (str_eq(s->name, "core_pattern", 12)) {
		if (!writing)
			return 0;
		kind = 3;
	} else if (str_eq(s->name, "notify_on_release", 17)) {
		if (!writing)
			return 0;
		kind = 4;
	} else if (str_eq(s->name, "modprobe", 8)) {
		if (!writing)
			return 0;
		kind = 5;
	} else if (str_eq(s->name, "uevent_helper", 13)) {
		if (!writing)
			return 0;
		kind = 6;
	} else {
		return 0;
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_FILE_OPEN);
	e->arg_u64_a = kind;
	e->arg_u64_b = f_mode;

	// Only now, once the open is known to be interesting, is the full path
	// worth reconstructing.
	resolve_path(d, e->path, PATH_LEN);
	bpf_probe_read_kernel_str(&e->aux, AUX_LEN, s->name);

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------------------------------
// EW-001: write-open of /proc/*/exe, caught at syscall entry
// ---------------------------------------------------------------------------
//
// This is the runC CVE-2019-5736 signature. It is watched at the openat entry
// rather than at security_file_open for two reasons proven in FINDINGS.md: the
// magic symlink is already resolved by the time the LSM hook runs, and a write
// open of a live executable is refused with ETXTBSY before the hook. The
// syscall tracepoint fires on the attempt regardless of either.
//
// The tradeoff, documented as a limitation: this matches the userspace
// filename string, so a variant that pre-opens an O_PATH fd and writes through
// /proc/self/fd/N never presents "/proc/self/exe" to openat and is missed.

#define O_ACCMODE 00000003
#define O_WRONLY 00000001
#define O_RDWR 00000002

static __always_inline int is_write_flags(__u64 flags)
{
	__u64 acc = flags & O_ACCMODE;
	return acc == O_WRONLY || acc == O_RDWR;
}

static __always_inline int emit_exe_write(const char *filename, __u64 flags)
{
	if (!is_write_flags(flags))
		return 0;

	__u32 zero = 0;
	struct scratch *s = bpf_map_lookup_elem(&scratch_map, &zero);
	if (!s)
		return 0;

	long n = bpf_probe_read_user_str(&s->buf, PATH_LEN, filename);
	if (n <= 5)
		return 0;
	int slen = (int)n - 1;
	if (slen < 5 || slen > PATH_LEN - 1)
		return 0;

	// Absolute /proc path ending in /exe. Covers /proc/self/exe,
	// /proc/thread-self/exe, and /proc/<pid>/exe.
	if (!has_prefix(s->buf, "/proc/", 6))
		return 0;
	if (!ends_with(s->buf, slen, "/exe", 4))
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_FILE_OPEN);
	e->arg_u64_a = 1; // FileExe
	e->arg_u64_b = flags;
	bpf_probe_read_kernel_str(&e->path, PATH_LEN, s->buf);

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tp_openat(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;
	return emit_exe_write((const char *)ctx->args[1], (__u64)ctx->args[2]);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_openat2(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	// openat2 takes a struct open_how *, not a flags scalar. The access mode
	// is the first u64 of that struct.
	struct open_how how = {};
	bpf_probe_read_user(&how, sizeof(how), (void *)ctx->args[2]);
	return emit_exe_write((const char *)ctx->args[1], how.flags);
}

// ---------------------------------------------------------------------------
// EW-007: capability use inside a container
// ---------------------------------------------------------------------------

#define CAP_DAC_READ_SEARCH 2
#define CAP_SYS_MODULE 16
#define CAP_SYS_RAWIO 17
#define CAP_SYS_CHROOT 18
#define CAP_SYS_PTRACE 19
#define CAP_SYS_ADMIN 21
#define CAP_SYS_BOOT 22

static __always_inline int cap_is_dangerous(int cap)
{
	return cap == CAP_SYS_ADMIN || cap == CAP_SYS_MODULE ||
	       cap == CAP_SYS_PTRACE || cap == CAP_DAC_READ_SEARCH ||
	       cap == CAP_SYS_RAWIO || cap == CAP_SYS_BOOT;
}

SEC("kprobe/cap_capable")
int BPF_KPROBE(kp_cap_capable, const struct cred *cred,
	       struct user_namespace *targ_ns, int cap, unsigned int opts)
{
	if (skip_self())
		return 0;
	if (!cap_is_dangerous(cap))
		return 0;
	if (!in_container_now())
		return 0;

	struct cap_key k = {};
	k.cgroup_id = bpf_get_current_cgroup_id();
	k.cap = (__u32)cap;

	if (bpf_map_lookup_elem(&cap_seen, &k))
		return 0;

	__u64 now = bpf_ktime_get_ns();
	bpf_map_update_elem(&cap_seen, &k, &now, BPF_ANY);

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_CAP_CAPABLE);
	e->arg_u64_a = (__u64)cap;
	e->arg_u64_b = (__u64)opts;

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// ---------------------------------------------------------------------------
// Supporting probes: lineage and the tail of the mount chains
// ---------------------------------------------------------------------------

SEC("tracepoint/syscalls/sys_enter_execve")
int tp_execve(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_EXECVE);
	if (!in_scope(e)) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	const char *fn = (const char *)ctx->args[0];
	if (fn)
		bpf_probe_read_user_str(&e->path, PATH_LEN, fn);

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_chroot")
int tp_chroot(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_CHROOT);
	if (!in_scope(e)) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	const char *p = (const char *)ctx->args[0];
	if (p)
		bpf_probe_read_user_str(&e->path, PATH_LEN, p);

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_pivot_root")
int tp_pivot_root(struct trace_event_raw_sys_enter *ctx)
{
	if (skip_self())
		return 0;

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		stat_inc(STAT_RESERVE_FAIL);
		return 0;
	}

	fill_common(e, PROBE_PIVOT_ROOT);
	if (!in_scope(e)) {
		bpf_ringbuf_discard(e, 0);
		return 0;
	}

	const char *p = (const char *)ctx->args[0];
	if (p)
		bpf_probe_read_user_str(&e->path, PATH_LEN, p);

	stat_inc(STAT_EMITTED);
	bpf_ringbuf_submit(e, 0);
	return 0;
}
