//go:build linux

// Package loader is the kernel boundary: it loads the eBPF object, attaches the
// probes, and turns ring buffer samples into model.Events. It's the only
// package that imports cilium/ebpf, which is what keeps the rest kernel-free.
package loader

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

// The compiled kernel programs travel inside the agent binary. Built by
// `make bpf`, which runs clang in a container because the development host is
// macOS. Regenerate with `make bpf` after touching bpf/escapewatch.bpf.c.
//
//go:embed objs/escapewatch.bpf.o
var bpfObject []byte

// attachment describes one program and where it goes. Keeping this as data
// rather than a sequence of calls means a partial attach is reportable: the
// agent runs with the probes it managed to attach and says which it did not.
type attachment struct {
	prog   string // program name in the ELF
	kind   string // "tracepoint" or "kprobe"
	group  string // tracepoint group
	name   string // tracepoint name or kernel symbol
	probes []model.ProbeID
}

var attachments = []attachment{
	{"tp_mount", "tracepoint", "syscalls", "sys_enter_mount", []model.ProbeID{model.ProbeMount}},
	{"tp_move_mount", "tracepoint", "syscalls", "sys_enter_move_mount", []model.ProbeID{model.ProbeMoveMount}},
	{"tp_setns", "tracepoint", "syscalls", "sys_enter_setns", []model.ProbeID{model.ProbeSetns}},
	{"tp_unshare", "tracepoint", "syscalls", "sys_enter_unshare", []model.ProbeID{model.ProbeUnshare}},
	{"tp_ptrace", "tracepoint", "syscalls", "sys_enter_ptrace", []model.ProbeID{model.ProbePtrace}},
	{"tp_connect", "tracepoint", "syscalls", "sys_enter_connect", []model.ProbeID{model.ProbeConnect}},
	{"tp_execve", "tracepoint", "syscalls", "sys_enter_execve", []model.ProbeID{model.ProbeExecve}},
	{"tp_chroot", "tracepoint", "syscalls", "sys_enter_chroot", []model.ProbeID{model.ProbeChroot}},
	{"tp_pivot_root", "tracepoint", "syscalls", "sys_enter_pivot_root", []model.ProbeID{model.ProbePivotRoot}},
	{"tp_openat", "tracepoint", "syscalls", "sys_enter_openat", []model.ProbeID{model.ProbeFileOpen}},
	{"tp_openat2", "tracepoint", "syscalls", "sys_enter_openat2", []model.ProbeID{model.ProbeFileOpen}},
	{"kp_file_open", "kprobe", "", "security_file_open", []model.ProbeID{model.ProbeFileOpen}},
	{"kp_cap_capable", "kprobe", "", "cap_capable", []model.ProbeID{model.ProbeCapCapable}},
}

type Loader struct {
	coll   *ebpf.Collection
	links  []link.Link
	reader *ringbuf.Reader

	// bootWallNs converts the kernel's monotonic ts_ns into wall clock time.
	bootWallNs int64

	probeStats map[string]*model.ProbeStat
	seen       atomic.Int64
	dropped    atomic.Int64
}

// Options controls what the kernel side filters out before it emits anything.
type Options struct {
	// SelfTgid stops the agent from observing its own syscalls. Zero disables.
	SelfTgid uint32
	// HostPidNsInum is the init pid namespace inode. The in-container test in
	// the kernel is a comparison against this.
	HostPidNsInum uint32
}

func New(opts Options) (*Loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return nil, fmt.Errorf("load collection spec: %w", err)
	}

	if err := spec.RewriteConstants(map[string]any{
		"self_tgid":         opts.SelfTgid,
		"host_pid_ns_inum":  opts.HostPidNsInum,
	}); err != nil {
		return nil, fmt.Errorf("rewrite constants: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		// A verifier rejection arrives here. The full log is worth surfacing
		// rather than truncating, because it names the exact instruction.
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("verifier rejected program:\n%+v", ve)
		}
		return nil, fmt.Errorf("new collection: %w", err)
	}

	l := &Loader{
		coll:       coll,
		bootWallNs: bootWallNs(),
		probeStats: make(map[string]*model.ProbeStat),
	}

	for _, a := range attachments {
		st := &model.ProbeStat{Probe: a.prog, Target: a.name}
		l.probeStats[a.prog] = st

		prog, ok := coll.Programs[a.prog]
		if !ok {
			st.AttachErr = "program not present in object"
			continue
		}

		var lk link.Link
		var lerr error
		switch a.kind {
		case "tracepoint":
			lk, lerr = link.Tracepoint(a.group, a.name, prog, nil)
		case "kprobe":
			lk, lerr = link.Kprobe(a.name, prog, nil)
		default:
			lerr = fmt.Errorf("unknown attach kind %q", a.kind)
		}
		if lerr != nil {
			// Not fatal. A kernel that lacks one symbol should still run the
			// other ten probes, and the report shows the gap.
			st.AttachErr = lerr.Error()
			continue
		}
		st.Attached = true
		l.links = append(l.links, lk)
	}

	rd, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("open ringbuf: %w", err)
	}
	l.reader = rd

	return l, nil
}

// ProbeStats reports what attached and what did not.
func (l *Loader) ProbeStats() []model.ProbeStat {
	out := make([]model.ProbeStat, 0, len(attachments))
	for _, a := range attachments {
		if st, ok := l.probeStats[a.prog]; ok {
			out = append(out, *st)
		}
	}
	return out
}

func (l *Loader) AttachedCount() int {
	n := 0
	for _, st := range l.probeStats {
		if st.Attached {
			n++
		}
	}
	return n
}

func (l *Loader) Seen() int { return int(l.seen.Load()) }

// Dropped reports how many times a probe wanted to emit an event and could
// not because the ring buffer was full, summed across CPUs. A non-zero value
// means this run under-reports and the report says so.
func (l *Loader) Dropped() int {
	return int(l.dropped.Load()) + l.kernelStat(statReserveFail)
}

// Emitted is the kernel's own count of submitted events. Comparing it against
// Seen catches the case where userspace fell behind and never drained.
func (l *Loader) Emitted() int { return l.kernelStat(statEmitted) }

const (
	statReserveFail uint32 = 0
	statEmitted     uint32 = 1
)

func (l *Loader) kernelStat(key uint32) int {
	m, ok := l.coll.Maps["stats"]
	if !ok {
		return 0
	}
	// Per-CPU array: one counter per CPU, summed here.
	var perCPU []uint64
	if err := m.Lookup(key, &perCPU); err != nil {
		return 0
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return int(total)
}

// Read blocks until the next event. It returns ringbuf.ErrClosed after Close.
func (l *Loader) Read() (model.Event, error) {
	for {
		rec, err := l.reader.Read()
		if err != nil {
			return model.Event{}, err
		}

		raw, ok := model.DecodeRaw(rec.RawSample)
		if !ok {
			// A short sample means the Go struct and the C struct have
			// drifted. Surfaced loudly instead of silently skipped.
			l.dropped.Add(1)
			return model.Event{}, fmt.Errorf(
				"ring buffer sample is %d bytes, expected %d: kernel struct event and model.RawEvent have drifted",
				len(rec.RawSample), model.RawEventSize)
		}

		l.seen.Add(1)
		if st, ok := l.probeStats[progForProbe(model.ProbeID(raw.ProbeID))]; ok {
			st.Events++
		}
		return l.convert(raw), nil
	}
}

func progForProbe(p model.ProbeID) string {
	for _, a := range attachments {
		for _, id := range a.probes {
			if id == p {
				return a.prog
			}
		}
	}
	return ""
}

func (l *Loader) convert(r *model.RawEvent) model.Event {
	pid := model.ProbeID(r.ProbeID)
	e := model.Event{
		Ts:            time.Unix(0, l.bootWallNs+int64(r.TsNs)),
		TsNs:          r.TsNs,
		Probe:         pid.String(),
		ProbeIDRaw:    pid,
		Pid:           r.Pid,
		Tgid:          r.Tgid,
		Ppid:          r.Ppid,
		UID:           r.UID,
		GID:           r.GID,
		Comm:          model.CStr(r.Comm[:]),
		Path:          model.CStr(r.Path[:]),
		Aux:           model.CStr(r.Aux[:]),
		CgroupID:      r.CgroupID,
		CgroupName:    model.CStr(r.CgroupName[:]),
		CapsRaw:       r.CapsEffective,
		CapsEffective: fmt.Sprintf("0x%016x", r.CapsEffective),
		ArgA:          r.ArgA,
		ArgB:          r.ArgB,
		Namespaces: model.Namespaces{
			Mnt: r.MntNs,
			Pid: r.PidNs,
			Net: r.NetNs,
		},
	}
	e.Args = decodeArgs(pid, r)
	return e
}

// decodeArgs turns the two opaque numeric slots into named, readable fields.
// Done here rather than in rules so that the NDJSON output is legible to a
// human reading a raw alert.
func decodeArgs(p model.ProbeID, r *model.RawEvent) map[string]any {
	m := map[string]any{}
	switch p {
	case model.ProbeMount, model.ProbeMoveMount:
		m["flags"] = fmt.Sprintf("0x%x", r.ArgA)
		m["flag_names"] = mountFlagNames(r.ArgA)
		if p == model.ProbeMount {
			m["fstype"] = packedString(r.ArgB)
		}
	case model.ProbeSetns:
		m["nstype"] = fmt.Sprintf("0x%x", r.ArgA)
		m["ns_names"] = cloneFlagNames(r.ArgA)
		m["fd"] = r.ArgB
	case model.ProbeUnshare:
		m["flags"] = fmt.Sprintf("0x%x", r.ArgA)
		m["ns_names"] = cloneFlagNames(r.ArgA)
	case model.ProbePtrace:
		m["request"] = ptraceReqName(r.ArgA)
		m["target_pid"] = r.ArgB
	case model.ProbeConnect:
		m["family"] = "AF_UNIX"
	case model.ProbeFileOpen:
		m["kind"] = fileKindName(model.FileOpenKind(r.ArgA))
		m["write"] = r.ArgB&0x2 != 0
	case model.ProbeCapCapable:
		m["cap"] = capName(r.ArgA)
		m["cap_num"] = r.ArgA
	}
	return m
}

func packedString(v uint64) string {
	b := make([]byte, 0, 8)
	for i := 0; i < 8; i++ {
		c := byte(v >> (8 * i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

// Values from include/uapi/linux/mount.h. Only the flags that matter for
// telling a bind mount of the host filesystem apart from an ordinary mount
// are named; the rest stay in the hex value.
var mountFlags = []struct {
	bit  uint64
	name string
}{
	{0x1, "MS_RDONLY"},
	{0x2, "MS_NOSUID"},
	{0x4, "MS_NODEV"},
	{0x8, "MS_NOEXEC"},
	{0x1000, "MS_BIND"},
	{0x2000, "MS_MOVE"},
	{0x4000, "MS_REC"},
	{0x20, "MS_REMOUNT"},
	{0x40000, "MS_SHARED"},
	{0x80000, "MS_PRIVATE"},
}

func mountFlagNames(v uint64) []string {
	out := []string{}
	for _, f := range mountFlags {
		if v&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

var cloneFlags = []struct {
	bit  uint64
	name string
}{
	{0x00020000, "CLONE_NEWNS"},
	{0x02000000, "CLONE_NEWCGROUP"},
	{0x04000000, "CLONE_NEWUTS"},
	{0x08000000, "CLONE_NEWIPC"},
	{0x10000000, "CLONE_NEWUSER"},
	{0x20000000, "CLONE_NEWPID"},
	{0x40000000, "CLONE_NEWNET"},
}

func cloneFlagNames(v uint64) []string {
	out := []string{}
	for _, f := range cloneFlags {
		if v&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

func ptraceReqName(v uint64) string {
	switch v {
	case 4:
		return "PTRACE_POKETEXT"
	case 5:
		return "PTRACE_POKEDATA"
	case 6:
		return "PTRACE_POKEUSR"
	case 13:
		return "PTRACE_SETREGS"
	case 16:
		return "PTRACE_ATTACH"
	case 0x4205:
		return "PTRACE_SETREGSET"
	case 0x4206:
		return "PTRACE_SEIZE"
	}
	return "PTRACE_" + strconv.FormatUint(v, 10)
}

func fileKindName(k model.FileOpenKind) string {
	switch k {
	case model.FileExe:
		return "proc_self_exe"
	case model.FileReleaseAgent:
		return "cgroup_release_agent"
	case model.FileCorePattern:
		return "core_pattern"
	case model.FileNotifyOnRelease:
		return "notify_on_release"
	case model.FileModprobe:
		return "modprobe_path"
	case model.FileUeventHelper:
		return "uevent_helper"
	}
	return "unknown"
}

var capNames = map[uint64]string{
	2:  "CAP_DAC_READ_SEARCH",
	16: "CAP_SYS_MODULE",
	17: "CAP_SYS_RAWIO",
	18: "CAP_SYS_CHROOT",
	19: "CAP_SYS_PTRACE",
	21: "CAP_SYS_ADMIN",
	22: "CAP_SYS_BOOT",
}

func capName(v uint64) string {
	if n, ok := capNames[v]; ok {
		return n
	}
	return "CAP_" + strconv.FormatUint(v, 10)
}

func (l *Loader) Close() error {
	if l.reader != nil {
		_ = l.reader.Close()
	}
	for _, lk := range l.links {
		_ = lk.Close()
	}
	if l.coll != nil {
		l.coll.Close()
	}
	return nil
}

// MonotonicNs returns CLOCK_MONOTONIC in nanoseconds, which is the same clock
// bpf_ktime_get_ns() reads in the kernel.
//
// Detection latency is measured against this and not against wall clock. The
// wall clock offset has to be derived from /proc/uptime, which has 10ms
// resolution plus scheduling skew between the two reads. That error is tens of
// milliseconds, three orders of magnitude larger than the latency being
// measured, so subtracting a kernel monotonic timestamp from a wall clock
// reading produces a number that is almost entirely clock error. Comparing two
// readings of the same clock removes the offset completely.
func MonotonicNs() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

// bootWallNs returns the wall clock nanosecond value corresponding to
// monotonic time zero, so kernel ts_ns can be turned into a human readable
// timestamp. Only used for display, where 10ms of error does not matter.
func bootWallNs() int64 {
	// /proc/uptime is coarse but it only needs to be right to within a
	// scheduling quantum; alert ordering comes from ts_ns, not from this.
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	up, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0
	}
	return time.Now().UnixNano() - int64(up*float64(time.Second))
}

// HostPidNsInum reads the pid namespace inode of pid 1. When the agent runs
// with the host pid namespace this is the init namespace, which is what the
// kernel side compares against to decide "is this task in a container".
//
// If the agent is started without --pid=host this returns the agent's own
// namespace, every task looks like it is on the host, and the in-container
// filters stop working. main checks for that and refuses to start.
func HostPidNsInum() (uint32, error) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/1/ns/pid", &st); err != nil {
		return 0, fmt.Errorf("stat /proc/1/ns/pid: %w", err)
	}
	return uint32(st.Ino), nil
}

// SelfPidNsInum is the agent's own pid namespace inode, used to verify the
// agent really is in the host namespace.
func SelfPidNsInum() (uint32, error) {
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil {
		return 0, fmt.Errorf("stat /proc/self/ns/pid: %w", err)
	}
	return uint32(st.Ino), nil
}
