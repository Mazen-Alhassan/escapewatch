// Package rules turns one enriched event into alerts. Each rule is a pure
// function of a single event; anything that needs history goes in the correlate
// package. Suppressions are always a named filter with a reason, never a quiet
// skip, so the false-positive story stays readable per probe.
package rules

import (
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

// ---------------------------------------------------------------------------
// Technique registry
// ---------------------------------------------------------------------------

type Technique struct {
	ID       string
	Name     string
	Mitre    string
	Severity model.Severity
	Probe    string
	// FPNote documents measured false positive behaviour. Empty means the
	// benign baseline produced none.
	FPNote string
}

var Techniques = []Technique{
	{
		ID:       "EW-001",
		Name:     "runC /proc/self/exe overwrite",
		Mitre:    "T1611",
		Severity: model.SevCritical,
		Probe:    "security_file_open",
	},
	{
		ID:       "EW-002",
		Name:     "Docker socket abuse from inside a container",
		Mitre:    "T1610",
		Severity: model.SevCritical,
		Probe:    "sys_enter_connect",
	},
	{
		ID:       "EW-003",
		Name:     "cgroup release_agent escape",
		Mitre:    "T1611",
		Severity: model.SevCritical,
		Probe:    "security_file_open",
	},
	{
		ID:       "EW-004",
		Name:     "Namespace breakout via setns",
		Mitre:    "T1611",
		Severity: model.SevHigh,
		Probe:    "sys_enter_setns",
		FPNote:   "fires during legitimate container creation; filtered by runtime_setns_init",
	},
	{
		ID:       "EW-005",
		Name:     "Host filesystem mount from a container",
		Mitre:    "T1611",
		Severity: model.SevHigh,
		Probe:    "sys_enter_mount",
	},
	{
		ID:       "EW-006",
		Name:     "Cross-container ptrace injection",
		Mitre:    "T1055",
		Severity: model.SevHigh,
		Probe:    "sys_enter_ptrace",
	},
	{
		ID:       "EW-007",
		Name:     "Capability use inconsistent with container profile",
		Mitre:    "T1611",
		Severity: model.SevMedium,
		Probe:    "cap_capable",
		FPNote:   "privileged containers legitimately use CAP_SYS_ADMIN; suppressed when the container is privileged by config",
	},
	{
		ID:       "EW-008",
		Name:     "Namespace creation via unshare",
		Mitre:    "T1611",
		Severity: model.SevMedium,
		Probe:    "sys_enter_unshare",
		FPNote:   "fires during legitimate container creation; filtered by runtime_setns_init",
	},
}

func TechniqueByID(id string) (Technique, bool) {
	for _, t := range Techniques {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// ---------------------------------------------------------------------------
// Suppression filters
// ---------------------------------------------------------------------------

// Suppression records a filter firing, so the report can state how many events
// each filter removed rather than leaving the number invisible.
type Suppression struct {
	Filter string
	Reason string
}

// runtimeComms are the process names a container runtime uses while creating a
// container. Matching on the name alone is not a filter, it is a hint: an
// attacker controls their own comm. See filterRuntimeInit for how it is used.
var runtimeComms = map[string]bool{
	"runc":            true,
	"runc:[1:CHILD]":  true,
	"runc:[2:INIT]":   true,
	"containerd-shim": true,
	"containerd":      true,
	"dockerd":         true,
	"crio":            true,
	"conmon":          true,
	"systemd":         true,
	"tini":            true,
	"docker-init":     true,
}

// Engine holds the small amount of state the filters need. Rules themselves
// stay pure; this is bookkeeping.
type Engine struct {
	// firstSeen records when each container cgroup was first observed, which
	// bounds how long the startup filter is willing to stay open.
	firstSeen map[uint64]uint64 // cgroup id -> ts_ns
	// initDone marks cgroups whose entrypoint has exec'd. This, not the clock,
	// is the real end of container initialization. See filterRuntimeInit.
	initDone map[uint64]bool
	// hostPidNs is used to decide whether a task has left its namespace.
	hostPidNs uint32

	suppressed atomic.Int64
	counter    atomic.Int64

	// StartupWindowNs is a backstop on the startup filter for containers whose
	// entrypoint never execs. The primary boundary is initDone.
	StartupWindowNs uint64
}

func NewEngine(hostPidNs uint32) *Engine {
	return &Engine{
		firstSeen:       make(map[uint64]uint64),
		initDone:        make(map[uint64]bool),
		hostPidNs:       hostPidNs,
		StartupWindowNs: 10_000_000_000, // 10s backstop
	}
}

func (e *Engine) Suppressed() int { return int(e.suppressed.Load()) }

// Observe runs on every event, before any rule, and maintains the two pieces
// of per-cgroup state the startup filter needs.
func (e *Engine) Observe(ev *model.Event) {
	if ev.CgroupID == 0 {
		return
	}
	if _, ok := e.firstSeen[ev.CgroupID]; !ok {
		e.firstSeen[ev.CgroupID] = ev.TsNs
	}

	// The handoff from runtime to workload is an execve by the runtime's own
	// init process: runc:[2:INIT] calls execve to become the container's
	// entrypoint, and comm only changes afterwards. That single event is the
	// exact end of container setup, which is a far tighter boundary than any
	// timer.
	if ev.ProbeIDRaw == model.ProbeExecve && ev.InContainer && runtimeComms[ev.Comm] {
		e.initDone[ev.CgroupID] = true
	}
}

// InitDone reports whether a cgroup has finished starting up. Exposed for tests.
func (e *Engine) InitDone(cgroupID uint64) bool { return e.initDone[cgroupID] }

// IsRuntimeInit reports whether this event is part of container setup.
//
// The correlation engine needs this as well as the rules do. A runtime creating
// a container performs unshare, then mount, then a root pivot, which is exactly
// the EW-C01 chain. Without this check every `docker run` would produce a
// critical chain alert.
func (e *Engine) IsRuntimeInit(ev *model.Event) bool {
	return e.filterRuntimeInit(ev) != nil
}

// filterRuntimeInit is the filter that matters most, so here's the reasoning.
//
// While it creates a container, a runtime runs the exact syscalls a breakout
// does: unshare, ~20 mounts to build the rootfs, setns, then a pivot. A single
// `docker run` looks syscall-for-syscall like someone mounting the host. Worse,
// runc does most of it from inside the container's namespaces (as
// runc:[2:INIT]), so "is this in a container" doesn't help, and comm is
// attacker-controlled, so matching "runc" alone is a hint, not a filter.
//
// So the filter needs all three: a runtime-ish comm, the entrypoint hasn't
// exec'd yet, and the event is within StartupWindowNs of first seeing the
// cgroup. The middle condition does the work. It's a real state transition in
// the same event stream, and it's one-way: once the workload is running, that
// container is never suppressed again, whatever it calls itself.
//
// The gap: an attacker running code in a container's first few hundred ms,
// before the entrypoint execs, who names their process runc:[2:INIT], gets
// suppressed. But reaching that means owning the image entrypoint, in which case
// they didn't need an escape to begin with.
func (e *Engine) filterRuntimeInit(ev *model.Event) *Suppression {
	if !runtimeComms[ev.Comm] {
		return nil
	}
	if e.initDone[ev.CgroupID] {
		return nil // workload is running, setup is over
	}
	first, ok := e.firstSeen[ev.CgroupID]
	if !ok {
		return nil
	}
	if ev.TsNs > first+e.StartupWindowNs {
		return nil // backstop: too long after this cgroup appeared
	}
	return &Suppression{
		Filter: "runtime_container_init",
		Reason: fmt.Sprintf("%s during container setup, before the entrypoint exec", ev.Comm),
	}
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

// Eval returns any alerts the event produces, plus any suppression that
// prevented an alert. Both are returned so the caller can count what was
// filtered instead of it disappearing.
func (e *Engine) Eval(ev *model.Event) ([]model.Alert, []Suppression) {
	e.Observe(ev)

	var alerts []model.Alert
	var supp []Suppression

	switch ev.ProbeIDRaw {

	case model.ProbeFileOpen:
		switch model.FileOpenKind(ev.ArgA) {
		case model.FileExe:
			// A write to an exe link. The runC escape overwrites the runtime
			// binary through /proc/self/exe from inside the container.
			alerts = append(alerts, e.mk("EW-001", "write_proc_self_exe", ev,
				fmt.Sprintf("write open of %s", pathOr(ev, "an exe link"))))
		case model.FileReleaseAgent, model.FileNotifyOnRelease:
			alerts = append(alerts, e.mk("EW-003", "write_cgroup_release_agent", ev,
				fmt.Sprintf("write open of %s", pathOr(ev, "a cgroup release_agent"))))
		case model.FileCorePattern, model.FileModprobe, model.FileUeventHelper:
			// Same class of escape as release_agent: get the kernel to run a
			// host-side helper of your choosing.
			alerts = append(alerts, e.mk("EW-003", "write_kernel_helper_path", ev,
				fmt.Sprintf("write open of %s", pathOr(ev, "a kernel helper path"))))
		}

	case model.ProbeConnect:
		if !ev.InContainer {
			// Host processes talk to the runtime socket constantly. This is
			// the whole reason the rule requires container context.
			supp = append(supp, Suppression{
				Filter: "connect_host_process",
				Reason: "runtime socket access from a host process is normal",
			})
			break
		}
		alerts = append(alerts, e.mk("EW-002", "connect_runtime_socket", ev,
			fmt.Sprintf("connect to %s from inside a container", ev.Path)))

	case model.ProbeSetns:
		if s := e.filterRuntimeInit(ev); s != nil {
			supp = append(supp, *s)
			break
		}
		if !ev.InContainer && e.hostPidNs != 0 && ev.Namespaces.Pid == e.hostPidNs {
			supp = append(supp, Suppression{
				Filter: "setns_host_process",
				Reason: "setns by a host process outside any container cgroup",
			})
			break
		}
		alerts = append(alerts, e.mk("EW-004", "setns_from_container", ev,
			fmt.Sprintf("setns(%s) from inside a container", nsNames(ev))))

	case model.ProbeUnshare:
		if s := e.filterRuntimeInit(ev); s != nil {
			supp = append(supp, *s)
			break
		}
		if !ev.InContainer {
			supp = append(supp, Suppression{
				Filter: "unshare_host_process",
				Reason: "unshare by a host process is ordinary sandboxing",
			})
			break
		}
		alerts = append(alerts, e.mk("EW-008", "unshare_new_namespace", ev,
			fmt.Sprintf("unshare(%s) from inside a container", nsNames(ev))))

	case model.ProbeMount, model.ProbeMoveMount:
		if !ev.InContainer {
			supp = append(supp, Suppression{
				Filter: "mount_host_process",
				Reason: "mount by a host process is not in scope",
			})
			break
		}
		// The runtime assembles the container root filesystem with roughly
		// twenty mounts per container start, from inside the container's own
		// namespaces. Without this the probe has a false positive on every
		// docker run.
		if s := e.filterRuntimeInit(ev); s != nil {
			supp = append(supp, *s)
			break
		}
		rule := "mount_from_container"
		if ev.ProbeIDRaw == model.ProbeMoveMount {
			rule = "move_mount_from_container"
		}
		alerts = append(alerts, e.mk("EW-005", rule, ev,
			fmt.Sprintf("mount %s onto %s from inside a container",
				quoteOr(ev.Path, "(none)"), quoteOr(ev.Aux, "(none)"))))

	case model.ProbePtrace:
		if !ev.InContainer {
			supp = append(supp, Suppression{
				Filter: "ptrace_host_process",
				Reason: "debuggers on the host are out of scope",
			})
			break
		}
		alerts = append(alerts, e.mk("EW-006", "ptrace_write_from_container", ev,
			fmt.Sprintf("%v against pid %v from inside a container",
				ev.Args["request"], ev.Args["target_pid"])))

	case model.ProbeCapCapable:
		if ev.Container != nil && ev.Container.Privileged {
			// A privileged container using CAP_SYS_ADMIN is doing what it was
			// configured to do. Alerting on it is noise, and the useful signal
			// (that a privileged container exists at all) is a config problem
			// rather than a runtime detection.
			supp = append(supp, Suppression{
				Filter: "cap_privileged_container",
				Reason: "container is privileged by configuration",
			})
			break
		}
		alerts = append(alerts, e.mk("EW-007", "capability_use_in_container", ev,
			fmt.Sprintf("%v used inside a non-privileged container", ev.Args["cap"])))
	}

	if n := len(supp); n > 0 {
		e.suppressed.Add(int64(n))
	}
	return alerts, supp
}

func (e *Engine) mk(techID, rule string, ev *model.Event, note string) model.Alert {
	t, _ := TechniqueByID(techID)
	n := int(e.counter.Add(1))

	return model.Alert{
		AlertID:     fmt.Sprintf("%s-%06d", techID, n),
		Ts:          ev.Ts,
		TechniqueID: t.ID,
		Technique:   t.Name,
		Mitre:       t.Mitre,
		Severity:    t.Severity,
		Rule:        rule,
		Kind:        "single",
		Container:   ev.Container,
		Events:      []model.Event{*ev},
		Notes:       []string{note},
	}
}

func pathOr(ev *model.Event, fallback string) string {
	if ev.Path != "" {
		return ev.Path
	}
	return fallback
}

func quoteOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func nsNames(ev *model.Event) string {
	if v, ok := ev.Args["ns_names"].([]string); ok && len(v) > 0 {
		return strings.Join(v, "|")
	}
	if v, ok := ev.Args["nstype"].(string); ok {
		return v
	}
	return "?"
}
