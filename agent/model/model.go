// Package model holds the shared event and alert types (the schema from
// docs/SPEC.md). It imports nothing else in the project, so every other package
// can depend on it and still be tested without a kernel.
package model

import (
	"bytes"
	"encoding/json"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------

// Sizes must stay identical to the #defines in bpf/escapewatch.bpf.c.
const (
	CommLen       = 16
	CgroupNameLen = 72
	PathLen       = 192
	AuxLen        = 64
)

// RawEvent is the exact byte layout the kernel writes into the ring buffer.
// Field order and types must not be changed without changing struct event in
// the C source. RawEventSize is asserted against the kernel's view at load.
type RawEvent struct {
	TsNs          uint64
	CgroupID      uint64
	CapsEffective uint64
	ArgA          uint64
	ArgB          uint64
	Pid           uint32
	Tgid          uint32
	Ppid          uint32
	UID           uint32
	GID           uint32
	ProbeID       uint32
	MntNs         uint32
	PidNs         uint32
	NetNs         uint32
	Retval        int32
	Comm          [CommLen]byte
	CgroupName    [CgroupNameLen]byte
	Path          [PathLen]byte
	Aux           [AuxLen]byte
}

// RawEventSize is 424 bytes on every platform this targets.
var RawEventSize = int(unsafe.Sizeof(RawEvent{}))

// DecodeRaw reinterprets a ring buffer sample as a RawEvent. The kernel and
// the agent are the same endianness by definition, so this is a cast rather
// than a parse, which keeps the hot path free of allocation.
func DecodeRaw(b []byte) (*RawEvent, bool) {
	if len(b) < RawEventSize {
		return nil, false
	}
	return (*RawEvent)(unsafe.Pointer(&b[0])), true
}

// CStr trims a NUL-padded C character array to a Go string.
func CStr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// Probes
// ---------------------------------------------------------------------------

type ProbeID uint32

const (
	ProbeMount      ProbeID = 1
	ProbeSetns      ProbeID = 2
	ProbeUnshare    ProbeID = 3
	ProbePtrace     ProbeID = 4
	ProbeConnect    ProbeID = 5
	ProbeFileOpen   ProbeID = 6
	ProbeCapCapable ProbeID = 7
	ProbeExecve     ProbeID = 8
	ProbeChroot     ProbeID = 9
	ProbePivotRoot  ProbeID = 10
	ProbeMoveMount  ProbeID = 11
)

var probeNames = map[ProbeID]string{
	ProbeMount:      "mount",
	ProbeSetns:      "setns",
	ProbeUnshare:    "unshare",
	ProbePtrace:     "ptrace",
	ProbeConnect:    "connect",
	ProbeFileOpen:   "file_open",
	ProbeCapCapable: "cap_capable",
	ProbeExecve:     "execve",
	ProbeChroot:     "chroot",
	ProbePivotRoot:  "pivot_root",
	ProbeMoveMount:  "move_mount",
}

func (p ProbeID) String() string {
	if n, ok := probeNames[p]; ok {
		return n
	}
	return "unknown"
}

// FileOpenKind is the arg_u64_a discriminator on ProbeFileOpen events.
type FileOpenKind uint64

const (
	FileExe             FileOpenKind = 1
	FileReleaseAgent    FileOpenKind = 2
	FileCorePattern     FileOpenKind = 3
	FileNotifyOnRelease FileOpenKind = 4
	FileModprobe        FileOpenKind = 5
	FileUeventHelper    FileOpenKind = 6
)

// ---------------------------------------------------------------------------
// Enriched event
// ---------------------------------------------------------------------------

type Namespaces struct {
	Mnt uint32 `json:"mnt"`
	Pid uint32 `json:"pid"`
	Net uint32 `json:"net"`
}

// Pod is nil outside Kubernetes. Its fields are pointers so that "not in
// Kubernetes" is distinguishable from "lookup returned an empty name".
type Pod struct {
	Name      *string `json:"name"`
	Namespace *string `json:"namespace"`
}

type Container struct {
	ID         string `json:"id"`
	ShortID    string `json:"short_id"`
	Name       string `json:"name"`
	Image      string `json:"image"`
	Runtime    string `json:"runtime"`
	Privileged bool   `json:"privileged"`
	Pod        *Pod   `json:"pod"`
}

type Event struct {
	Ts   time.Time `json:"ts"`
	TsNs uint64    `json:"ts_ns"`

	Probe string `json:"probe"`

	Pid  uint32 `json:"pid"`
	Tgid uint32 `json:"tgid"`
	Ppid uint32 `json:"ppid"`
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
	Comm string `json:"comm"`

	Path string         `json:"path,omitempty"`
	Aux  string         `json:"aux,omitempty"`
	Args map[string]any `json:"args,omitempty"`

	Namespaces    Namespaces `json:"namespaces"`
	CapsEffective string     `json:"caps_effective"`
	CgroupID      uint64     `json:"cgroup_id"`

	InContainer bool       `json:"in_container"`
	Container   *Container `json:"container"`

	// ProbeIDRaw and the raw args are kept so rules can switch on them
	// without reparsing strings. Not serialized.
	ProbeIDRaw ProbeID `json:"-"`
	ArgA       uint64  `json:"-"`
	ArgB       uint64  `json:"-"`
	CgroupName string  `json:"-"`
	CapsRaw    uint64  `json:"-"`

	// EnrichWaitUs is how long a runtime API lookup blocked this event, if
	// any. Recorded for diagnostics; not part of the detection latency, which
	// is measured before enrichment runs.
	EnrichWaitUs float64 `json:"-"`

	// RecvMonoNs is CLOCK_MONOTONIC captured the instant this event was drained
	// from the ring buffer, before any enrichment. Detection latency is
	// RecvMonoNs - TsNs: the time from the syscall to the agent observing it in
	// userspace, measured on one clock and unaffected by how long a downstream
	// runtime API lookup takes.
	RecvMonoNs uint64 `json:"-"`
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
)

// SeverityRank orders severities for sorting. Higher is worse.
func SeverityRank(s Severity) int {
	switch s {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	}
	return 0
}

type Chain struct {
	ID     string   `json:"id"`
	Steps  []string `json:"steps"`
	SpanMs float64  `json:"span_ms"`
}

type Alert struct {
	AlertID     string    `json:"alert_id"`
	Ts          time.Time `json:"ts"`
	TechniqueID string    `json:"technique_id"`
	Technique   string    `json:"technique"`
	Mitre       string    `json:"mitre"`
	Severity    Severity  `json:"severity"`
	Rule        string    `json:"rule"`
	Kind        string    `json:"kind"` // "single" or "chain"

	DetectLatencyUs float64 `json:"detect_latency_us"`

	Container *Container `json:"container"`
	Events    []Event    `json:"events"`
	Chain     *Chain     `json:"chain"`
	Notes     []string   `json:"notes"`

	// Phase is the run phase active when this alert fired, used by the demo
	// harness to separate detections from benign false positives without
	// comparing timestamps across two clocks. Empty in production, where no
	// phase file is supplied.
	Phase string `json:"phase,omitempty"`
}

// ---------------------------------------------------------------------------
// results.json
// ---------------------------------------------------------------------------

type LatencyStats struct {
	Count int     `json:"count"`
	MinUs float64 `json:"min_us"`
	P50Us float64 `json:"p50_us"`
	P95Us float64 `json:"p95_us"`
	P99Us float64 `json:"p99_us"`
	MaxUs float64 `json:"max_us"`
	MeanUs float64 `json:"mean_us"`
}

type TechniqueResult struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Mitre       string   `json:"mitre"`
	Severity    Severity `json:"severity"`
	Probe       string   `json:"probe"`
	Triggered   bool     `json:"triggered"`
	Detected    bool     `json:"detected"`
	AlertCount  int      `json:"alert_count"`
	BenignFP    int      `json:"benign_fp"`
	FPNote      string   `json:"fp_note,omitempty"`
	Suppressed  int      `json:"suppressed"`
	LatencyUs   *LatencyStats `json:"latency,omitempty"`
}

type ProbeStat struct {
	Probe    string `json:"probe"`
	Attached bool   `json:"attached"`
	Target   string `json:"target"`
	Events   int    `json:"events"`
	AttachErr string `json:"attach_error,omitempty"`
}

// TimelineBucket drives the hero chart. One bucket per interval, carrying the
// raw event rate the agent saw and any alerts that landed inside it.
type TimelineBucket struct {
	TMs    int64  `json:"t_ms"`
	Phase  string `json:"phase"`
	Events int    `json:"events"`
	Alerts int    `json:"alerts"`
	MaxSev string `json:"max_sev,omitempty"`
}

type LoadStats struct {
	Requests  int     `json:"requests"`
	Errors    int     `json:"errors"`
	RPS       float64 `json:"rps"`
	P50Ms     float64 `json:"p50_ms"`
	P99Ms     float64 `json:"p99_ms"`
	CPUPct    float64 `json:"cpu_pct"`
}

type Overhead struct {
	Workload     string    `json:"workload"`
	Duration     float64   `json:"duration_s"`
	Baseline     LoadStats `json:"baseline"`
	WithAgent    LoadStats `json:"with_agent"`
	CPUDeltaPct  float64   `json:"cpu_delta_pct"`
	P50DeltaMs   float64   `json:"p50_delta_ms"`
	P99DeltaMs   float64   `json:"p99_delta_ms"`
	RPSDeltaPct  float64   `json:"rps_delta_pct"`
	AgentCPUPct  float64   `json:"agent_cpu_pct"`
}

type AdversaryCase struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Caught   bool   `json:"caught"`
	Expected string `json:"expected_probe"`
	Note     string `json:"note"`
}

type RunMeta struct {
	ID        string    `json:"id"`
	Started   time.Time `json:"started"`
	Ended     time.Time `json:"ended"`
	DurationS float64   `json:"duration_s"`
	Kernel    string    `json:"kernel"`
	Arch      string    `json:"arch"`
	Runtime   string    `json:"runtime"`
	CgroupVer string    `json:"cgroup_version"`
	BTF       bool      `json:"btf_present"`
	BpfLSM    bool      `json:"bpf_lsm_available"`
	AgentVer  string    `json:"agent_version"`
}

type Counters struct {
	EventsSeen    int            `json:"events_seen"`
	EventsDropped int            `json:"events_dropped"`
	AlertsTotal   int            `json:"alerts_total"`
	BySeverity    map[string]int `json:"by_severity"`
	ChainAlerts   int            `json:"chain_alerts"`
	Suppressed    int            `json:"suppressed_total"`
	// ByFilter names which filter removed how much. A suppression total with
	// no breakdown is not reviewable.
	ByFilter   map[string]int `json:"suppressed_by_filter"`
	EnrichHit  int            `json:"enrich_cache_hits"`
	EnrichMiss int            `json:"enrich_cache_misses"`
}

type Results struct {
	Schema     string            `json:"schema"`
	Run        RunMeta           `json:"run"`
	Counters   Counters          `json:"counters"`
	Latency    LatencyStats      `json:"detect_latency"`
	Techniques []TechniqueResult `json:"techniques"`
	Chains     []TechniqueResult `json:"chains"`
	Probes     []ProbeStat       `json:"probes"`
	Timeline   []TimelineBucket  `json:"timeline"`
	// Overhead is written by the benchmark step (demos/benchmark.py) after the
	// agent has produced the detection core. The agent writes null here; kept
	// as raw JSON so a Go read round-trips whatever the benchmark wrote without
	// the two having to agree on a struct shape.
	Overhead  json.RawMessage `json:"overhead"`
	Adversary []AdversaryCase `json:"adversary"`
	Alerts    []Alert         `json:"alerts"`
}

func (r *Results) JSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
