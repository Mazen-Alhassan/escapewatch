//go:build linux

// escapewatch watches for container escapes from inside the kernel. Detection
// only: it reports, it never blocks a syscall or kills a process.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/Mazen-Alhassan/escapewatch/agent/correlate"
	"github.com/Mazen-Alhassan/escapewatch/agent/enrich"
	"github.com/Mazen-Alhassan/escapewatch/agent/export"
	"github.com/Mazen-Alhassan/escapewatch/agent/loader"
	"github.com/Mazen-Alhassan/escapewatch/agent/model"
	"github.com/Mazen-Alhassan/escapewatch/agent/rules"
)

const version = "0.1.0"

func main() {
	var (
		duration    = flag.Duration("duration", 0, "run for this long then exit (0 means until interrupted)")
		resultsPath = flag.String("results", "", "write the run summary to this path on exit")
		phaseFile   = flag.String("phase-file", "", "poll this file for the current run phase, used to label the timeline")
		quiet       = flag.Bool("quiet", false, "suppress the human-readable console stream")
		noColor     = flag.Bool("no-color", false, "disable ANSI color on the console stream")
		ndjsonOut   = flag.Bool("ndjson", true, "write one JSON alert per line to stdout")
		bucketMs    = flag.Int("bucket-ms", 100, "timeline bucket width in milliseconds")
	)
	flag.Parse()

	if err := run(runOpts{
		duration:    *duration,
		resultsPath: *resultsPath,
		phaseFile:   *phaseFile,
		quiet:       *quiet,
		color:       !*noColor,
		ndjson:      *ndjsonOut,
		bucketMs:    *bucketMs,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "escapewatch: %v\n", err)
		os.Exit(1)
	}
}

type runOpts struct {
	duration    time.Duration
	resultsPath string
	phaseFile   string
	quiet       bool
	color       bool
	ndjson      bool
	bucketMs    int
}

func run(opts runOpts) error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root: loading eBPF programs needs CAP_BPF and CAP_PERFMON")
	}

	hostPidNs, err := loader.HostPidNsInum()
	if err != nil {
		return fmt.Errorf("read host pid namespace: %w", err)
	}
	selfPidNs, err := loader.SelfPidNsInum()
	if err != nil {
		return fmt.Errorf("read own pid namespace: %w", err)
	}
	if hostPidNs != selfPidNs {
		// Without the host pid namespace, every task looks like it is on the
		// host and the in-container filters silently stop working. Failing
		// loudly beats reporting zero detections and looking healthy.
		return errors.New("not running in the host pid namespace: start with --pid=host, " +
			"otherwise the in-container filters cannot distinguish container from host")
	}

	kernel, arch := kernelRelease()

	console := export.NewConsole(os.Stderr, opts.color)
	var nd *export.NDJSON
	if opts.ndjson {
		nd = export.NewNDJSON(os.Stdout)
	}

	ld, err := loader.New(loader.Options{
		SelfTgid:      uint32(os.Getpid()),
		HostPidNsInum: hostPidNs,
	})
	if err != nil {
		return err
	}
	defer ld.Close()

	enricher := enrich.New(enrich.DefaultOptions())
	ruleEngine := rules.NewEngine(hostPidNs)
	chainEngine := correlate.New(correlate.DefaultChains)

	started := time.Now()
	timeline := export.NewTimeline(started, time.Duration(opts.bucketMs)*time.Millisecond)

	// currentPhase is updated by the phase poller and read when an alert is
	// recorded, so each alert carries the phase it fired in.
	var currentPhase atomic.Value
	currentPhase.Store("")

	if !opts.quiet {
		console.Banner(kernel, arch, ld.AttachedCount(), len(rules.Techniques))
		for _, ps := range ld.ProbeStats() {
			if !ps.Attached {
				console.Line(fmt.Sprintf("  probe %s could not attach to %s: %s",
					ps.Probe, ps.Target, ps.AttachErr))
			}
		}
		if !enricher.APIAvailable() {
			console.Line("  container runtime API not reachable, enrichment limited to container ids")
		}
	}

	// Collected for the run summary.
	var (
		mu         sync.Mutex
		alerts     []model.Alert
		latencies  []float64
		suppressed = map[string]int{}
	)

	recordAlert := func(a model.Alert) {
		if p, _ := currentPhase.Load().(string); p != "" {
			a.Phase = p
		}
		mu.Lock()
		alerts = append(alerts, a)
		// Benign-phase alerts are false positives, not detections, so they do
		// not belong in the detection latency distribution.
		if !isBenignPhase(a.Phase) {
			latencies = append(latencies, a.DetectLatencyUs)
		}
		mu.Unlock()

		timeline.AddAlert(a.Ts, a.Severity)
		if nd != nil {
			_ = nd.Write(a)
		}
		if !opts.quiet {
			console.Alert(a)
		}
	}

	// Phase labelling. The demo driver writes the current phase name into a
	// file; the timeline picks it up so the chart can show benign load and
	// escape attempts as distinct regions.
	stopPhase := make(chan struct{})
	if opts.phaseFile != "" {
		go pollPhase(opts.phaseFile, timeline, &currentPhase, stopPhase)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	var deadline <-chan time.Time
	if opts.duration > 0 {
		t := time.NewTimer(opts.duration)
		defer t.Stop()
		deadline = t.C
	}

	// Reading and processing are split across two goroutines on purpose.
	//
	// The drain goroutine does nothing but pull events off the ring buffer and
	// stamp each with a receive timestamp the instant it arrives. That keeps
	// detection latency (kernel timestamp to userspace receipt) independent of
	// how long the processing side takes, so a cold-cache runtime API lookup
	// cannot inflate the measured latency of events queued behind it.
	//
	// The processing goroutine enriches, evaluates rules, and correlates, and
	// may block on a runtime API call; that is fine, because the latency number
	// was already captured upstream.
	events := make(chan model.Event, 4096)
	done := make(chan error, 1)

	go func() {
		defer close(events)
		for {
			ev, err := ld.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				if strings.Contains(err.Error(), "drifted") {
					done <- err
					return
				}
				continue
			}
			ev.RecvMonoNs = loader.MonotonicNs()
			events <- ev
		}
	}()

	go func() {
		for ev := range events {
			// Detection latency is fixed at receipt, before enrichment.
			lat := latencyUs(&ev)

			enricher.Enrich(&ev)
			timeline.AddEvent(ev.Ts)

			evAlerts, evSupp := ruleEngine.Eval(&ev)
			for _, a := range evAlerts {
				a.DetectLatencyUs = lat
				recordAlert(a)
			}
			if len(evSupp) > 0 {
				mu.Lock()
				for _, s := range evSupp {
					suppressed[s.Filter]++
				}
				mu.Unlock()
			}

			// Container setup produces the EW-C01 chain verbatim, so those
			// events are kept out of the correlator rather than filtered after
			// a chain alert has already been raised.
			if !ruleEngine.IsRuntimeInit(&ev) {
				for _, a := range chainEngine.Push(&ev) {
					a.DetectLatencyUs = lat
					recordAlert(a)
				}
			}
		}
		done <- nil
	}()

	var runErr error
	select {
	case <-sig:
	case <-deadline:
	case runErr = <-done:
	}

	close(stopPhase)

	// Kernel counters must be read before the collection is closed, since
	// closing it destroys the maps.
	seen := ld.Seen()
	dropped := ld.Dropped()
	emitted := ld.Emitted()
	probeStats := ld.ProbeStats()
	_ = ld.Close()

	ended := time.Now()

	mu.Lock()
	defer mu.Unlock()

	export.SortAlerts(alerts)

	res := &model.Results{
		Schema: "escapewatch/results/1",
		Run: model.RunMeta{
			ID:        started.UTC().Format("20060102T150405Z"),
			Started:   started.UTC(),
			Ended:     ended.UTC(),
			DurationS: ended.Sub(started).Seconds(),
			Kernel:    kernel,
			Arch:      arch,
			Runtime:   enricher.RuntimeName(),
			CgroupVer: cgroupVersion(),
			BTF:       fileExists("/sys/kernel/btf/vmlinux"),
			BpfLSM:    bpfLSMAvailable(),
			AgentVer:  version,
		},
		Counters: model.Counters{
			EventsSeen:    seen,
			EventsDropped: dropped,
			AlertsTotal:   len(alerts),
			BySeverity:    severityCounts(alerts),
			ChainAlerts:   chainEngine.Fired(),
			Suppressed:    ruleEngine.Suppressed(),
			ByFilter:      suppressed,
			EnrichHit:     enricher.Hits(),
			EnrichMiss:    enricher.Misses(),
		},
		Latency:  export.Percentiles(latencies),
		Probes:   probeStats,
		Timeline: timeline.Buckets(),
		Alerts:   alerts,
	}

	res.Techniques = buildTechniques(alerts)
	res.Chains = buildChains(alerts)

	if emitted > 0 && seen > 0 && emitted != seen {
		// Not an error, but worth recording: it means userspace did not drain
		// everything the kernel submitted before shutdown.
		res.Counters.EventsDropped += emitted - seen
	}

	if !opts.quiet {
		console.Line(fmt.Sprintf(
			"  run complete: %d events, %d alerts, %d suppressed, %d dropped, %.1fs",
			seen, len(alerts), ruleEngine.Suppressed(), dropped, ended.Sub(started).Seconds()))
	}

	if opts.resultsPath != "" {
		if err := export.WriteResults(opts.resultsPath, res); err != nil {
			return fmt.Errorf("write results: %w", err)
		}
		if !opts.quiet {
			console.Line("  wrote " + opts.resultsPath)
		}
	}

	return runErr
}

// latencyUs is the detection latency from docs/SPEC.md 4.3: the time from the
// syscall (kernel CLOCK_MONOTONIC timestamp) to the agent receiving the event
// in userspace (RecvMonoNs, stamped at ring buffer dequeue). Both readings are
// on the same clock, so there is no cross-clock offset, and the measurement is
// taken before enrichment so a runtime API lookup cannot inflate it.
func latencyUs(ev *model.Event) float64 {
	if ev.RecvMonoNs <= ev.TsNs {
		return 0
	}
	return float64(ev.RecvMonoNs-ev.TsNs) / 1000.0
}

// isBenignPhase reports whether a phase label denotes the benign baseline. Any
// alert raised during it is a false positive by definition, because nothing in
// the benign phase is an escape.
func isBenignPhase(p string) bool {
	return strings.HasPrefix(p, "benign")
}

func buildTechniques(alerts []model.Alert) []model.TechniqueResult {
	// Split each technique's alerts into detections (escape phase or no phase)
	// and benign false positives (benign phase), so the coverage table can
	// carry a measured FP count next to each detection.
	type acc struct {
		detLat []float64
		det    int
		fp     int
	}
	byTech := map[string]*acc{}
	for _, a := range alerts {
		if a.Kind == "chain" {
			continue
		}
		x := byTech[a.TechniqueID]
		if x == nil {
			x = &acc{}
			byTech[a.TechniqueID] = x
		}
		if isBenignPhase(a.Phase) {
			x.fp++
		} else {
			x.det++
			x.detLat = append(x.detLat, a.DetectLatencyUs)
		}
	}

	out := make([]model.TechniqueResult, 0, len(rules.Techniques))
	for _, t := range rules.Techniques {
		tr := model.TechniqueResult{
			ID:       t.ID,
			Name:     t.Name,
			Mitre:    t.Mitre,
			Severity: t.Severity,
			Probe:    t.Probe,
			FPNote:   t.FPNote,
		}
		if x, ok := byTech[t.ID]; ok {
			tr.AlertCount = x.det
			tr.BenignFP = x.fp
			if x.det > 0 {
				tr.Triggered = true
				tr.Detected = true
				ls := export.Percentiles(x.detLat)
				tr.LatencyUs = &ls
			}
		}
		out = append(out, tr)
	}
	return out
}

func buildChains(alerts []model.Alert) []model.TechniqueResult {
	counts := map[string]int{}
	lat := map[string][]float64{}
	for _, a := range alerts {
		if a.Kind == "chain" {
			counts[a.TechniqueID]++
			lat[a.TechniqueID] = append(lat[a.TechniqueID], a.DetectLatencyUs)
		}
	}
	out := make([]model.TechniqueResult, 0, len(correlate.DefaultChains))
	for _, c := range correlate.DefaultChains {
		tr := model.TechniqueResult{
			ID:       c.ID,
			Name:     c.Name,
			Mitre:    c.Mitre,
			Severity: c.Severity,
			Probe:    strings.Join(c.StepNames, " -> "),
		}
		if n := counts[c.ID]; n > 0 {
			tr.Triggered = true
			tr.Detected = true
			tr.AlertCount = n
			ls := export.Percentiles(lat[c.ID])
			tr.LatencyUs = &ls
		}
		out = append(out, tr)
	}
	return out
}

func severityCounts(alerts []model.Alert) map[string]int {
	m := map[string]int{
		string(model.SevCritical): 0,
		string(model.SevHigh):     0,
		string(model.SevMedium):   0,
		string(model.SevLow):      0,
	}
	for _, a := range alerts {
		m[string(a.Severity)]++
	}
	return m
}

func pollPhase(path string, tl *export.Timeline, cur *atomic.Value, stop <-chan struct{}) {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			p := strings.TrimSpace(string(b))
			if p != "" && p != last {
				tl.SetPhase(p)
				cur.Store(p)
				last = p
			}
		}
	}
}

func kernelRelease() (string, string) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown", runtime.GOARCH
	}
	trim := func(b []byte) string {
		if i := indexZero(b); i >= 0 {
			return string(b[:i])
		}
		return string(b)
	}
	return trim(u.Release[:]), trim(u.Machine[:])
}

func indexZero(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func cgroupVersion() string {
	var st unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &st); err != nil {
		return "unknown"
	}
	const cgroup2Magic = 0x63677270
	if uint32(st.Type) == cgroup2Magic {
		return "v2"
	}
	return "v1"
}

func bpfLSMAvailable() bool {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	return strings.Contains(string(b), "bpf")
}
