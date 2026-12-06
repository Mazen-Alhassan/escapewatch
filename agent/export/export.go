// Package export writes alerts out three ways: NDJSON on stdout for a collector,
// a colored live stream on stderr for a human watching, and the results.json
// summary the report and hero are built from.
package export

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

// ---------------------------------------------------------------------------
// NDJSON
// ---------------------------------------------------------------------------

type NDJSON struct {
	mu sync.Mutex
	w  io.Writer
	enc *json.Encoder
}

func NewNDJSON(w io.Writer) *NDJSON {
	return &NDJSON{w: w, enc: json.NewEncoder(w)}
}

func (n *NDJSON) Write(a model.Alert) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.enc.Encode(a)
}

// ---------------------------------------------------------------------------
// Console
// ---------------------------------------------------------------------------

// Console renders the live stream. Colors follow the project's design tokens:
// ember rust for the accent, severity carried by the label rather than by
// decoration, so the output stays readable when piped through something that
// strips escapes.
type Console struct {
	mu    sync.Mutex
	w     io.Writer
	color bool
}

const (
	cReset  = "\033[0m"
	cDim    = "\033[2m"
	cWhite  = "\033[97m"
	cEmber  = "\033[38;2;204;100;55m"
	cRed    = "\033[38;2;229;83;75m"
	cAmber  = "\033[38;2;214;158;71m"
	cAsh    = "\033[38;2;140;140;140m"
)

func NewConsole(w io.Writer, color bool) *Console {
	return &Console{w: w, color: color}
}

func (c *Console) colorize(s, col string) string {
	if !c.color {
		return s
	}
	return col + s + cReset
}

func (c *Console) Banner(kernel, arch string, probes, techniques int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	line := c.colorize("escapewatch", cEmber) + c.colorize("  container escape detection, kernel side", cAsh)
	fmt.Fprintln(c.w, "")
	fmt.Fprintln(c.w, line)
	fmt.Fprintf(c.w, "%s\n", c.colorize(fmt.Sprintf(
		"  kernel %s %s   %d probes attached   %d techniques", kernel, arch, probes, techniques), cDim))
	fmt.Fprintln(c.w, c.colorize("  ─────────────────────────────────────────────────────────────────────", cAsh))
}

func (c *Console) Alert(a model.Alert) {
	c.mu.Lock()
	defer c.mu.Unlock()

	sevCol := cAsh
	switch a.Severity {
	case model.SevCritical:
		sevCol = cRed
	case model.SevHigh:
		sevCol = cAmber
	case model.SevMedium:
		sevCol = cEmber
	}

	where := "host"
	if a.Container != nil {
		where = a.Container.Name
		if where == "" {
			where = a.Container.ShortID
		}
		if a.Container.Pod != nil && a.Container.Pod.Name != nil {
			where = *a.Container.Pod.Name
			if a.Container.Pod.Namespace != nil {
				where = *a.Container.Pod.Namespace + "/" + where
			}
		}
	}

	ts := a.Ts.Format("15:04:05.000")
	sev := fmt.Sprintf("%-8s", string(a.Severity))

	kind := ""
	if a.Kind == "chain" && a.Chain != nil {
		kind = c.colorize(fmt.Sprintf(" [chain %s]", a.Chain.ID), cEmber)
	}

	fmt.Fprintf(c.w, "%s  %s  %s  %s%s\n",
		c.colorize(ts, cDim),
		c.colorize(sev, sevCol),
		c.colorize(a.TechniqueID, cWhite),
		c.colorize(a.Technique, cWhite),
		kind,
	)

	detail := ""
	if len(a.Notes) > 0 {
		detail = a.Notes[0]
	}
	fmt.Fprintf(c.w, "          %s %s\n",
		c.colorize("container", cAsh), c.colorize(where, cWhite))
	if detail != "" {
		fmt.Fprintf(c.w, "          %s %s\n", c.colorize("detail   ", cAsh), c.colorize(detail, cDim))
	}
	if len(a.Events) > 0 {
		ev := a.Events[len(a.Events)-1]
		fmt.Fprintf(c.w, "          %s pid=%d comm=%s probe=%s latency=%.0fus\n",
			c.colorize("process  ", cAsh), ev.Pid, ev.Comm, ev.Probe, a.DetectLatencyUs)
	}
	fmt.Fprintln(c.w, "")
}

func (c *Console) Line(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintln(c.w, c.colorize(s, cAsh))
}

// ---------------------------------------------------------------------------
// Latency statistics
// ---------------------------------------------------------------------------

// Percentiles computes the summary the report quotes. Uses nearest-rank on a
// sorted copy, which for the sample sizes here is exact rather than estimated.
func Percentiles(samples []float64) model.LatencyStats {
	if len(samples) == 0 {
		return model.LatencyStats{}
	}
	s := make([]float64, len(samples))
	copy(s, samples)
	sort.Float64s(s)

	pick := func(p float64) float64 {
		if len(s) == 1 {
			return s[0]
		}
		idx := int(p * float64(len(s)-1))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(s) {
			idx = len(s) - 1
		}
		return s[idx]
	}

	var sum float64
	for _, v := range s {
		sum += v
	}

	return model.LatencyStats{
		Count:  len(s),
		MinUs:  s[0],
		P50Us:  pick(0.50),
		P95Us:  pick(0.95),
		P99Us:  pick(0.99),
		MaxUs:  s[len(s)-1],
		MeanUs: sum / float64(len(s)),
	}
}

// ---------------------------------------------------------------------------
// results.json
// ---------------------------------------------------------------------------

func WriteResults(path string, r *model.Results) error {
	b, err := r.JSON()
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ReadResults(path string) (*model.Results, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r model.Results
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// SortAlerts orders alerts worst-first, then by time, which is the order a
// human wants to read them in.
func SortAlerts(as []model.Alert) {
	sort.SliceStable(as, func(i, j int) bool {
		ri, rj := model.SeverityRank(as[i].Severity), model.SeverityRank(as[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return as[i].Ts.Before(as[j].Ts)
	})
}

// Timeline buckets events and alerts into fixed intervals for the hero chart.
type Timeline struct {
	mu       sync.Mutex
	start    time.Time
	interval time.Duration
	buckets  map[int64]*model.TimelineBucket
	phase    string
}

func NewTimeline(start time.Time, interval time.Duration) *Timeline {
	return &Timeline{
		start:    start,
		interval: interval,
		buckets:  make(map[int64]*model.TimelineBucket),
		phase:    "idle",
	}
}

func (t *Timeline) SetPhase(p string) {
	t.mu.Lock()
	t.phase = p
	t.mu.Unlock()
}

func (t *Timeline) bucketLocked(at time.Time) *model.TimelineBucket {
	off := at.Sub(t.start)
	if off < 0 {
		off = 0
	}
	idx := int64(off / t.interval)
	b, ok := t.buckets[idx]
	if !ok {
		b = &model.TimelineBucket{
			TMs:   idx * int64(t.interval/time.Millisecond),
			Phase: t.phase,
		}
		t.buckets[idx] = b
	}
	return b
}

func (t *Timeline) AddEvent(at time.Time) {
	t.mu.Lock()
	t.bucketLocked(at).Events++
	t.mu.Unlock()
}

func (t *Timeline) AddAlert(at time.Time, sev model.Severity) {
	t.mu.Lock()
	b := t.bucketLocked(at)
	b.Alerts++
	if model.SeverityRank(sev) > model.SeverityRank(model.Severity(b.MaxSev)) {
		b.MaxSev = string(sev)
	}
	t.mu.Unlock()
}

// Buckets returns a dense, gap-filled series so the chart has no holes.
func (t *Timeline) Buckets() []model.TimelineBucket {
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.buckets) == 0 {
		return nil
	}
	var maxIdx int64
	for i := range t.buckets {
		if i > maxIdx {
			maxIdx = i
		}
	}
	step := int64(t.interval / time.Millisecond)
	out := make([]model.TimelineBucket, 0, maxIdx+1)
	for i := int64(0); i <= maxIdx; i++ {
		if b, ok := t.buckets[i]; ok {
			out = append(out, *b)
			continue
		}
		out = append(out, model.TimelineBucket{TMs: i * step, Phase: "idle"})
	}
	return out
}
