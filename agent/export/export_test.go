package export

import (
	"testing"
	"time"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

func TestPercentiles(t *testing.T) {
	s := []float64{100, 200, 300, 400, 500, 600, 700, 800, 900, 1000}
	p := Percentiles(s)
	if p.Count != 10 {
		t.Fatalf("count = %d", p.Count)
	}
	if p.MinUs != 100 || p.MaxUs != 1000 {
		t.Fatalf("min/max = %v/%v", p.MinUs, p.MaxUs)
	}
	if p.P50Us < 400 || p.P50Us > 600 {
		t.Fatalf("p50 out of range: %v", p.P50Us)
	}
	if p.MeanUs != 550 {
		t.Fatalf("mean = %v", p.MeanUs)
	}
}

func TestPercentilesEmpty(t *testing.T) {
	if p := Percentiles(nil); p.Count != 0 {
		t.Fatalf("empty should give zero count")
	}
}

func TestSortAlertsWorstFirst(t *testing.T) {
	base := time.Now()
	as := []model.Alert{
		{Severity: model.SevMedium, Ts: base},
		{Severity: model.SevCritical, Ts: base.Add(time.Second)},
		{Severity: model.SevHigh, Ts: base},
	}
	SortAlerts(as)
	if as[0].Severity != model.SevCritical || as[1].Severity != model.SevHigh || as[2].Severity != model.SevMedium {
		t.Fatalf("alerts not sorted worst first: %v %v %v", as[0].Severity, as[1].Severity, as[2].Severity)
	}
}

func TestTimelineBucketsAreDense(t *testing.T) {
	start := time.Now()
	tl := NewTimeline(start, 100*time.Millisecond)
	tl.SetPhase("benign")
	tl.AddEvent(start)
	tl.AddEvent(start.Add(50 * time.Millisecond)) // same bucket
	tl.SetPhase("escape")
	tl.AddAlert(start.Add(350*time.Millisecond), model.SevCritical)

	b := tl.Buckets()
	// buckets 0..3, with 1 and 2 gap-filled
	if len(b) != 4 {
		t.Fatalf("expected 4 dense buckets, got %d", len(b))
	}
	if b[0].Events != 2 {
		t.Fatalf("bucket 0 should have 2 events, got %d", b[0].Events)
	}
	if b[3].Alerts != 1 || b[3].MaxSev != string(model.SevCritical) {
		t.Fatalf("bucket 3 should carry the critical alert, got %+v", b[3])
	}
}
