package correlate

import (
	"testing"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

func ev(probe model.ProbeID, cgroup uint64, tgid uint32, ts uint64) model.Event {
	return model.Event{
		ProbeIDRaw:  probe,
		Probe:       probe.String(),
		CgroupID:    cgroup,
		Tgid:        tgid,
		TsNs:        ts,
		InContainer: true,
		Container:   &model.Container{ID: "c", ShortID: "c"},
	}
}

func TestChainFiresWithinWindow(t *testing.T) {
	e := New(DefaultChains)
	// EW-C02 is setns then execve.
	if a := e.Push(ptr(ev(model.ProbeSetns, 1, 10, 1000))); len(a) != 0 {
		t.Fatalf("setns alone should not fire a chain")
	}
	alerts := e.Push(ptr(ev(model.ProbeExecve, 1, 10, 1000+1_000_000)))
	if len(alerts) != 1 || alerts[0].TechniqueID != "EW-C02" {
		t.Fatalf("setns then execve should fire EW-C02, got %+v", alerts)
	}
	if alerts[0].Kind != "chain" || alerts[0].Chain == nil {
		t.Fatalf("chain alert should carry chain metadata")
	}
}

func TestChainMissedPastWindow(t *testing.T) {
	e := New(DefaultChains)
	e.Push(ptr(ev(model.ProbeSetns, 1, 10, 1000)))
	// execve 8 seconds later, past the 5s window
	alerts := e.Push(ptr(ev(model.ProbeExecve, 1, 10, 1000+8_000_000_000)))
	for _, a := range alerts {
		if a.TechniqueID == "EW-C02" {
			t.Fatalf("execve past the window should not complete EW-C02")
		}
	}
}

func TestChainScopedByTgid(t *testing.T) {
	e := New(DefaultChains)
	// setns in tgid 10, execve in tgid 20: different threads, no chain.
	e.Push(ptr(ev(model.ProbeSetns, 1, 10, 1000)))
	alerts := e.Push(ptr(ev(model.ProbeExecve, 1, 20, 1000+1_000_000)))
	for _, a := range alerts {
		if a.TechniqueID == "EW-C02" {
			t.Fatalf("chain must not span two thread groups")
		}
	}
}

func TestChainScopedByCgroup(t *testing.T) {
	e := New(DefaultChains)
	e.Push(ptr(ev(model.ProbeSetns, 1, 10, 1000)))
	// same tgid number but a different container
	alerts := e.Push(ptr(ev(model.ProbeExecve, 2, 10, 1000+1_000_000)))
	for _, a := range alerts {
		if a.TechniqueID == "EW-C02" {
			t.Fatalf("chain must not span two containers")
		}
	}
}

func TestHostEventsNotCorrelated(t *testing.T) {
	e := New(DefaultChains)
	s := ev(model.ProbeSetns, 1, 10, 1000)
	s.InContainer = false
	x := ev(model.ProbeExecve, 1, 10, 1000+1_000_000)
	x.InContainer = false
	e.Push(&s)
	if a := e.Push(&x); len(a) != 0 {
		t.Fatalf("host events should not correlate, got %+v", a)
	}
}

func TestChainRepeatFiresAgain(t *testing.T) {
	e := New(DefaultChains)
	e.Push(ptr(ev(model.ProbeSetns, 1, 10, 1000)))
	if a := e.Push(ptr(ev(model.ProbeExecve, 1, 10, 2000))); len(a) != 1 {
		t.Fatalf("first chain should fire")
	}
	// a second setns+execve in the same tgid should fire a second chain
	e.Push(ptr(ev(model.ProbeSetns, 1, 10, 3000)))
	if a := e.Push(ptr(ev(model.ProbeExecve, 1, 10, 4000))); len(a) != 1 {
		t.Fatalf("repeated chain should fire again, got %+v", a)
	}
}

func ptr(e model.Event) *model.Event { return &e }
