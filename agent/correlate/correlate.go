// Package correlate catches escapes that only look like escapes as a sequence.
// A setns on its own is suspicious; a setns immediately followed by an execve is
// a breakout. Chain alerts are added on top of the individual step alerts, not
// in place of them, so nothing gets hidden if a chain match is wrong.
package correlate

import (
	"fmt"
	"sync/atomic"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

// ChainDef is an ordered sequence of probes that must all occur within Window
// for the same container and thread group.
type ChainDef struct {
	ID       string
	Name     string
	Mitre    string
	Severity model.Severity
	Steps    []model.ProbeID
	// StepNames are used in the alert text, since a probe id is not readable.
	StepNames []string
	WindowNs  uint64
	Note      string
}

// DefaultChains are the sequences from docs/SPEC.md.
//
// The window is fixed at 5 seconds for all three. That is a deliberate,
// documented weakness: an escape that paces its steps slower is never
// correlated and shows up only as separate medium severity events. The
// alternative, unbounded state, is a memory exhaustion vector an attacker
// controls directly, which is worse.
var DefaultChains = []ChainDef{
	{
		ID:        "EW-C01",
		Name:      "Mount escape chain",
		Mitre:     "T1611",
		Severity:  model.SevCritical,
		Steps:     []model.ProbeID{model.ProbeUnshare, model.ProbeMount, model.ProbeChroot},
		StepNames: []string{"unshare", "mount", "chroot"},
		WindowNs:  5_000_000_000,
		Note:      "new mount namespace, then a mount, then a root pivot into it",
	},
	{
		ID:        "EW-C02",
		Name:      "Namespace breakout chain",
		Mitre:     "T1611",
		Severity:  model.SevCritical,
		Steps:     []model.ProbeID{model.ProbeSetns, model.ProbeExecve},
		StepNames: []string{"setns", "execve"},
		WindowNs:  5_000_000_000,
		Note:      "namespace switch immediately followed by an exec in the new namespace",
	},
	{
		ID:        "EW-C03",
		Name:      "Mount then execute chain",
		Mitre:     "T1611",
		Severity:  model.SevCritical,
		Steps:     []model.ProbeID{model.ProbeMount, model.ProbeExecve},
		StepNames: []string{"mount", "execve"},
		WindowNs:  5_000_000_000,
		Note:      "a mount from inside a container, then an exec of a binary under the new mount",
	},
}

// key scopes chain state. Both parts matter: cgroup id so two containers doing
// the same thing do not cross-contaminate, tgid so two unrelated processes in
// one container do not either.
type key struct {
	cgroupID uint64
	tgid     uint32
}

type progress struct {
	step     int
	startNs  uint64
	lastNs   uint64
	events   []model.Event
}

type Engine struct {
	chains []ChainDef
	// state is bounded by maxTracked; beyond that the oldest partial chains are
	// dropped rather than growing without limit.
	state      map[key]map[string]*progress
	maxTracked int
	counter    atomic.Int64
	fired      atomic.Int64
}

func New(chains []ChainDef) *Engine {
	return &Engine{
		chains:     chains,
		state:      make(map[key]map[string]*progress),
		maxTracked: 4096,
	}
}

func (e *Engine) Fired() int { return int(e.fired.Load()) }

// Push feeds one event through every chain and returns any chain that
// completed on this event.
func (e *Engine) Push(ev *model.Event) []model.Alert {
	// Correlation only applies to container-originated activity. A host
	// process doing unshare then mount is a container runtime doing its job.
	if !ev.InContainer {
		return nil
	}

	k := key{cgroupID: ev.CgroupID, tgid: ev.Tgid}
	e.expire(ev.TsNs)

	byChain, ok := e.state[k]
	if !ok {
		if len(e.state) >= e.maxTracked {
			e.evictOne()
		}
		byChain = make(map[string]*progress, len(e.chains))
		e.state[k] = byChain
	}

	var out []model.Alert

	for _, def := range e.chains {
		p := byChain[def.ID]

		// Does this event advance the chain?
		nextStep := 0
		if p != nil {
			nextStep = p.step
		}
		if nextStep >= len(def.Steps) {
			continue
		}
		if def.Steps[nextStep] != ev.ProbeIDRaw {
			// A repeat of the step already matched is tolerated, since a real
			// escape often mounts twice or execs twice. Anything else leaves
			// the partial chain where it is rather than resetting it, because
			// resetting on unrelated activity makes the chain trivially
			// evadable by interleaving a no-op syscall.
			continue
		}

		if p == nil {
			p = &progress{startNs: ev.TsNs}
			byChain[def.ID] = p
		}
		if ev.TsNs > p.startNs+def.WindowNs {
			// Too late. Restart the chain from this event.
			p.step = 0
			p.startNs = ev.TsNs
			p.events = nil
		}

		p.step++
		p.lastNs = ev.TsNs
		p.events = append(p.events, *ev)

		if p.step == len(def.Steps) {
			out = append(out, e.mk(def, p))
			// Reset so a repeated escape produces a second alert rather than
			// going quiet after the first.
			byChain[def.ID] = nil
			delete(byChain, def.ID)
		}
	}

	return out
}

func (e *Engine) mk(def ChainDef, p *progress) model.Alert {
	n := int(e.counter.Add(1))
	e.fired.Add(1)

	span := float64(p.lastNs-p.startNs) / 1_000_000.0

	var container *model.Container
	if len(p.events) > 0 {
		container = p.events[len(p.events)-1].Container
	}

	last := p.events[len(p.events)-1]

	return model.Alert{
		AlertID:     fmt.Sprintf("%s-%06d", def.ID, n),
		Ts:          last.Ts,
		TechniqueID: def.ID,
		Technique:   def.Name,
		Mitre:       def.Mitre,
		Severity:    def.Severity,
		Rule:        "chain_" + def.ID,
		Kind:        "chain",
		Container:   container,
		Events:      p.events,
		Chain: &model.Chain{
			ID:     def.ID,
			Steps:  def.StepNames,
			SpanMs: span,
		},
		Notes: []string{def.Note},
	}
}

// expire drops partial chains whose window has passed. Called on every event,
// which is cheap because it only walks entries, and keeps memory flat under a
// long run.
func (e *Engine) expire(nowNs uint64) {
	const maxWindow = 5_000_000_000
	if nowNs < maxWindow {
		return
	}
	cutoff := nowNs - maxWindow

	for k, byChain := range e.state {
		for id, p := range byChain {
			if p != nil && p.lastNs < cutoff {
				delete(byChain, id)
			}
		}
		if len(byChain) == 0 {
			delete(e.state, k)
		}
	}
}

func (e *Engine) evictOne() {
	for k := range e.state {
		delete(e.state, k)
		return
	}
}

// ChainByID exposes definitions to the reporter.
func ChainByID(id string) (ChainDef, bool) {
	for _, c := range DefaultChains {
		if c.ID == id {
			return c, true
		}
	}
	return ChainDef{}, false
}
