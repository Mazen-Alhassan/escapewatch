package rules

import (
	"testing"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

const hostPidNs = 4026531836 // a typical init pid namespace inode

func containerEvent(probe model.ProbeID, cgroup uint64, ts uint64) model.Event {
	return model.Event{
		ProbeIDRaw:  probe,
		Probe:       probe.String(),
		CgroupID:    cgroup,
		CgroupName:  "943e4484a0d0993ef0cb56c90c1b08d630e7dc9fc5cb300147af4771e7721e2b",
		TsNs:        ts,
		InContainer: true,
		Namespaces:  model.Namespaces{Pid: 4026532570}, // not the host ns
		Container: &model.Container{
			ID: "943e4484a0d0993ef0cb56c90c1b08d630e7dc9fc5cb300147af4771e7721e2b",
		},
		Args: map[string]any{},
	}
}

func TestDockerSocketFiresInContainerOnly(t *testing.T) {
	e := NewEngine(hostPidNs)

	inside := containerEvent(model.ProbeConnect, 100, 1000)
	inside.Path = "/var/run/docker.sock"
	alerts, supp := e.Eval(&inside)
	if len(alerts) != 1 || alerts[0].TechniqueID != "EW-002" {
		t.Fatalf("expected EW-002 from container, got %+v", alerts)
	}
	if len(supp) != 0 {
		t.Fatalf("did not expect suppression, got %+v", supp)
	}

	host := containerEvent(model.ProbeConnect, 0, 1000)
	host.InContainer = false
	host.Container = nil
	host.Namespaces.Pid = hostPidNs
	host.Path = "/var/run/docker.sock"
	alerts, supp = e.Eval(&host)
	if len(alerts) != 0 {
		t.Fatalf("host connect to docker.sock should not alert, got %+v", alerts)
	}
	if len(supp) != 1 || supp[0].Filter != "connect_host_process" {
		t.Fatalf("expected connect_host_process suppression, got %+v", supp)
	}
}

// The load-bearing filter: runtime mount storms during container creation must
// be suppressed, and the identical syscall after startup must not be.
func TestRuntimeInitMountSuppressedThenNot(t *testing.T) {
	e := NewEngine(hostPidNs)
	const cg = 200

	// runc:[2:INIT] is in the host pid namespace during creation.
	runcMount := containerEvent(model.ProbeMount, cg, 1000)
	runcMount.Comm = "runc:[2:INIT]"
	runcMount.Namespaces.Pid = hostPidNs

	alerts, supp := e.Eval(&runcMount)
	if len(alerts) != 0 {
		t.Fatalf("runc init mount should be suppressed, got alert %+v", alerts)
	}
	if len(supp) != 1 || supp[0].Filter != "runtime_container_init" {
		t.Fatalf("expected runtime_container_init suppression, got %+v", supp)
	}

	// The entrypoint execs, ending container setup.
	entrypoint := containerEvent(model.ProbeExecve, cg, 1500)
	entrypoint.Comm = "runc:[2:INIT]"
	entrypoint.Namespaces.Pid = hostPidNs
	e.Eval(&entrypoint)
	if !e.InitDone(cg) {
		t.Fatalf("entrypoint exec should mark init done")
	}

	// A mount after startup, even from a process claiming to be runc, must fire.
	lateMount := containerEvent(model.ProbeMount, cg, 5000)
	lateMount.Comm = "runc:[2:INIT]" // attacker-chosen name does not help them now
	lateMount.Namespaces.Pid = 4026532570
	lateMount.Path = "/dev/sda1"
	alerts, supp = e.Eval(&lateMount)
	if len(alerts) != 1 || alerts[0].TechniqueID != "EW-005" {
		t.Fatalf("post-startup mount should fire EW-005, got alerts=%+v supp=%+v", alerts, supp)
	}
}

func TestRuntimeInitBackstopExpires(t *testing.T) {
	e := NewEngine(hostPidNs)
	const cg = 300

	// First sight of the cgroup at t=0 via some event.
	first := containerEvent(model.ProbeExecve, cg, 0)
	first.Comm = "sh"
	first.Namespaces.Pid = 4026532570
	e.Eval(&first)

	// A runtime-named mount long after the backstop window, with no entrypoint
	// exec recorded, must not be suppressed forever.
	late := containerEvent(model.ProbeMount, cg, e.StartupWindowNs+1)
	late.Comm = "runc"
	late.Namespaces.Pid = hostPidNs
	alerts, _ := e.Eval(&late)
	if len(alerts) != 1 {
		t.Fatalf("mount past the startup backstop should fire, got %+v", alerts)
	}
}

func TestPrivilegedContainerCapSuppressed(t *testing.T) {
	e := NewEngine(hostPidNs)

	priv := containerEvent(model.ProbeCapCapable, 400, 1000)
	priv.Container.Privileged = true
	priv.Args["cap"] = "CAP_SYS_ADMIN"
	alerts, supp := e.Eval(&priv)
	if len(alerts) != 0 {
		t.Fatalf("privileged container cap use should be suppressed, got %+v", alerts)
	}
	if len(supp) != 1 || supp[0].Filter != "cap_privileged_container" {
		t.Fatalf("expected cap_privileged_container suppression, got %+v", supp)
	}

	nonpriv := containerEvent(model.ProbeCapCapable, 401, 1000)
	nonpriv.Args["cap"] = "CAP_SYS_ADMIN"
	alerts, _ = e.Eval(&nonpriv)
	if len(alerts) != 1 || alerts[0].TechniqueID != "EW-007" {
		t.Fatalf("non-privileged cap use should fire EW-007, got %+v", alerts)
	}
}

func TestProcSelfExeFires(t *testing.T) {
	e := NewEngine(hostPidNs)
	ev := containerEvent(model.ProbeFileOpen, 500, 1000)
	ev.ArgA = uint64(model.FileExe)
	ev.Path = "/proc/self/exe"
	alerts, _ := e.Eval(&ev)
	if len(alerts) != 1 || alerts[0].TechniqueID != "EW-001" || alerts[0].Severity != model.SevCritical {
		t.Fatalf("proc/self/exe write should fire critical EW-001, got %+v", alerts)
	}
}

func TestEveryTechniqueHasStableID(t *testing.T) {
	seen := map[string]bool{}
	for _, tq := range Techniques {
		if seen[tq.ID] {
			t.Fatalf("duplicate technique id %s", tq.ID)
		}
		seen[tq.ID] = true
		if tq.Severity == "" || tq.Name == "" || tq.Probe == "" {
			t.Fatalf("technique %s missing metadata", tq.ID)
		}
	}
	if len(Techniques) != 8 {
		t.Fatalf("expected 8 techniques, got %d", len(Techniques))
	}
}
