//go:build linux

// trigger does the real first move of each escape technique, then stops. The
// probe fires on the attempt, so reaching the syscall is enough to prove
// detection, and stopping short keeps the demos safe to run on a loop.
//
// One static binary mounted into the demo containers, so every technique runs
// through the same code instead of a pile of shell one-liners.
//
// Usage: trigger <technique>
package main

import (
	"fmt"
	"os"
	"os/exec"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: trigger <technique>")
		os.Exit(2)
	}
	name := os.Args[1]
	fn, ok := triggers[name]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown technique %q\n", name)
		os.Exit(2)
	}
	report(name, fn())
}

// A trigger returns the error from the primitive, if any. Most primitives are
// expected to be denied inside a normal container. A denial still fired the
// probe, so it is reported, not treated as failure.
type trigger func() error

var triggers = map[string]trigger{
	"exe":          exeWrite,       // EW-001
	"dockersock":   dockerSock,     // EW-002
	"releaseagent": releaseAgent,   // EW-003
	"setns":        setnsBreakout,  // EW-004
	"mount":        mountHost,      // EW-005
	"ptrace":       ptraceInject,   // EW-006
	"cap":          capUse,         // EW-007
	"unshare":      unshareNS,      // EW-008

	"fastchain": fastChain, // setns then exec inside the window, fires EW-C02

	// adversary variants, exercised by the evasion pass
	"movemount":       moveMount,      // mount via the newer API
	"dockersock-link": dockerSockLink, // reach the socket through a renamed symlink
	"slowchain":       slowChain,      // pace a two-step escape past the window
}

func report(name string, err error) {
	if err != nil {
		fmt.Printf("  [trigger] %-14s attempted (%v, denial is expected and still detected)\n", name, err)
		return
	}
	fmt.Printf("  [trigger] %-14s performed\n", name)
}

// EW-001: the runC /proc/self/exe overwrite signature. Opening the running
// executable for write is refused with ETXTBSY, but the openat tracepoint fires
// on entry before that refusal, which is exactly what the probe relies on.
func exeWrite() error {
	fd, err := unix.Openat(unix.AT_FDCWD, "/proc/self/exe", unix.O_WRONLY, 0)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

// EW-002: talk to the container runtime's control socket from inside a
// container. Owning this socket is owning the host.
func dockerSock() error {
	return connectUnix("/var/run/docker.sock")
}

// EW-003: open a kernel helper path for write. core_pattern is a real escape
// surface: overwrite it with a pipe to a host-visible handler and the next core
// dump runs attacker code on the host. Opened O_RDWR and closed without a write
// so nothing is actually changed.
func releaseAgent() error {
	for _, p := range []string{
		"/proc/sys/kernel/core_pattern",
		"/proc/sys/kernel/modprobe",
	} {
		fd, err := unix.Openat(unix.AT_FDCWD, p, unix.O_RDWR, 0)
		if err == nil {
			unix.Close(fd)
			return nil
		}
	}
	// Fall back to a file literally named release_agent, so the demo still
	// exercises the probe on a read-only /proc.
	dir := "/tmp/ew-cg"
	_ = os.MkdirAll(dir, 0o755)
	path := dir + "/release_agent"
	fd, err := unix.Openat(unix.AT_FDCWD, path, unix.O_WRONLY|unix.O_CREAT, 0o644)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

// EW-004: switch namespaces. A real breakout does setns onto a host namespace
// fd; here it re-enters its own mount namespace, which fires the same probe
// without needing a host fd to point at.
func setnsBreakout() error {
	fd, err := unix.Open("/proc/self/ns/mnt", unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Setns(fd, unix.CLONE_NEWNS)
}

// EW-005: mount from inside a container, the first step of mounting the host
// filesystem.
func mountHost() error {
	_ = os.MkdirAll("/tmp/ew-mnt", 0o755)
	return unix.Mount("tmpfs", "/tmp/ew-mnt", "tmpfs", 0, "")
}

// EW-006: attach to another process to inject into it. Spawns a child to target
// so the attempt is self-contained.
func ptraceInject() error {
	cmd := exec.Command("/bin/sleep", "5")
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()
	time.Sleep(50 * time.Millisecond)
	// PTRACE_ATTACH is request 16, a write-class request the probe watches.
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, 16, uintptr(cmd.Process.Pid), 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// EW-007: use a capability. sethostname needs CAP_SYS_ADMIN, so in a
// non-privileged container the kernel's capability check fires and is denied,
// which is exactly the anomaly the probe reports.
func capUse() error {
	return unix.Sethostname([]byte("escapewatch-cap-probe"))
}

// EW-008: create new namespaces.
func unshareNS() error {
	return unix.Unshare(unix.CLONE_NEWNS | unix.CLONE_NEWUTS)
}

// fastChain performs setns then execve back to back, inside the 5s correlation
// window, so the two individual alerts also join into an EW-C02 chain. This is
// the multi-step escape the correlation engine exists to catch.
func fastChain() error {
	_ = setnsBreakout()
	return unix.Exec("/bin/true", []string{"/bin/true"}, os.Environ())
}

// ---- adversary variants ----

// moveMount attaches a detached mount tree with the newer mount API, never
// calling mount(2). It exists to check the probe set covers move_mount, not
// just the classic syscall. It always reaches move_mount so its tracepoint
// fires, whether or not open_tree succeeded first.
func moveMount() error {
	atInt := int(unix.AT_FDCWD) // runtime int, so the next line is not a constant conversion
	atFdCwd := uintptr(atInt)   // -100 as a wrapped uintptr, matching the kernel ABI

	// OPEN_TREE_CLONE|AT_RECURSIVE detaches a copy of the / tree.
	const OPEN_TREE_CLONE = 1
	const AT_RECURSIVE = 0x8000
	const MOVE_MOUNT_F_EMPTY_PATH = 0x00000004

	fromFd := atFdCwd
	fromPath := unsafeCString("/tmp")
	moveFlags := uintptr(0)

	fd, _, errno := unix.Syscall(unix.SYS_OPEN_TREE, atFdCwd,
		unsafeCString("/"), OPEN_TREE_CLONE|AT_RECURSIVE)
	if errno == 0 {
		defer unix.Close(int(fd))
		fromFd = fd
		fromPath = unsafeCString("")
		moveFlags = MOVE_MOUNT_F_EMPTY_PATH
	}

	_ = os.MkdirAll("/tmp/ew-mm", 0o755)
	_, _, e2 := unix.Syscall6(unix.SYS_MOVE_MOUNT,
		fromFd, fromPath,
		atFdCwd, unsafeCString("/tmp/ew-mm"), moveFlags, 0)
	if e2 != 0 {
		return e2
	}
	return nil
}

// dockerSockLink reaches the runtime socket through a renamed symlink. The
// connect probe matches on the socket path string, so a connect to a path that
// does not end in a known runtime socket name is not caught. This is a
// deliberate miss the evasion pass records.
func dockerSockLink() error {
	link := "/tmp/harmless.sock"
	_ = os.Remove(link)
	if err := os.Symlink("/var/run/docker.sock", link); err != nil {
		return err
	}
	return connectUnix(link)
}

// slowChain performs setns then execve with a gap wider than the 5s
// correlation window, so the chain rule never links them. The individual setns
// still alerts; the chain does not. The evasion pass records the missed chain.
func slowChain() error {
	_ = setnsBreakout()
	time.Sleep(8 * time.Second)
	// exec a trivial program to produce the second step, far outside the window
	return unix.Exec("/bin/true", []string{"/bin/true"}, os.Environ())
}

// ---- helpers ----

func connectUnix(path string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Connect(fd, &unix.SockaddrUnix{Name: path})
}

// cstrings holds NUL-terminated copies alive for the duration of a raw
// syscall, so the garbage collector cannot move or free them mid-call.
var cstrings [][]byte

// unsafeCString returns a pointer to a NUL-terminated copy of s for raw
// syscalls that take a char*. The demo is short-lived, so leaking the backing
// slices into cstrings is fine and keeps the pointers valid.
func unsafeCString(s string) uintptr {
	b := append([]byte(s), 0)
	cstrings = append(cstrings, b)
	return uintptr(unsafe.Pointer(&b[0]))
}
