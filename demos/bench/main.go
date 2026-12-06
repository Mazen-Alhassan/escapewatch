//go:build linux

// bench is the overhead workload and load generator in one static binary.
//
//	bench serve :8080    HTTP server that opens files per request, so every
//	                     request hits the agent's hottest probes (openat and
//	                     security_file_open). If the agent costs anything, it
//	                     costs it here.
//	bench load URL N D   N clients against URL for D seconds, prints rps/p50/p99.
//	bench syscall N      tight loop of N openat calls, prints ns/op.
//
// A file-serving workload is the point: something that never touches the probed
// syscalls would show ~zero overhead and prove nothing.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bench serve|load ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2])
	case "load":
		load(os.Args[2], atoi(os.Args[3]), atoi(os.Args[4]))
	case "syscall":
		syscallBench(atoi(os.Args[2]))
	default:
		fmt.Fprintln(os.Stderr, "unknown mode", os.Args[1])
		os.Exit(2)
	}
}

// syscallBench times a tight loop of openat calls and prints nanoseconds per
// call. Each open passes through the agent's openat tracepoint and its
// security_file_open kprobe, so the difference between this number with the
// agent off and with it on is the probe cost per hooked syscall, directly.
//
// This is measured instead of wall-clock HTTP throughput because it is robust
// to a noisy shared VM: the loop is CPU bound and self-timed on one monotonic
// clock, so scheduling jitter averages out over millions of iterations in a way
// it never does for a 20-second throughput sample.
func syscallBench(count int) {
	if count <= 0 {
		count = 2_000_000
	}
	path := "/tmp/bench-body"
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cpath := append([]byte(path), 0)

	// Warm the file cache and the code path.
	for i := 0; i < 10000; i++ {
		fd, _ := unix.Open(path, unix.O_RDONLY, 0)
		if fd >= 0 {
			unix.Close(fd)
		}
	}

	start := time.Now()
	for i := 0; i < count; i++ {
		fd, _, _ := unix.Syscall(unix.SYS_OPENAT,
			uintptr(cwdFD()), uintptr(unsafe.Pointer(&cpath[0])), uintptr(unix.O_RDONLY))
		if int(fd) >= 0 {
			unix.Close(int(fd))
		}
	}
	elapsed := time.Since(start)

	out := map[string]any{
		"count":  count,
		"ns_per_op": float64(elapsed.Nanoseconds()) / float64(count),
		"total_ms":  float64(elapsed.Nanoseconds()) / 1e6,
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}

func cwdFD() int { return int(unix.AT_FDCWD) }

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// serve does OPENS file opens on each request. Each open is a real openat plus
// a security_file_open, the agent's two hottest probes, so the per-request
// probe cost is amplified to a level a noisy VM can actually measure. OPENS
// defaults high for exactly that reason: a handler that opened one file would
// leave the agent's cost below the measurement floor and prove nothing.
func serve(addr string) {
	opens := 24
	if v := os.Getenv("OPENS"); v != "" {
		if n := atoi(v); n > 0 {
			opens = n
		}
	}
	_ = os.WriteFile("/tmp/bench-body", make([]byte, 512), 0o644)

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < opens; i++ {
			f, err := os.Open("/tmp/bench-body")
			if err != nil {
				http.Error(w, "err", 500)
				return
			}
			f.Close()
		}
		w.Write([]byte("ok"))
	})
	_ = http.ListenAndServe(addr, nil)
}

type result struct {
	Requests int     `json:"requests"`
	Errors   int     `json:"errors"`
	RPS      float64 `json:"rps"`
	P50Ms    float64 `json:"p50_ms"`
	P99Ms    float64 `json:"p99_ms"`
}

func load(url string, conc, seconds int) {
	var (
		reqs  atomic.Int64
		errs  atomic.Int64
		mu    sync.Mutex
		lats  []float64
		wg    sync.WaitGroup
	)

	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)

	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]float64, 0, 4096)
			for time.Now().Before(deadline) {
				t0 := time.Now()
				resp, err := client.Get(url)
				d := time.Since(t0)
				if err != nil {
					errs.Add(1)
					continue
				}
				// Drain and close so the connection is reused.
				_, _ = resp.Body.Read(make([]byte, 4096))
				resp.Body.Close()
				reqs.Add(1)
				local = append(local, float64(d.Nanoseconds())/1e6)
			}
			mu.Lock()
			lats = append(lats, local...)
			mu.Unlock()
		}()
	}
	wg.Wait()

	sort.Float64s(lats)
	pick := func(p float64) float64 {
		if len(lats) == 0 {
			return 0
		}
		i := int(p * float64(len(lats)-1))
		if i < 0 {
			i = 0
		}
		if i >= len(lats) {
			i = len(lats) - 1
		}
		return lats[i]
	}

	res := result{
		Requests: int(reqs.Load()),
		Errors:   int(errs.Load()),
		RPS:      float64(reqs.Load()) / float64(seconds),
		P50Ms:    pick(0.50),
		P99Ms:    pick(0.99),
	}
	b, _ := json.Marshal(res)
	fmt.Println(string(b))
}
