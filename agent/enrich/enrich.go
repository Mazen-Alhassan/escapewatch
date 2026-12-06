// Package enrich turns a cgroup id into "this happened in container
// payments-api, image alpine:3.20". It's the non-eBPF half of the project and
// where most of the edge cases live: cgroup paths differ per runtime, the
// process may already be gone, and hitting the runtime API on every event is a
// good way to DoS yourself during an escape burst. Hence the cache.
package enrich

import (
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mazen-Alhassan/escapewatch/agent/model"
)

// ---------------------------------------------------------------------------
// cgroup path parsing
// ---------------------------------------------------------------------------

// ExtractContainerID finds a container id inside a cgroup name or path.
//
// Rather than enumerating the shapes each runtime uses, this looks for a run of
// 64 hex characters anywhere in the string. That one rule covers all of:
//
//	/docker/<id>                                    Docker, cgroupfs driver
//	/system.slice/docker-<id>.scope                 Docker, systemd driver
//	/kubepods/besteffort/pod<uid>/<id>              kubelet, cgroupfs
//	/kubepods.slice/.../cri-containerd-<id>.scope   containerd, systemd
//	/libpod-<id>.scope                              Podman
//
// The cost is that any directory named with 64 hex characters would be read as
// a container id. Nothing else in a normal cgroup hierarchy is named that way.
func ExtractContainerID(s string) (string, bool) {
	const want = 64
	run := 0
	for i := 0; i < len(s); i++ {
		if isHex(s[i]) {
			run++
			if run == want {
				// Reject a longer hex run: a 65+ character token is not an id.
				if i+1 < len(s) && isHex(s[i+1]) {
					// Skip to the end of this run and keep looking.
					for i+1 < len(s) && isHex(s[i+1]) {
						i++
					}
					run = 0
					continue
				}
				return s[i-want+1 : i+1], true
			}
		} else {
			run = 0
		}
	}
	return "", false
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

// ShortID is the 12 character form operators actually read.
func ShortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

type entry struct {
	meta    *model.Container
	found   bool
	expires time.Time
	elem    *list.Element
}

// cache is a small LRU keyed on the numeric cgroup id (not the 64-char string,
// to keep a hash off the hot path; the id lives in the value).
//
// It caches misses too, which matters more than it sounds. Host processes and
// already-removed containers always miss, and without negative caching an escape
// burst becomes a flood of lookups against the runtime, i.e. a self-inflicted
// outage. Negative entries expire faster than positive ones, since an unknown id
// can later become known.
type cache struct {
	mu     sync.Mutex
	m      map[uint64]*entry
	order  *list.List
	cap    int
	posTTL time.Duration
	negTTL time.Duration
}

func newCache(capacity int, posTTL, negTTL time.Duration) *cache {
	return &cache{
		m:      make(map[uint64]*entry, capacity),
		order:  list.New(),
		cap:    capacity,
		posTTL: posTTL,
		negTTL: negTTL,
	}
}

func (c *cache) get(key uint64) (*entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok {
		return nil, false
	}
	if time.Now().After(e.expires) {
		c.order.Remove(e.elem)
		delete(c.m, key)
		return nil, false
	}
	c.order.MoveToFront(e.elem)
	return e, true
}

func (c *cache) put(key uint64, meta *model.Container, found bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	ttl := c.negTTL
	if found {
		ttl = c.posTTL
	}
	if e, ok := c.m[key]; ok {
		e.meta, e.found, e.expires = meta, found, time.Now().Add(ttl)
		c.order.MoveToFront(e.elem)
		return
	}
	e := &entry{meta: meta, found: found, expires: time.Now().Add(ttl)}
	e.elem = c.order.PushFront(key)
	c.m[key] = e

	for c.order.Len() > c.cap {
		back := c.order.Back()
		if back == nil {
			break
		}
		k := back.Value.(uint64)
		c.order.Remove(back)
		delete(c.m, k)
	}
}

// ---------------------------------------------------------------------------
// Enricher
// ---------------------------------------------------------------------------

type Options struct {
	// DockerSocket is the runtime API socket. Empty disables API lookups and
	// leaves enrichment at id level only.
	DockerSocket string
	CacheSize    int
	PositiveTTL  time.Duration
	NegativeTTL  time.Duration
	// APITimeout bounds a single metadata lookup. Detection must not stall
	// waiting on the runtime, so a timeout degrades to id-only enrichment
	// rather than blocking the event loop.
	APITimeout time.Duration
}

func DefaultOptions() Options {
	return Options{
		DockerSocket: "/var/run/docker.sock",
		CacheSize:    4096,
		PositiveTTL:  10 * time.Minute,
		NegativeTTL:  30 * time.Second,
		APITimeout:   250 * time.Millisecond,
	}
}

type Enricher struct {
	opts   Options
	cache  *cache
	client *http.Client

	hits     atomic.Int64
	misses   atomic.Int64
	apiCalls atomic.Int64
	apiFails atomic.Int64
	apiNanos atomic.Int64

	runtimeName string
	apiUp       bool
}

func New(opts Options) *Enricher {
	e := &Enricher{
		opts:        opts,
		cache:       newCache(opts.CacheSize, opts.PositiveTTL, opts.NegativeTTL),
		runtimeName: "unknown",
	}

	if opts.DockerSocket != "" {
		if _, err := os.Stat(opts.DockerSocket); err == nil {
			e.client = &http.Client{
				Timeout: opts.APITimeout,
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						var d net.Dialer
						return d.DialContext(ctx, "unix", opts.DockerSocket)
					},
					MaxIdleConns:    8,
					IdleConnTimeout: 30 * time.Second,
				},
			}
			e.runtimeName = "docker"
			e.apiUp = true
		}
	}
	return e
}

func (e *Enricher) RuntimeName() string { return e.runtimeName }
func (e *Enricher) APIAvailable() bool  { return e.apiUp }
func (e *Enricher) Hits() int           { return int(e.hits.Load()) }
func (e *Enricher) Misses() int         { return int(e.misses.Load()) }
func (e *Enricher) APICalls() int       { return int(e.apiCalls.Load()) }

// Enrich fills in ev.Container and ev.InContainer in place.
//
// It also records how long any runtime API call took on ev.EnrichWaitUs, so
// that the detection latency the report quotes can exclude it. Blending a
// 40 millisecond cache miss into a microsecond detection number would make
// the headline figure meaningless.
func (e *Enricher) Enrich(ev *model.Event) {
	id, ok := ExtractContainerID(ev.CgroupName)
	if !ok {
		ev.InContainer = false
		ev.Container = nil
		return
	}

	ev.InContainer = true

	if ent, hit := e.cache.get(ev.CgroupID); hit {
		e.hits.Add(1)
		if ent.found {
			ev.Container = ent.meta
		} else {
			ev.Container = idOnly(id, e.runtimeName)
		}
		return
	}

	e.misses.Add(1)

	if !e.apiUp {
		meta := idOnly(id, e.runtimeName)
		e.cache.put(ev.CgroupID, meta, false)
		ev.Container = meta
		return
	}

	start := time.Now()
	meta, err := e.lookupDocker(id)
	elapsed := time.Since(start)
	e.apiCalls.Add(1)
	e.apiNanos.Add(elapsed.Nanoseconds())
	ev.EnrichWaitUs = float64(elapsed.Nanoseconds()) / 1000.0

	if err != nil {
		e.apiFails.Add(1)
		fallback := idOnly(id, e.runtimeName)
		e.cache.put(ev.CgroupID, fallback, false)
		ev.Container = fallback
		return
	}

	e.cache.put(ev.CgroupID, meta, true)
	ev.Container = meta
}

func idOnly(id, runtime string) *model.Container {
	return &model.Container{
		ID:      id,
		ShortID: ShortID(id),
		Name:    "",
		Image:   "",
		Runtime: runtime,
		Pod:     nil,
	}
}

// dockerInspect is the subset of /containers/<id>/json that matters here.
type dockerInspect struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Config struct {
		Image  string            `json:"Image"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		Privileged bool `json:"Privileged"`
	} `json:"HostConfig"`
}

func (e *Enricher) lookupDocker(id string) (*model.Container, error) {
	ctx, cancel := context.WithTimeout(context.Background(), e.opts.APITimeout)
	defer cancel()

	url := fmt.Sprintf("http://docker/containers/%s/json", id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker inspect %s: status %d", ShortID(id), resp.StatusCode)
	}

	var di dockerInspect
	if err := json.NewDecoder(resp.Body).Decode(&di); err != nil {
		return nil, err
	}

	c := &model.Container{
		ID:         id,
		ShortID:    ShortID(id),
		Name:       strings.TrimPrefix(di.Name, "/"),
		Image:      di.Config.Image,
		Runtime:    e.runtimeName,
		Privileged: di.HostConfig.Privileged,
		Pod:        podFromLabels(di.Config.Labels),
	}
	return c, nil
}

// podFromLabels reads the Kubernetes identity the CRI writes onto every
// container it creates. Present under both dockershim and containerd CRI.
func podFromLabels(labels map[string]string) *model.Pod {
	if labels == nil {
		return nil
	}
	name := labels["io.kubernetes.pod.name"]
	ns := labels["io.kubernetes.pod.namespace"]
	if name == "" && ns == "" {
		return nil
	}
	p := &model.Pod{}
	if name != "" {
		n := name
		p.Name = &n
	}
	if ns != "" {
		s := ns
		p.Namespace = &s
	}
	return p
}
