package enrich

import (
	"testing"
	"time"
)

const hour = time.Hour

func TestExtractContainerID(t *testing.T) {
	id := "943e4484a0d0993ef0cb56c90c1b08d630e7dc9fc5cb300147af4771e7721e2b"
	cases := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"docker cgroupfs", "/docker/" + id, id, true},
		{"docker systemd", "/system.slice/docker-" + id + ".scope", id, true},
		{"kubepods cgroupfs", "/kubepods/besteffort/pod123-abc/" + id, id, true},
		{"containerd systemd", "/kubepods.slice/kubepods-burstable.slice/cri-containerd-" + id + ".scope", id, true},
		{"podman", "/libpod-" + id + ".scope", id, true},
		{"bare kernfs name", id, id, true},
		{"host root", "/", "", false},
		{"no hex run", "/system.slice/sshd.service", "", false},
		{"short hex not a container", "/docker/deadbeef", "", false},
		{"pod uid is not mistaken for container", "/kubepods/pod" + "12345678-1234-1234-1234-123456789abc", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ExtractContainerID(c.in)
			if ok != c.ok || got != c.want {
				t.Fatalf("ExtractContainerID(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
			}
		})
	}
}

func TestExtractRejectsOverlongHex(t *testing.T) {
	// A 65+ character hex run is not a container id and must not be truncated
	// into one.
	long := "943e4484a0d0993ef0cb56c90c1b08d630e7dc9fc5cb300147af4771e7721e2bAA"
	// 66 hex chars (the AA are not hex, so this is 64 then AA). Build a real 65.
	sixtyFive := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0"
	if _, ok := ExtractContainerID("/x/" + sixtyFive); ok {
		t.Fatalf("65-char hex run should not be read as a container id")
	}
	_ = long
}

func TestShortID(t *testing.T) {
	if got := ShortID("943e4484a0d0993ef0cb"); got != "943e4484a0d0" {
		t.Fatalf("ShortID = %q", got)
	}
	if got := ShortID("abc"); got != "abc" {
		t.Fatalf("ShortID short input = %q", got)
	}
}

func TestCacheNegativeAndPositiveTTL(t *testing.T) {
	c := newCache(4, 0, 0)
	c.put(1, idOnly("id1", "docker"), true)
	// zero TTL means immediately expired
	if _, ok := c.get(1); ok {
		t.Fatalf("entry with zero TTL should be expired")
	}
}

func TestCacheLRUEviction(t *testing.T) {
	c := newCache(2, hour, hour)
	c.put(1, idOnly("a", "docker"), true)
	c.put(2, idOnly("b", "docker"), true)
	_, _ = c.get(1)              // touch 1 so 2 is the LRU
	c.put(3, idOnly("c", "docker"), true) // evicts 2
	if _, ok := c.get(2); ok {
		t.Fatalf("key 2 should have been evicted")
	}
	if _, ok := c.get(1); !ok {
		t.Fatalf("key 1 was touched and should survive")
	}
	if _, ok := c.get(3); !ok {
		t.Fatalf("key 3 was just inserted")
	}
}

func TestPodFromLabels(t *testing.T) {
	if podFromLabels(nil) != nil {
		t.Fatalf("nil labels should give nil pod")
	}
	if podFromLabels(map[string]string{"foo": "bar"}) != nil {
		t.Fatalf("non-k8s labels should give nil pod")
	}
	p := podFromLabels(map[string]string{
		"io.kubernetes.pod.name":      "payments-api-7d",
		"io.kubernetes.pod.namespace": "prod",
	})
	if p == nil || p.Name == nil || *p.Name != "payments-api-7d" || p.Namespace == nil || *p.Namespace != "prod" {
		t.Fatalf("pod labels not parsed: %+v", p)
	}
}
