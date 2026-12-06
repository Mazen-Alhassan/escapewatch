package model

import "testing"

// The kernel writes a fixed C struct into the ring buffer and the Go side casts
// the bytes back. If these drift, attribution silently corrupts, so the size is
// pinned here as a tripwire: change struct event in the C source and this test
// fails until RawEvent is updated to match.
func TestRawEventSizeIsStable(t *testing.T) {
	const want = 424
	if RawEventSize != want {
		t.Fatalf("RawEvent size is %d, expected %d; kernel struct event and model.RawEvent have drifted", RawEventSize, want)
	}
}

func TestCStrTrimsNul(t *testing.T) {
	b := []byte{'c', 'u', 'r', 'l', 0, 0, 0}
	if got := CStr(b); got != "curl" {
		t.Fatalf("CStr = %q", got)
	}
	if got := CStr([]byte{'a', 'b', 'c'}); got != "abc" {
		t.Fatalf("CStr no nul = %q", got)
	}
}

func TestDecodeRawRejectsShort(t *testing.T) {
	if _, ok := DecodeRaw(make([]byte, 10)); ok {
		t.Fatalf("short sample should be rejected")
	}
	if _, ok := DecodeRaw(make([]byte, RawEventSize)); !ok {
		t.Fatalf("full-size sample should decode")
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityRank(SevCritical) <= SeverityRank(SevHigh) {
		t.Fatalf("critical should outrank high")
	}
	if SeverityRank(SevHigh) <= SeverityRank(SevMedium) {
		t.Fatalf("high should outrank medium")
	}
	if SeverityRank(Severity("nonsense")) != 0 {
		t.Fatalf("unknown severity ranks 0")
	}
}
