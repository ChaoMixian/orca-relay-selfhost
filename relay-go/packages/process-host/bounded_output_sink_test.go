package processhost

import (
	"bytes"
	"testing"
)

func TestBoundedOutputReadsEmptyAndCollects(t *testing.T) {
	sink := NewOutputSink(10, CaptureHead)
	if got := sink.Text(); got != "" {
		t.Fatalf("empty text = %q", got)
	}
	sink.Write([]byte("one"))
	if got := sink.Text(); got != "one" {
		t.Fatalf("text = %q", got)
	}
	sink.Write([]byte("two"))
	if got := sink.Text(); got != "onetwo" {
		t.Fatalf("text = %q", got)
	}
	if sink.Truncated() {
		t.Fatal("unexpected truncation")
	}
}

func TestBoundedOutputDecodesUTF8AtEveryBoundary(t *testing.T) {
	value := []byte("a💻é\r\nb")
	for split := 0; split <= len(value); split++ {
		for limit := 0; limit <= len(value)+1; limit++ {
			sink := NewOutputSink(limit, CaptureHead)
			sink.Write(value[:split])
			sink.Write(value[split:])
			expected := value
			if limit < len(expected) {
				expected = expected[:limit]
			}
			if got := sink.Text(); got != utf8String(expected) {
				t.Fatalf("split=%d limit=%d text=%q want %q", split, limit, got, expected)
			}
			if sink.Truncated() != (len(value) > limit) {
				t.Fatalf("split=%d limit=%d truncated=%v", split, limit, sink.Truncated())
			}
		}
	}
}

func TestBoundedOutputClipsSingleChunk(t *testing.T) {
	sink := NewOutputSink(3, CaptureHead)
	sink.Write([]byte("a💻"))
	if got := sink.Text(); got != "a\xef\xbf\xbd" {
		t.Fatalf("text = %q", got)
	}
	if !sink.Truncated() {
		t.Fatal("expected truncation")
	}
}

func TestBoundedOutputKeepsTailAcrossReadsAndOversizedBuffers(t *testing.T) {
	sink := NewOutputSink(4, CaptureTail)
	if got := sink.Buffer(); len(got) != 0 {
		t.Fatalf("empty buffer = %v", got)
	}
	sink.Write([]byte("abc"))
	if got := sink.Text(); got != "abc" {
		t.Fatalf("text = %q", got)
	}
	sink.Write([]byte("def"))
	snapshot := sink.Buffer()
	if !bytes.Equal(snapshot, []byte("cdef")) {
		t.Fatalf("snapshot = %q", snapshot)
	}
	snapshot[0] = 0
	if got := sink.Text(); got != "cdef" {
		t.Fatalf("snapshot aliased sink: %q", got)
	}
	oversized := append(make([]byte, 12*1024*1024), []byte("tail")...)
	sink.Write(oversized)
	for index := range oversized {
		oversized[index] = 0
	}
	if got := sink.Buffer(); !bytes.Equal(got, []byte("tail")) {
		t.Fatalf("buffer = %q", got)
	}
	if !sink.Truncated() {
		t.Fatal("expected truncation")
	}
}

func TestBoundedOutputRetainsNewestUTF8Bytes(t *testing.T) {
	value := []byte("a💻é\r\nb")
	for split := 0; split <= len(value); split++ {
		for limit := 0; limit <= len(value)+1; limit++ {
			sink := NewOutputSink(limit, CaptureTail)
			sink.Write(value[:split])
			sink.Write(value[split:])
			start := len(value) - limit
			if start < 0 {
				start = 0
			}
			expected := value[start:]
			if got := sink.Buffer(); !bytes.Equal(got, expected) {
				t.Fatalf("split=%d limit=%d buffer=%q want %q", split, limit, got, expected)
			}
			if got := sink.Text(); got != utf8String(expected) {
				t.Fatalf("split=%d limit=%d text=%q want %q", split, limit, got, expected)
			}
			if sink.Truncated() != (len(value) > limit) {
				t.Fatalf("split=%d limit=%d truncated=%v", split, limit, sink.Truncated())
			}
		}
	}
}
