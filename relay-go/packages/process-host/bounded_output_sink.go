package processhost

import "sync"

// OutputSink bounds captured output. Head capture keeps the first maxBytes;
// tail capture keeps the newest maxBytes.
type OutputSink struct {
	mu       sync.Mutex
	maxBytes int
	tail     bool
	chunks   [][]byte
	tailBuf  *GrowingByteBuffer
	bytes    int
}

// NewOutputSink builds a sink for maxBytes and the requested capture mode.
func NewOutputSink(maxBytes int, capture OutputCapture) *OutputSink {
	sink := &OutputSink{maxBytes: maxBytes, tail: capture == CaptureTail}
	if sink.tail {
		sink.tailBuf = NewGrowingByteBuffer()
	}
	return sink
}

// Write appends a chunk. String and byte chunks are both accepted.
func (s *OutputSink) Write(chunk []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tail {
		s.bytes += len(chunk)
		// maxBytes is never negative in practice; a negative limit retains nothing.
		if s.maxBytes < 0 {
			return
		}
		_ = s.tailBuf.AppendRetainedSuffix(chunk, s.maxBytes)
		return
	}
	remaining := s.maxBytes - s.bytes
	s.bytes += len(chunk)
	if remaining <= 0 {
		return
	}
	if len(chunk) > remaining {
		chunk = chunk[:remaining]
	}
	s.chunks = append(s.chunks, append([]byte(nil), chunk...))
}

// Buffer returns the retained bytes. The result does not alias the sink.
func (s *OutputSink) Buffer() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bufferLocked()
}

func (s *OutputSink) bufferLocked() []byte {
	if s.tail {
		return s.tailBuf.Bytes()
	}
	if len(s.chunks) == 0 {
		return []byte{}
	}
	if len(s.chunks) == 1 {
		return append([]byte(nil), s.chunks[0]...)
	}
	total := 0
	for _, chunk := range s.chunks {
		total += len(chunk)
	}
	out := make([]byte, 0, total)
	for _, chunk := range s.chunks {
		out = append(out, chunk...)
	}
	return out
}

// Text decodes the retained bytes as UTF-8.
func (s *OutputSink) Text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tail {
		return s.tailBuf.String()
	}
	return utf8String(s.bufferLocked())
}

// Truncated reports whether more bytes arrived than the capture limit.
func (s *OutputSink) Truncated() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytes > s.maxBytes
}

// CreateOutputSink mirrors the TypeScript factory.
func CreateOutputSink(maxBytes int, capture ...OutputCapture) *OutputSink {
	return NewOutputSink(maxBytes, defaultCapture(capture))
}
