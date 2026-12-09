package processhost

import (
	"bytes"
	"errors"
)

var (
	// ErrRetainedSuffixLimit rejects a negative or non-integer suffix bound.
	ErrRetainedSuffixLimit = errors.New("Retained suffix limit must be a non-negative safe integer")
	// ErrSuffixLimit rejects a negative or non-integer suffix bound.
	ErrSuffixLimit = errors.New("Suffix limit must be a non-negative safe integer")
	// ErrPrefixExceedsRetained rejects a prefix longer than the retained bytes.
	ErrPrefixExceedsRetained = errors.New("Prefix length exceeds retained bytes")
)

// GrowingByteBuffer is a byte queue with O(1) prefix discards.
type GrowingByteBuffer struct {
	storage []byte
	// Live bytes are storage[start, start+length).
	start  int
	length int
}

// NewGrowingByteBuffer returns an empty buffer.
func NewGrowingByteBuffer() *GrowingByteBuffer { return &GrowingByteBuffer{} }

// ByteLength reports the number of retained bytes.
func (b *GrowingByteBuffer) ByteLength() int { return b.length }

// Append appends bytes.
func (b *GrowingByteBuffer) Append(bytes []byte) {
	if len(bytes) == 0 {
		return
	}
	required := b.length + len(bytes)
	if b.start+required > len(b.storage) {
		b.reclaimHeadRoom(required)
	}
	copy(b.storage[b.start+b.length:], bytes)
	b.length = required
}

// AppendRetainedSuffix appends bytes while retaining only the newest maxBytes.
func (b *GrowingByteBuffer) AppendRetainedSuffix(bytes []byte, maxBytes int) error {
	if maxBytes < 0 {
		return ErrRetainedSuffixLimit
	}
	if maxBytes == 0 {
		b.Clear()
		return nil
	}
	if len(bytes) >= maxBytes {
		b.storage = append([]byte(nil), bytes[len(bytes)-maxBytes:]...)
		b.start = 0
		b.length = maxBytes
		return nil
	}
	b.RetainSuffix(maxBytes - len(bytes))
	b.Append(bytes)
	return nil
}

// IndexOfByte finds value at or after byteOffset, relative to the live bytes.
func (b *GrowingByteBuffer) IndexOfByte(value byte, byteOffset int) int {
	if byteOffset < 0 {
		byteOffset = 0
	}
	if byteOffset > b.length {
		return -1
	}
	index := bytes.IndexByte(b.storage[b.start+byteOffset:b.start+b.length], value)
	if index < 0 {
		return -1
	}
	return byteOffset + index
}

// TakePrefixString decodes byteLength bytes from the front and discards them.
func (b *GrowingByteBuffer) TakePrefixString(byteLength int) (string, error) {
	if byteLength < 0 || byteLength > b.length {
		return "", ErrPrefixExceedsRetained
	}
	value := utf8String(b.storage[b.start : b.start+byteLength])
	b.DiscardPrefix(byteLength)
	return value, nil
}

// DiscardPrefix drops byteLength bytes from the front.
func (b *GrowingByteBuffer) DiscardPrefix(byteLength int) error {
	if byteLength < 0 || byteLength > b.length {
		return ErrPrefixExceedsRetained
	}
	b.start += byteLength
	b.length -= byteLength
	if b.length == 0 {
		b.start = 0
	}
	return nil
}

// RetainSuffix drops bytes so at most maxBytes remain.
func (b *GrowingByteBuffer) RetainSuffix(maxBytes int) error {
	if maxBytes < 0 {
		return ErrSuffixLimit
	}
	if b.length <= maxBytes {
		return nil
	}
	b.start += b.length - maxBytes
	b.length = maxBytes
	if b.length == 0 {
		b.start = 0
	}
	return nil
}

// String decodes the retained bytes.
func (b *GrowingByteBuffer) String() string {
	return utf8String(b.storage[b.start : b.start+b.length])
}

// Bytes returns a copy of the retained bytes.
func (b *GrowingByteBuffer) Bytes() []byte {
	return append([]byte(nil), b.storage[b.start:b.start+b.length]...)
}

// TakeString returns the decoded retained bytes and clears the buffer.
func (b *GrowingByteBuffer) TakeString() string {
	value := b.String()
	b.Clear()
	return value
}

// TakeBytes returns a view over the released storage and clears the buffer.
// The buffer never writes to the released storage again.
func (b *GrowingByteBuffer) TakeBytes() []byte {
	value := b.storage[b.start : b.start+b.length : b.start+b.length]
	b.Clear()
	return value
}

// Clear drops all retained bytes.
func (b *GrowingByteBuffer) Clear() {
	b.storage = nil
	b.start = 0
	b.length = 0
}

func (b *GrowingByteBuffer) reclaimHeadRoom(required int) {
	if required*2 <= len(b.storage) {
		copy(b.storage, b.storage[b.start:b.start+b.length])
	} else {
		capacity := required
		if doubled := len(b.storage) * 2; doubled > capacity {
			capacity = doubled
		}
		if capacity < 256 {
			capacity = 256
		}
		next := make([]byte, capacity)
		copy(next, b.storage[b.start:b.start+b.length])
		b.storage = next
	}
	b.start = 0
}
