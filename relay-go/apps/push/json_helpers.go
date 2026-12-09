package main

import (
	"bytes"
	"encoding/json"
)

// marshalJSONNoEscape matches JSON.stringify: no HTML escaping and no
// insignificant whitespace.
func marshalJSONNoEscape(value any) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil
	}
	out := buffer.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out
}

func writeJSONField(buffer *bytes.Buffer, wrote *bool, key string, value []byte) {
	if *wrote {
		buffer.WriteByte(',')
	}
	*wrote = true
	buffer.Write(marshalJSONNoEscape(key))
	buffer.WriteByte(':')
	buffer.Write(value)
}
