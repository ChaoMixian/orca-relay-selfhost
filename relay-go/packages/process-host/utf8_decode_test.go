package processhost

import "testing"

func TestUTF8StringMatchesNodeReplacementBehavior(t *testing.T) {
	cases := []struct {
		name  string
		bytes []byte
		want  string
	}{
		{"truncated four byte", []byte{0xF0, 0x9F}, "\ufffd"},
		{"truncated four byte three", []byte{0xF0, 0x9F, 0x92}, "\ufffd"},
		{"overlong second byte", []byte{0xE0, 0x80}, "\ufffd\ufffd"},
		{"invalid overlong lead", []byte{0xC0, 0x80}, "\ufffd\ufffd"},
		{"lone continuation", []byte{0x80}, "\ufffd"},
		{"invalid lead run", []byte{0xF5, 0x80, 0x80, 0x80}, "\ufffd\ufffd\ufffd\ufffd"},
		{"surrogate", []byte{0xED, 0xA0, 0x80}, "\ufffd\ufffd\ufffd"},
		{"invalid mid sequence", []byte{0xE0, 0xA0, 0x41}, "\ufffdA"},
		{"valid", []byte("a💻é\r\nb"), "a💻é\r\nb"},
	}
	for _, testCase := range cases {
		if got := utf8String(testCase.bytes); got != testCase.want {
			t.Fatalf("%s: got %q want %q", testCase.name, got, testCase.want)
		}
	}
}
