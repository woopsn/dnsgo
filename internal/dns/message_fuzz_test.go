package dns

import (
	"encoding/hex"
	"testing"
)

// FuzzDecode feeds Decode arbitrary bytes. Plain `go test` runs only the
// seed inputs below (plus any failures saved in testdata/fuzz). To fuzz:
//
//	go test ./internal/dns/ -run '^$' -fuzz FuzzDecode -fuzztime 2m
//
// For every input:
//   - Decode must return, without panicking or looping forever.
//
// For every input Decode accepts:
//   - Encode must accept the result. Anything Decode produces should be a
//     valid message.
//   - Decoding Encode's output must give the same message back. The bytes
//     can differ from the input (Encode doesn't compress, and trailing
//     bytes are dropped), but the message can't.
func FuzzDecode(f *testing.F) {
	// Valid messages, so the fuzzer starts from realistic structure.
	f.Add(compressedResponse)
	f.Add(compressedSOA)
	f.Add(header(0x1234, 0x0100, 0, 0, 0, 0))
	for _, msg := range []Message{
		{
			ID:               0x1234,
			RecursionDesired: true,
			Questions:        []Question{{Name: []string{"example", "com"}, Type: 1, Class: 1}},
		},
		{
			ID:               0xbeef,
			Response:         true,
			Authoritative:    true,
			RecursionDesired: true,
			Questions:        []Question{{Name: []string{"example", "com"}, Type: 1, Class: 1}},
			Answers: []ResourceRecord{
				{Name: []string{"example", "com"}, Type: 1, Class: 1, TTL: 300, Data: &A{Addr: [4]byte{93, 184, 216, 34}}},
			},
			Authorities: []ResourceRecord{
				{Name: []string{"example", "com"}, Type: 2, Class: 1, TTL: 3600, Data: &NS{Target: []string{"ns1", "example", "com"}}},
			},
			Additional: []ResourceRecord{
				{Name: []string{"www", "example", "com"}, Type: 5, Class: 1, TTL: 60, Data: &CNAME{Target: []string{"example", "com"}}},
				{Name: []string{"1", "2", "0", "192", "in-addr", "arpa"}, Type: 12, Class: 1, TTL: 60, Data: &PTR{Target: []string{"example", "com"}}},
				{Name: []string{"ns1", "example", "com"}, Type: 1, Class: 1, TTL: 3600, Data: &A{Addr: [4]byte{192, 0, 2, 1}}},
				{Name: nil, Type: 41, Class: 1232, TTL: 0, Data: &Unknown{}},
			},
		},
	} {
		wire, err := msg.Encode()
		if err != nil {
			f.Fatalf("encoding seed message: %v", err)
		}
		f.Add(wire)
	}

	// Inputs near the edge cases that have already caught bugs.
	f.Add(concat(header(0, 0, 1, 0, 0, 0), []byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01}))
	f.Add(concat(header(0, 0, 1, 0, 0, 0), []byte{3, 'f', 'o', 'o', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01}))
	f.Add(concat(header(0, 0, 2, 0, 0, 0),
		wireName(label(63), label(63), label(63), label(61)), []byte{0x00, 0x01, 0x00, 0x01},
		[]byte{3, 'a', 'b', 'c', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01},
	))

	f.Fuzz(func(t *testing.T, input []byte) {
		msg, err := decode(t, input) // fails the test on a panic or hang
		if err != nil {
			return // rejecting bad input is fine
		}

		wire, err := msg.Encode()
		if err != nil {
			t.Fatalf("Decode accepted a message that Encode rejects: %v\ninput:\n%s\ndecoded:\n%s",
				err, hex.Dump(input), formatMessage(msg))
		}

		again, err := decode(t, wire)
		if err != nil {
			t.Fatalf("Decode rejected Encode's output: %v\noriginal input:\n%s\nre-encoded:\n%s",
				err, hex.Dump(input), hex.Dump(wire))
		}
		assertMessage(t, again, msg)
	})
}
