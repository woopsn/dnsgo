package dns

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// decode calls Decode. It turns an infinite loop or a
// panic into a test failure, since malformed input (a compression
// pointer that points at itself, say) is easy to get stuck on.
func decode(t *testing.T, b []byte) (Message, error) {
	t.Helper()

	type result struct {
		msg   Message
		err   error
		panic string
	}
	ch := make(chan result, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				ch <- result{panic: fmt.Sprintf("%v\n%s", p, debug.Stack())}
			}
		}()
		msg, err := Decode(b)
		ch <- result{msg: msg, err: err}
	}()

	select {
	case r := <-ch:
		if r.panic != "" {
			t.Fatalf("Decode panicked on input\n%s\npanic: %s", hex.Dump(b), r.panic)
		}
		return r.msg, r.err
	case <-time.After(time.Second):
		t.Fatalf("Decode did not return within 1s (infinite loop?) on input\n%s", hex.Dump(b))
		return Message{}, nil
	}
}

func mustDecode(t *testing.T, b []byte) Message {
	t.Helper()
	msg, err := decode(t, b)
	if err != nil {
		t.Fatalf("Decode() returned error: %v\ninput:\n%s", err, hex.Dump(b))
	}
	return msg
}

// header builds a 12-byte header.
func header(id, flags, qd, an, ns, ar uint16) []byte {
	return []byte{
		byte(id >> 8), byte(id),
		byte(flags >> 8), byte(flags),
		byte(qd >> 8), byte(qd),
		byte(an >> 8), byte(an),
		byte(ns >> 8), byte(ns),
		byte(ar >> 8), byte(ar),
	}
}

// wireName writes a name as uncompressed labels, for building inputs.
func wireName(labels ...string) []byte {
	var b []byte
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func concat(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// Each header field decoded on its own. The inverse of
// TestEncodeHeaderFlags.
func TestDecodeHeaderFlags(t *testing.T) {
	tests := []struct {
		name  string
		flags uint16
		want  Message
	}{
		{"empty query", 0x0000, Message{}},
		{"QR", 0x8000, Message{Response: true}},
		{"OPCODE inverse", 0x0800, Message{OpCode: OpInverseQuery}},
		{"OPCODE status", 0x1000, Message{OpCode: OpStatus}},
		{"OPCODE max", 0x7800, Message{OpCode: 15}},
		{"AA", 0x0400, Message{Authoritative: true}},
		{"TC", 0x0200, Message{Truncated: true}},
		{"RD", 0x0100, Message{RecursionDesired: true}},
		{"RA", 0x0080, Message{RecursionAvailable: true}},
		{"RCODE refused", 0x0005, Message{ResponseCode: RRefused}},
		{"RCODE max", 0x000f, Message{ResponseCode: 15}},
		{"everything", 0xff8f, Message{
			Response:           true,
			OpCode:             15,
			Authoritative:      true,
			Truncated:          true,
			RecursionDesired:   true,
			RecursionAvailable: true,
			ResponseCode:       15,
		}},
		// RFC 1035 says Z must be zero, but later RFCs gave two of these
		// bits meanings (AD and CD, RFC 4035), and real responses set
		// them. Message has no fields for them, so they're ignored
		// rather than rejected.
		{"Z bits ignored", 0x0070, Message{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mustDecode(t, header(0xbeef, tt.flags, 0, 0, 0, 0))
			tt.want.ID = 0xbeef
			assertMessage(t, got, tt.want)
		})
	}
}

// Messages written by Encode (already tested byte for byte) decode back
// to what went in. None of these use compression.
func TestDecodeRoundTrip(t *testing.T) {
	exampleCom := []string{"example", "com"}
	ns1 := []string{"ns1", "example", "com"}

	tests := []struct {
		name string
		msg  Message
	}{
		{"header only", Message{ID: 0xffff}},
		{"query", Message{
			ID:               0x1234,
			RecursionDesired: true,
			Questions:        []Question{{Name: exampleCom, Type: 1, Class: 1}},
		}},
		{"root name question", Message{
			Questions: []Question{{Name: nil, Type: 2, Class: 1}}, // . NS IN
		}},
		{"several questions", Message{
			Questions: []Question{
				{Name: exampleCom, Type: 1, Class: 1},
				{Name: exampleCom, Type: 28, Class: 1}, // AAAA
				{Name: ns1, Type: 1, Class: 1},
			},
		}},
		{"all sections", Message{
			ID:               0xbeef,
			Response:         true,
			Authoritative:    true,
			RecursionDesired: true,
			Questions:        []Question{{Name: exampleCom, Type: 1, Class: 1}},
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 1, Class: 1, TTL: 300, Data: []byte{93, 184, 216, 34}},
			},
			Authorities: []ResourceRecord{
				{Name: exampleCom, Type: 2, Class: 1, TTL: 3600, Data: wireName("ns1", "example", "com")},
			},
			Additional: []ResourceRecord{
				{Name: ns1, Type: 1, Class: 1, TTL: 3600, Data: []byte{192, 0, 2, 1}},
			},
		}},
		{"several records per section", Message{
			Response: true,
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 1, Class: 1, TTL: 1, Data: []byte{192, 0, 2, 1}},
				{Name: exampleCom, Type: 1, Class: 1, TTL: 2, Data: []byte{192, 0, 2, 2}},
			},
			Authorities: []ResourceRecord{
				{Name: exampleCom, Type: 2, Class: 1, TTL: 3, Data: wireName("ns1", "example", "com")},
				{Name: exampleCom, Type: 2, Class: 1, TTL: 4, Data: wireName("ns2", "example", "com")},
			},
			Additional: []ResourceRecord{
				{Name: ns1, Type: 1, Class: 1, TTL: 5, Data: []byte{192, 0, 2, 3}},
				{Name: ns1, Type: 28, Class: 1, TTL: 6, Data: make([]byte, 16)},
			},
		}},
		{"empty RDATA", Message{
			Additional: []ResourceRecord{
				{Name: nil, Type: 41, Class: 1232, TTL: 0, Data: nil}, // EDNS OPT
			},
		}},
		{"largest TTL", Message{
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 1, Class: 1, TTL: 0xffffffff, Data: []byte{192, 0, 2, 1}},
			},
		}},
		{"largest RDATA", Message{
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 16, Class: 1, TTL: 60, Data: bytes.Repeat([]byte{0xab}, 65535)},
			},
		}},
		{"63-octet label", Message{
			Questions: []Question{{Name: []string{label(63), "com"}, Type: 1, Class: 1}},
		}},
		{"255-octet name", Message{
			Questions: []Question{{Name: []string{label(63), label(63), label(63), label(61)}, Type: 1, Class: 1}},
		}},
		{"label bytes that aren't letters", Message{
			// Labels can hold any octet, including '.' and zero bytes.
			Questions: []Question{{Name: []string{"a.b", "\x00\xff", "com"}, Type: 1, Class: 1}},
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := mustEncode(t, tt.msg)
			got := mustDecode(t, wire)
			assertMessage(t, got, tt.msg)
		})
	}
}

// compressedResponse is an authoritative answer for example.com A, laid
// out the way a real server would send it: names after the first use
// compression pointers (RFC 1035 4.1.4). The offsets in the comments are
// what the pointers refer to.
var compressedResponse = concat(
	// 0: Header. QR AA RD RA, 1 question, 1 answer, 1 authority, 3 additional.
	header(0xbeef, 0x8580, 1, 1, 1, 3),

	// 12: Question: example.com A IN
	[]byte{
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // 12
		3, 'c', 'o', 'm', // 20
		0,          // 24
		0x00, 0x01, // 25: QTYPE A
		0x00, 0x01, // 27: QCLASS IN
	},

	// 29: Answer: example.com 300 IN A 93.184.216.34
	[]byte{
		0xc0, 0x0c, // pointer to offset 12: the whole name
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x01, 0x2c,
		0x00, 0x04,
		93, 184, 216, 34,
	},

	// 45: Authority: example.com 3600 IN NS ns1.example.com
	// (RDATA left uncompressed: see the note on TestDecodeCompressed.)
	[]byte{
		0xc0, 0x0c, // pointer to offset 12
		0x00, 0x02, 0x00, 0x01,
		0x00, 0x00, 0x0e, 0x10,
		0x00, 0x11, // RDLENGTH 17
		3, 'n', 's', '1', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
	},

	// 74: Additional: ns1.example.com 3600 IN A 192.0.2.1
	[]byte{
		3, 'n', 's', '1', // 74: a label...
		0xc0, 0x0c, // ...then a pointer to offset 12 for the rest
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x0e, 0x10,
		0x00, 0x04,
		192, 0, 2, 1,
	},

	// 94: Additional: ns1.example.com 3600 IN A 192.0.2.2
	[]byte{
		0xc0, 0x4a, // pointer to offset 74, which itself ends in a pointer
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x0e, 0x10,
		0x00, 0x04,
		192, 0, 2, 2,
	},

	// 110: Additional: EDNS OPT pseudo-record, as dig and most resolvers
	// send. Root name, TYPE 41, CLASS holds the UDP payload size.
	[]byte{
		0,          // root name
		0x00, 0x29, // TYPE 41
		0x04, 0xd0, // CLASS 1232
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
	},
)

// Name compression: a whole name as a pointer, a label followed by a
// pointer, and a pointer to a name that itself ends in a pointer.
//
// Not covered yet: names inside RDATA (NS, CNAME, MX, SOA and so on) can
// be compressed too, with pointers relative to the whole message. Copied
// as raw bytes into Data, those pointers mean nothing once the message is
// gone. How to handle that is a decision for later; this fixture keeps
// its NS RDATA uncompressed so Data can stay opaque for now.
func TestDecodeCompressed(t *testing.T) {
	exampleCom := []string{"example", "com"}
	ns1 := []string{"ns1", "example", "com"}

	want := Message{
		ID:                 0xbeef,
		Response:           true,
		Authoritative:      true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		Questions:          []Question{{Name: exampleCom, Type: 1, Class: 1}},
		Answers: []ResourceRecord{
			{Name: exampleCom, Type: 1, Class: 1, TTL: 300, Data: []byte{93, 184, 216, 34}},
		},
		Authorities: []ResourceRecord{
			{Name: exampleCom, Type: 2, Class: 1, TTL: 3600, Data: wireName("ns1", "example", "com")},
		},
		Additional: []ResourceRecord{
			{Name: ns1, Type: 1, Class: 1, TTL: 3600, Data: []byte{192, 0, 2, 1}},
			{Name: ns1, Type: 1, Class: 1, TTL: 3600, Data: []byte{192, 0, 2, 2}},
			{Name: nil, Type: 41, Class: 1232, TTL: 0, Data: nil},
		},
	}

	assertMessage(t, mustDecode(t, compressedResponse), want)
}

// Every prefix of a valid message is missing something the header
// promises, so each must be an error: not a panic, and not a partial
// message with a nil error.
func TestDecodeTruncated(t *testing.T) {
	inputs := map[string][]byte{
		"compressed response": compressedResponse,
	}
	// Uncompressed messages too, written by Encode.
	for name, msg := range map[string]Message{
		"query": {
			ID:        0x1234,
			Questions: []Question{{Name: []string{"example", "com"}, Type: 1, Class: 1}},
		},
		"answer": {
			Response: true,
			Answers: []ResourceRecord{
				{Name: []string{"example", "com"}, Type: 1, Class: 1, TTL: 300, Data: []byte{93, 184, 216, 34}},
			},
		},
	} {
		inputs[name] = mustEncode(t, msg)
	}

	for name, full := range inputs {
		t.Run(name, func(t *testing.T) {
			var accepted []int
			for n := range len(full) {
				if _, err := decode(t, full[:n]); err == nil {
					accepted = append(accepted, n)
				}
			}
			if len(accepted) > 0 {
				t.Errorf("Decode() succeeded on %d truncated inputs, want errors. First: the first %d of %d bytes\n%s",
					len(accepted), accepted[0], len(full), hex.Dump(full[:accepted[0]]))
			}
		})
	}
}

// Names that can't be decoded. Each case is the bytes after the header,
// with qdcount questions.
func TestDecodeBadNames(t *testing.T) {
	// A question whose name is 255 octets on the wire: the longest allowed.
	longest := concat(
		wireName(label(63), label(63), label(63), label(61)),
		[]byte{0x00, 0x01, 0x00, 0x01},
	)

	tests := []struct {
		name    string
		qdcount uint16
		body    []byte
	}{
		{
			// Offset 12 points to offset 12.
			"pointer to itself", 1,
			[]byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01},
		},
		{
			// Offset 12 points to 14, which points back to 12. (The
			// question's QTYPE is the second pointer.)
			"two pointers in a loop", 1,
			[]byte{0xc0, 0x0e, 0xc0, 0x0c, 0x00, 0x01},
		},
		{
			// "foo" at 12, then a pointer back to 12: the start of this
			// same name. The pointer points backward, but reading forward
			// from 12 reaches it again.
			"label then pointer to the start of its own name", 1,
			[]byte{3, 'f', 'o', 'o', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01},
		},
		{
			// "aaa" at 12, "bbb" at 16, then a pointer at 20 back to 16:
			// into the middle of this same name.
			"pointer back into its own name", 1,
			[]byte{3, 'a', 'a', 'a', 3, 'b', 'b', 'b', 0xc0, 0x10, 0x00, 0x01, 0x00, 0x01},
		},
		{
			// The message is only 18 bytes long.
			"pointer past the end", 1,
			[]byte{0xc0, 0xff, 0x00, 0x01, 0x00, 0x01},
		},
		{
			// Only the first byte of a pointer.
			"pointer cut short", 1,
			[]byte{3, 'f', 'o', 'o', 0xc0},
		},
		{
			// Top two bits 01: reserved (RFC 1035 4.1.4). Not a 65-octet
			// label.
			"label type 01", 1,
			concat([]byte{0x41}, []byte(label(65)), []byte{0, 0x00, 0x01, 0x00, 0x01}),
		},
		{
			// Top two bits 10: reserved.
			"label type 10", 1,
			[]byte{0x81, 'a', 0, 0x00, 0x01, 0x00, 0x01},
		},
		{
			// 63+63+63+62 label octets: 256 on the wire.
			"name over 255 octets", 1,
			concat(
				wireName(label(63), label(63), label(63), label(62)),
				[]byte{0x00, 0x01, 0x00, 0x01},
			),
		},
		{
			// The second question is "abc" plus a pointer to the first,
			// 4 + 255 = 259 octets once expanded. Each piece is fine on
			// its own.
			"name over 255 octets through a pointer", 2,
			concat(
				longest,
				[]byte{3, 'a', 'b', 'c', 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01},
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := concat(header(0, 0, tt.qdcount, 0, 0, 0), tt.body)
			if msg, err := decode(t, input); err == nil {
				t.Errorf("Decode() succeeded, want error\ninput:\n%s\ndecoded:\n%s",
					hex.Dump(input), formatMessage(msg))
			}
		})
	}

	// The 255-octet name on its own is fine, as is a pointer to it.
	t.Run("longest name, direct and through a pointer", func(t *testing.T) {
		input := concat(
			header(0, 0, 2, 0, 0, 0),
			longest,
			[]byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01},
		)
		name := []string{label(63), label(63), label(63), label(61)}
		assertMessage(t, mustDecode(t, input), Message{
			Questions: []Question{
				{Name: name, Type: 1, Class: 1},
				{Name: name, Type: 1, Class: 1},
			},
		})
	})
}

// A program reading from a socket usually reuses one buffer for every
// packet. The decoded message must not change when that buffer is
// overwritten, so Decode has to copy what it keeps (RDATA in
// particular) rather than slice into its input.
func TestDecodeDoesNotAliasInput(t *testing.T) {
	buf := bytes.Clone(compressedResponse)
	got := mustDecode(t, buf)
	before := formatMessage(got)

	for i := range buf {
		buf[i] = 0xff
	}

	if after := formatMessage(got); after != before {
		t.Errorf("decoded message changed when the input buffer was overwritten\nbefore:\n%s\nafter:\n%s",
			before, after)
	}
}

// assertMessage compares two messages, treating nil and empty slices as
// equal (a decoder may return either for an empty section or root name).
func assertMessage(t *testing.T, got, want Message) {
	t.Helper()
	if !reflect.DeepEqual(normalize(got), normalize(want)) {
		t.Errorf("decoded message mismatch\ngot:\n%s\nwant:\n%s", formatMessage(got), formatMessage(want))
	}
}

func normalize(m Message) Message {
	// TEMPORARY: Raw is a stopgap until names inside RDATA are expanded
	// during Decode. Remove this line along with the field.
	m.Raw = nil
	if len(m.Questions) == 0 {
		m.Questions = nil
	} else {
		qs := make([]Question, len(m.Questions))
		for i, q := range m.Questions {
			if len(q.Name) == 0 {
				q.Name = nil
			}
			qs[i] = q
		}
		m.Questions = qs
	}
	m.Answers = normalizeRRs(m.Answers)
	m.Authorities = normalizeRRs(m.Authorities)
	m.Additional = normalizeRRs(m.Additional)
	return m
}

func normalizeRRs(rrs []ResourceRecord) []ResourceRecord {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]ResourceRecord, len(rrs))
	for i, rr := range rrs {
		if len(rr.Name) == 0 {
			rr.Name = nil
		}
		if len(rr.Data) == 0 {
			rr.Data = nil
		}
		// TEMPORARY: see m.Raw in normalize.
		rr.DataOffset = 0
		out[i] = rr
	}
	return out
}

// formatMessage prints a message one field or record per line, so two
// of them can be compared by eye.
func formatMessage(m Message) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  ID=0x%04x Response=%t OpCode=%d AA=%t TC=%t RD=%t RA=%t RCode=%d\n",
		m.ID, m.Response, m.OpCode, m.Authoritative, m.Truncated,
		m.RecursionDesired, m.RecursionAvailable, m.ResponseCode)
	for _, q := range m.Questions {
		fmt.Fprintf(&b, "  question   %s type=%d class=%d\n", formatName(q.Name), q.Type, q.Class)
	}
	for _, s := range []struct {
		name string
		rrs  []ResourceRecord
	}{
		{"answer    ", m.Answers},
		{"authority ", m.Authorities},
		{"additional", m.Additional},
	} {
		for _, rr := range s.rrs {
			data := hex.EncodeToString(rr.Data)
			if len(data) > 64 {
				data = fmt.Sprintf("%s... (%d bytes)", data[:64], len(rr.Data))
			}
			fmt.Fprintf(&b, "  %s %s type=%d class=%d ttl=%d data=%s\n",
				s.name, formatName(rr.Name), rr.Type, rr.Class, rr.TTL, data)
		}
	}
	return b.String()
}

func formatName(name []string) string {
	if len(name) == 0 {
		return "."
	}
	return fmt.Sprintf("%q", name)
}
