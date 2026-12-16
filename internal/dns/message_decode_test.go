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
				{Name: exampleCom, Type: 1, Class: 1, TTL: 300, Data: &A{Addr: [4]byte{93, 184, 216, 34}}},
			},
			Authorities: []ResourceRecord{
				{Name: exampleCom, Type: 2, Class: 1, TTL: 3600, Data: &NS{Target: ns1}},
			},
			Additional: []ResourceRecord{
				{Name: ns1, Type: 1, Class: 1, TTL: 3600, Data: &A{Addr: [4]byte{192, 0, 2, 1}}},
			},
		}},
		{"several records per section", Message{
			Response: true,
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 1, Class: 1, TTL: 1, Data: &A{Addr: [4]byte{192, 0, 2, 1}}},
				{Name: exampleCom, Type: 1, Class: 1, TTL: 2, Data: &A{Addr: [4]byte{192, 0, 2, 2}}},
				{Name: exampleCom, Type: 15, Class: 1, TTL: 7, Data: &MX{Preference: 10, Exchange: ns1}},
			},
			Authorities: []ResourceRecord{
				{Name: exampleCom, Type: 2, Class: 1, TTL: 3, Data: &NS{Target: ns1}},
				{Name: exampleCom, Type: 2, Class: 1, TTL: 4, Data: &NS{Target: []string{"ns2", "example", "com"}}},
			},
			Additional: []ResourceRecord{
				{Name: ns1, Type: 1, Class: 1, TTL: 5, Data: &A{Addr: [4]byte{192, 0, 2, 3}}},
				{Name: ns1, Type: 28, Class: 1, TTL: 6, Data: &AAAA{Addr: doc6}},
			},
		}},
		{"empty RDATA", Message{
			Additional: []ResourceRecord{
				{Name: nil, Type: 41, Class: 1232, TTL: 0, Data: &Unknown{}}, // EDNS OPT
			},
		}},
		{"largest TTL", Message{
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 1, Class: 1, TTL: 0xffffffff, Data: &A{Addr: [4]byte{192, 0, 2, 1}}},
			},
		}},
		{"largest RDATA", Message{
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 0xff00, Class: 1, TTL: 60, Data: &Unknown{Bytes: bytes.Repeat([]byte{0xab}, 65535)}}, // a private-use type
			},
		}},
		{"each RDATA type", Message{
			Response: true,
			Answers: []ResourceRecord{
				{Name: []string{"www", "example", "com"}, Type: 5, Class: 1, TTL: 60, Data: &CNAME{Target: exampleCom}},
				{Name: exampleCom, Type: 1, Class: 1, TTL: 60, Data: &A{Addr: [4]byte{192, 0, 2, 1}}},
				{Name: []string{"1", "2", "0", "192", "in-addr", "arpa"}, Type: 12, Class: 1, TTL: 60, Data: &PTR{Target: exampleCom}},
			},
			Authorities: []ResourceRecord{
				{Name: exampleCom, Type: 6, Class: 1, TTL: 3600, Data: &SOA{
					MName: ns1, RName: []string{"hostmaster", "example", "com"},
					Serial: 2026121101, Refresh: 7200, Retry: 3600, Expire: 1209600, Minimum: 300,
				}},
				{Name: exampleCom, Type: 2, Class: 1, TTL: 3600, Data: &NS{Target: ns1}},
			},
		}},
		{"root names in RDATA", Message{
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 5, Class: 1, Data: &CNAME{Target: nil}},
				{Name: nil, Type: 6, Class: 1, Data: &SOA{MName: nil, RName: nil}},
			},
		}},
		{"SOA numbers at their maximum", Message{
			Answers: []ResourceRecord{
				{Name: exampleCom, Type: 6, Class: 1, Data: &SOA{
					MName: ns1, RName: ns1,
					Serial: 0xffffffff, Refresh: 0xffffffff, Retry: 0xffffffff, Expire: 0xffffffff, Minimum: 0xffffffff,
				}},
			},
		}},
		{"RDATA in another class stays raw", Message{
			Answers: []ResourceRecord{
				// version.bind CH TXT, and a Chaosnet A record: a name and
				// a 16-bit address, not 4 bytes of IPv4.
				{Name: []string{"version", "bind"}, Type: 16, Class: 3, Data: &Unknown{Bytes: []byte("\x069.18.0")}},
				{Name: exampleCom, Type: 1, Class: 3, Data: &Unknown{Bytes: concat(wireName("ch", "example"), []byte{0x01, 0x02})}},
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
// compression pointers (RFC 1035 4.1.4), including the name in the NS
// record's RDATA. The offsets in the comments are what the pointers refer
// to.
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
	[]byte{
		0xc0, 0x0c, // pointer to offset 12
		0x00, 0x02, 0x00, 0x01,
		0x00, 0x00, 0x0e, 0x10,
		0x00, 0x06, // RDLENGTH 6
		3, 'n', 's', '1', // 57: the RDATA is a label...
		0xc0, 0x0c, // ...then a pointer to offset 12 for the rest
	},

	// 63: Additional: ns1.example.com 3600 IN A 192.0.2.1
	[]byte{
		0xc0, 0x39, // pointer to offset 57: into the NS RDATA, which itself ends in a pointer
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x0e, 0x10,
		0x00, 0x04,
		192, 0, 2, 1,
	},

	// 79: Additional: ns1.example.com 3600 IN A 192.0.2.2
	[]byte{
		3, 'n', 's', '1', // a label...
		0xc0, 0x0c, // ...then a pointer to offset 12
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x0e, 0x10,
		0x00, 0x04,
		192, 0, 2, 2,
	},

	// 99: Additional: EDNS OPT pseudo-record, as dig and most resolvers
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
// pointer, a pointer to a name that itself ends in a pointer, and a
// compressed name inside RDATA that a later name points into.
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
			{Name: exampleCom, Type: 1, Class: 1, TTL: 300, Data: &A{Addr: [4]byte{93, 184, 216, 34}}},
		},
		Authorities: []ResourceRecord{
			{Name: exampleCom, Type: 2, Class: 1, TTL: 3600, Data: &NS{Target: ns1}},
		},
		Additional: []ResourceRecord{
			{Name: ns1, Type: 1, Class: 1, TTL: 3600, Data: &A{Addr: [4]byte{192, 0, 2, 1}}},
			{Name: ns1, Type: 1, Class: 1, TTL: 3600, Data: &A{Addr: [4]byte{192, 0, 2, 2}}},
			{Name: nil, Type: 41, Class: 1232, TTL: 0, Data: &Unknown{}},
		},
	}

	assertMessage(t, mustDecode(t, compressedResponse), want)
}

// compressedSOA is a NODATA answer: www.example.com has no AAAA record.
// The answer section is empty and the authority section holds the zone's
// SOA (RFC 2308), with both names in its RDATA compressed.
var compressedSOA = concat(
	// 0: Header. QR AA RD, 1 question, 0 answers, 1 authority.
	header(0xcafe, 0x8500, 1, 0, 1, 0),

	// 12: Question: www.example.com AAAA IN
	[]byte{
		3, 'w', 'w', 'w', // 12
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // 16
		3, 'c', 'o', 'm', // 24
		0,
		0x00, 0x1c, // QTYPE AAAA
		0x00, 0x01,
	},

	// 33: Authority: example.com 300 IN SOA ns1.example.com. hostmaster.example.com. (...)
	[]byte{
		0xc0, 0x10, // pointer to offset 16: example.com
		0x00, 0x06, 0x00, 0x01,
		0x00, 0x00, 0x01, 0x2c,
		0x00, 0x27, // RDLENGTH 39 = 6 + 13 + 20
		3, 'n', 's', '1', 0xc0, 0x10, // 45: MNAME, ending in a pointer to example.com
		10, 'h', 'o', 's', 't', 'm', 'a', 's', 't', 'e', 'r', 0xc0, 0x10, // 51: RNAME, the same
		0x78, 0xc4, 0x27, 0x8d, // SERIAL  2026121101
		0x00, 0x00, 0x1c, 0x20, // REFRESH 7200
		0x00, 0x00, 0x0e, 0x10, // RETRY   3600
		0x00, 0x12, 0x75, 0x00, // EXPIRE  1209600
		0x00, 0x00, 0x01, 0x2c, // MINIMUM 300
	},
)

// Both SOA names expand, and the five numbers come out in RFC 1035 3.3.13
// order. Each number is different, so two swapped fields show up.
func TestDecodeCompressedSOA(t *testing.T) {
	want := Message{
		ID:               0xcafe,
		Response:         true,
		Authoritative:    true,
		RecursionDesired: true,
		Questions:        []Question{{Name: []string{"www", "example", "com"}, Type: 28, Class: 1}},
		Authorities: []ResourceRecord{
			{Name: []string{"example", "com"}, Type: 6, Class: 1, TTL: 300, Data: &SOA{
				MName:   []string{"ns1", "example", "com"},
				RName:   []string{"hostmaster", "example", "com"},
				Serial:  2026121101,
				Refresh: 7200,
				Retry:   3600,
				Expire:  1209600,
				Minimum: 300,
			}},
		},
	}

	assertMessage(t, mustDecode(t, compressedSOA), want)
}

// Decoding RDATA, one record at a time. Each input is a header, the
// question at offset 12 (example.com A IN unless the case gives another,
// so pointers have something to point at), then one answer record owned
// by that name, with the given TYPE, CLASS and RDATA and RDLENGTH
// len(rdata). Any trailing bytes come after the record. With the usual
// question, the RDATA starts at offset 41.
//
// Typed RDATA is only parsed in class IN: RDATA formats can differ by
// class (RFC 1035 3.2.4), so other classes keep their bytes as Unknown.
// Within IN, a type Decode doesn't parse yet is Unknown too.
func TestDecodeRData(t *testing.T) {
	exampleCom := []string{"example", "com"}
	ptr := []byte{0xc0, 0x0c} // pointer to example.com in the question

	tests := []struct {
		name     string
		typ      uint16
		class    uint16
		question []byte // name at offset 12, if not example.com
		rdata    []byte
		trailing []byte // bytes after the record
		want     RData  // nil means Decode must fail
	}{
		{name: "A", typ: 1, class: 1, rdata: []byte{192, 0, 2, 1}, want: &A{Addr: [4]byte{192, 0, 2, 1}}},
		{name: "A of 3 bytes", typ: 1, class: 1, rdata: []byte{192, 0, 2}},
		{name: "A of 5 bytes", typ: 1, class: 1, rdata: []byte{192, 0, 2, 1, 0}},
		{name: "A of 0 bytes", typ: 1, class: 1, rdata: nil},
		{name: "A in class CH", typ: 1, class: 3, rdata: []byte{1, 2, 3}, want: &Unknown{Bytes: []byte{1, 2, 3}}},

		{name: "MX uncompressed", typ: 15, class: 1, rdata: concat([]byte{0, 10}, wireName("mail", "example", "net")),
			want: &MX{Preference: 10, Exchange: []string{"mail", "example", "net"}}},
		{name: "MX that is only a pointer", typ: 15, class: 1, rdata: concat([]byte{0, 5}, ptr),
			want: &MX{Preference: 5, Exchange: exampleCom}},
		{name: "MX label then pointer", typ: 15, class: 1, rdata: concat([]byte{0, 20, 4, 'm', 'a', 'i', 'l'}, ptr),
			want: &MX{Preference: 20, Exchange: []string{"mail", "example", "com"}}},
		// RFC 7505: preference 0 and the root mean "accepts no mail".
		{name: "null MX", typ: 15, class: 1, rdata: []byte{0, 0, 0}, want: &MX{Preference: 0, Exchange: nil}},
		{name: "MX preference is big-endian", typ: 15, class: 1, rdata: concat([]byte{0x12, 0x34}, ptr),
			want: &MX{Preference: 0x1234, Exchange: exampleCom}},
		{name: "MX largest preference", typ: 15, class: 1, rdata: concat([]byte{0xff, 0xff}, ptr),
			want: &MX{Preference: 0xffff, Exchange: exampleCom}},
		{name: "MX of 0 bytes", typ: 15, class: 1, rdata: nil},
		{name: "MX of 1 byte", typ: 15, class: 1, rdata: []byte{0}},
		{name: "MX of only a preference", typ: 15, class: 1, rdata: []byte{0, 10}},
		{name: "MX with a byte after the name", typ: 15, class: 1, rdata: concat([]byte{0, 10}, ptr, []byte{0})},
		{
			// As with CNAME: the name has to end inside RDLENGTH.
			name: "MX that runs past RDLENGTH", typ: 15, class: 1,
			rdata: []byte{0, 10, 3, 'w', 'w', 'w'}, trailing: []byte{0},
		},
		{name: "MX pointer to itself", typ: 15, class: 1, rdata: []byte{0, 10, 0xc0, 43}},
		{name: "MX in class CH", typ: 15, class: 3, rdata: concat([]byte{0, 10}, ptr),
			want: &Unknown{Bytes: concat([]byte{0, 10}, ptr)}},

		// TXT RDATA is one or more character-strings, each a length byte
		// and that many bytes (RFC 1035 3.3, 3.3.14). Decode keeps the
		// strings apart: SPF and DKIM join them, DNS-SD doesn't.
		{name: "TXT", typ: 16, class: 1, rdata: []byte("\x0bv=spf1 -all"),
			want: &TXT{Data: []string{"v=spf1 -all"}}},
		{name: "TXT of two strings", typ: 16, class: 1, rdata: []byte("\x03abc\x03def"),
			want: &TXT{Data: []string{"abc", "def"}}},
		{name: "TXT of an empty string", typ: 16, class: 1, rdata: []byte{0},
			want: &TXT{Data: []string{""}}},
		{name: "TXT with empty strings around one", typ: 16, class: 1, rdata: []byte{0, 1, 'a', 0},
			want: &TXT{Data: []string{"", "a", ""}}},
		{name: "TXT of a 255-byte string", typ: 16, class: 1, rdata: concat([]byte{255}, []byte(strings.Repeat("x", 255))),
			want: &TXT{Data: []string{strings.Repeat("x", 255)}}},
		{name: "TXT of 3 full strings", typ: 16, class: 1,
			rdata: bytes.Repeat(concat([]byte{255}, []byte(strings.Repeat("x", 255))), 3),
			want:  &TXT{Data: []string{strings.Repeat("x", 255), strings.Repeat("x", 255), strings.Repeat("x", 255)}}},
		// The strings are bytes, not text.
		{name: "TXT bytes that aren't UTF-8", typ: 16, class: 1, rdata: []byte{4, 0xff, 0x00, '"', '\\'},
			want: &TXT{Data: []string{"\xff\x00\"\\"}}},
		// RFC 3597 4: no compression in TXT, so 0xc0 0x0c is two bytes of text.
		{name: "TXT with pointer bytes as text", typ: 16, class: 1, rdata: concat([]byte{2}, ptr),
			want: &TXT{Data: []string{"\xc0\x0c"}}},
		// "One or more" strings, so empty RDATA isn't a TXT record.
		{name: "TXT with RDLENGTH 0", typ: 16, class: 1, rdata: nil},
		// The trailing bytes after the record would complete the string,
		// for a decoder that reads past RDLENGTH.
		{name: "TXT string runs past RDLENGTH", typ: 16, class: 1, rdata: []byte{3, 'a', 'b'}, trailing: []byte{'c'}},
		{name: "TXT second string runs past RDLENGTH", typ: 16, class: 1, rdata: []byte{1, 'a', 3, 'b', 'c'}, trailing: []byte{'d'}},
		{name: "TXT ends in a length byte", typ: 16, class: 1, rdata: []byte{1, 'a', 1}, trailing: []byte{'z'}},
		// version.bind and friends: CH TXT, kept as bytes.
		{name: "TXT in class CH", typ: 16, class: 3, rdata: []byte("\x069.18.1"),
			want: &Unknown{Bytes: []byte("\x069.18.1")}},

		{name: "AAAA", typ: 28, class: 1, rdata: doc6[:], want: &AAAA{Addr: doc6}},
		{name: "AAAA of 15 bytes", typ: 28, class: 1, rdata: doc6[:15]},
		{name: "AAAA of 17 bytes", typ: 28, class: 1, rdata: concat(doc6[:], []byte{0})},
		{name: "AAAA of 4 bytes", typ: 28, class: 1, rdata: []byte{192, 0, 2, 1}},
		{name: "AAAA of 0 bytes", typ: 28, class: 1, rdata: nil},
		{name: "AAAA in class CH", typ: 28, class: 3, rdata: []byte{1, 2, 3}, want: &Unknown{Bytes: []byte{1, 2, 3}}},

		{name: "CNAME uncompressed", typ: 5, class: 1, rdata: wireName("www", "example", "net"),
			want: &CNAME{Target: []string{"www", "example", "net"}}},
		{name: "CNAME that is only a pointer", typ: 5, class: 1, rdata: ptr, want: &CNAME{Target: exampleCom}},
		{name: "CNAME label then pointer", typ: 5, class: 1, rdata: concat([]byte{3, 'w', 'w', 'w'}, ptr),
			want: &CNAME{Target: []string{"www", "example", "com"}}},
		{name: "CNAME to the root", typ: 5, class: 1, rdata: []byte{0}, want: &CNAME{Target: nil}},
		{name: "NS label then pointer", typ: 2, class: 1, rdata: concat([]byte{3, 'n', 's', '1'}, ptr),
			want: &NS{Target: []string{"ns1", "example", "com"}}},
		{name: "PTR label then pointer", typ: 12, class: 1, rdata: concat([]byte{4, 'h', 'o', 's', 't'}, ptr),
			want: &PTR{Target: []string{"host", "example", "com"}}},
		// RFC 3597 4: types from after RFC 1035 never use compression, so
		// for them 0xc0 0x0c is just two bytes.
		{name: "pointer bytes in a type Decode doesn't parse", typ: 0xff00, class: 1, rdata: ptr,
			want: &Unknown{Bytes: ptr}},
		{name: "CNAME in class CH", typ: 5, class: 3, rdata: ptr, want: &Unknown{Bytes: ptr}},
		{name: "empty RDATA in a type Decode doesn't parse", typ: 0xff00, class: 1, rdata: nil, want: &Unknown{}},

		// The name in RDATA has to fill RDLENGTH exactly.
		{name: "CNAME with RDLENGTH 0", typ: 5, class: 1, rdata: nil},
		{name: "CNAME with a byte after the name", typ: 5, class: 1, rdata: concat(ptr, []byte{0})},
		{
			// RDLENGTH says 4, but the name "www" needs a 5th byte to end.
			// The record is followed by a 0 byte, so a decoder that reads
			// the name without stopping at RDLENGTH finds an ending.
			name: "CNAME that runs past RDLENGTH", typ: 5, class: 1,
			rdata: []byte{3, 'w', 'w', 'w'}, trailing: []byte{0},
		},
		{
			// Same, with the pointer cut in half by RDLENGTH.
			name: "CNAME pointer split by RDLENGTH", typ: 5, class: 1,
			rdata: []byte{3, 'w', 'w', 'w', 0xc0}, trailing: []byte{0x0c},
		},
		{name: "CNAME with a bad label type", typ: 5, class: 1, rdata: []byte{0x81, 'a', 0}},
		{
			// The pointer at offset 41 points to itself.
			name: "CNAME pointer to itself", typ: 5, class: 1, rdata: []byte{0xc0, 41},
		},
		{
			// Offset 41 is a pointer to 43, after it, which is "www" ending
			// in a pointer back to 12. Pointers only go backward.
			name: "CNAME pointer forward", typ: 5, class: 1,
			rdata: concat([]byte{0xc0, 43, 3, 'w', 'w', 'w'}, ptr),
		},
		{
			// The question's name is 255 octets, the longest allowed.
			// "abc" plus a pointer to it is 4 + 255 once expanded.
			name: "CNAME over 255 octets through a pointer", typ: 5, class: 1,
			question: wireName(label(63), label(63), label(63), label(61)),
			rdata:    concat([]byte{3, 'a', 'b', 'c'}, ptr),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			qname := tt.question
			if qname == nil {
				qname = wireName("example", "com")
			}
			input := concat(
				header(0, 0x8000, 1, 1, 0, 0),
				qname, []byte{0x00, 0x01, 0x00, 0x01},
				oneRR(tt.typ, tt.class, tt.rdata),
				tt.trailing,
			)

			msg, err := decode(t, input)
			if tt.want == nil {
				if err == nil {
					t.Errorf("Decode() succeeded, want error\ninput:\n%s\ndecoded:\n%s", hex.Dump(input), formatMessage(msg))
				}
				return
			}
			if err != nil {
				t.Fatalf("Decode() returned error: %v\ninput:\n%s", err, hex.Dump(input))
			}
			if len(msg.Answers) != 1 {
				t.Fatalf("decoded %d answers, want 1:\n%s", len(msg.Answers), formatMessage(msg))
			}
			got := normalizeRData(msg.Answers[0].Data)
			if !reflect.DeepEqual(got, normalizeRData(tt.want)) {
				t.Errorf("Data = %s, want %s", formatRData(msg.Answers[0].Data), formatRData(tt.want))
			}
		})
	}
}

// SOA RDATA is two names and exactly 20 bytes of numbers.
// A TXT record is a list of strings that ends where RDLENGTH says, not
// where the message ends: the strings of a TXT followed by another record
// stop at the TXT's RDLENGTH.
func TestDecodeTXTThenRecord(t *testing.T) {
	input := concat(
		header(0, 0x8000, 1, 2, 0, 0),
		wireName("example", "com"), []byte{0x00, 0x10, 0x00, 0x01},
		oneRR(16, 1, []byte("\x03abc\x03def")),
		oneRR(1, 1, []byte{192, 0, 2, 1}),
	)

	msg, err := decode(t, input)
	if err != nil {
		t.Fatalf("Decode() returned error: %v\ninput:\n%s", err, hex.Dump(input))
	}
	want := []RData{&TXT{Data: []string{"abc", "def"}}, &A{Addr: [4]byte{192, 0, 2, 1}}}
	if len(msg.Answers) != len(want) {
		t.Fatalf("decoded %d answers, want %d:\n%s", len(msg.Answers), len(want), formatMessage(msg))
	}
	for i, w := range want {
		if got := msg.Answers[i].Data; !reflect.DeepEqual(normalizeRData(got), normalizeRData(w)) {
			t.Errorf("answer %d: Data = %s, want %s", i, formatRData(got), formatRData(w))
		}
	}
}

func TestDecodeSOALength(t *testing.T) {
	names := concat([]byte{3, 'n', 's', '1', 0xc0, 0x0c}, []byte{0xc0, 0x0c})
	numbers := bytes.Repeat([]byte{0x01}, 20)

	tests := []struct {
		name     string
		rdata    []byte
		trailing []byte
		ok       bool
	}{
		{name: "two names and 20 bytes", rdata: concat(names, numbers), ok: true},
		{name: "one byte short", rdata: concat(names, numbers[:19])},
		{name: "one byte long", rdata: concat(names, numbers, []byte{0})},
		{name: "no numbers", rdata: names},
		{name: "only MNAME", rdata: names[:6]},
		{name: "empty", rdata: nil},
		{
			// The record is the last thing in the message, so reading the
			// numbers without checking RDLENGTH runs off the end of the
			// buffer.
			name: "short, at the end of the message", rdata: concat(names, numbers[:4]),
		},
		{
			// Here the 16 missing bytes are in the message, after the
			// record: a decoder that reads 20 bytes without checking
			// RDLENGTH takes them as the SOA's numbers.
			name: "short, with the rest after the record", rdata: concat(names, numbers[:4]),
			trailing: numbers[4:],
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := concat(
				header(0, 0x8000, 1, 1, 0, 0),
				wireName("example", "com"), []byte{0x00, 0x06, 0x00, 0x01},
				oneRR(6, 1, tt.rdata),
				tt.trailing,
			)
			msg, err := decode(t, input)
			if tt.ok && err != nil {
				t.Errorf("Decode() returned error: %v\ninput:\n%s", err, hex.Dump(input))
			}
			if !tt.ok && err == nil {
				t.Errorf("Decode() succeeded, want error\ninput:\n%s\ndecoded:\n%s", hex.Dump(input), formatMessage(msg))
			}
		})
	}
}

// oneRR builds a resource record owned by the name at offset 12, with a
// TTL of 3600 and RDLENGTH len(rdata).
func oneRR(typ, class uint16, rdata []byte) []byte {
	rdlength := len(rdata)
	return concat(
		[]byte{0xc0, 0x0c},
		[]byte{byte(typ >> 8), byte(typ), byte(class >> 8), byte(class)},
		[]byte{0, 0, 0x0e, 0x10},
		[]byte{byte(rdlength >> 8), byte(rdlength)},
		rdata,
	)
}

// Every prefix of a valid message is missing something the header
// promises, so each must be an error: not a panic, and not a partial
// message with a nil error.
func TestDecodeTruncated(t *testing.T) {
	inputs := map[string][]byte{
		"compressed response": compressedResponse,
		"compressed SOA":      compressedSOA,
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
				{Name: []string{"example", "com"}, Type: 1, Class: 1, TTL: 300, Data: &A{Addr: [4]byte{93, 184, 216, 34}}},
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
	inputs := map[string][]byte{
		"compressed response": compressedResponse,
		"RDATA kept as raw bytes": concat(
			header(0, 0x8000, 0, 1, 0, 0),
			[]byte{0, 0xff, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x04, 1, 2, 3, 4}, // . IN TYPE65280
		),
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			buf := bytes.Clone(input)
			got := mustDecode(t, buf)
			before := formatMessage(got)

			for i := range buf {
				buf[i] = 0xff
			}

			if after := formatMessage(got); after != before {
				t.Errorf("decoded message changed when the input buffer was overwritten\nbefore:\n%s\nafter:\n%s",
					before, after)
			}
		})
	}
}

// assertMessage compares two messages field by field, treating nil and
// empty slices as equal (a decoder may return either for an empty
// section, a root name or empty RDATA). Fields that aren't part of the
// message itself aren't compared.
func assertMessage(t *testing.T, got, want Message) {
	t.Helper()
	if !reflect.DeepEqual(normalize(got), normalize(want)) {
		t.Errorf("decoded message mismatch\ngot:\n%s\nwant:\n%s", formatMessage(got), formatMessage(want))
	}
}

// compared holds the parts of a message that assertMessage compares.
type compared struct {
	ID                 uint16
	Response           bool
	OpCode             OpCode
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	ResponseCode       ResponseCode

	Questions                        []Question
	Answers, Authorities, Additional []ResourceRecord
}

func normalize(m Message) compared {
	c := compared{
		ID:                 m.ID,
		Response:           m.Response,
		OpCode:             m.OpCode,
		Authoritative:      m.Authoritative,
		Truncated:          m.Truncated,
		RecursionDesired:   m.RecursionDesired,
		RecursionAvailable: m.RecursionAvailable,
		ResponseCode:       m.ResponseCode,
	}
	for _, q := range m.Questions {
		c.Questions = append(c.Questions, Question{Name: normalizeName(q.Name), Type: q.Type, Class: q.Class})
	}
	c.Answers = normalizeRRs(m.Answers)
	c.Authorities = normalizeRRs(m.Authorities)
	c.Additional = normalizeRRs(m.Additional)
	return c
}

func normalizeRRs(rrs []ResourceRecord) []ResourceRecord {
	var out []ResourceRecord
	for _, rr := range rrs {
		out = append(out, ResourceRecord{
			Name:  normalizeName(rr.Name),
			Type:  rr.Type,
			Class: rr.Class,
			TTL:   rr.TTL,
			Data:  normalizeRData(rr.Data),
		})
	}
	return out
}

func normalizeName(name []string) []string {
	if len(name) == 0 {
		return nil
	}
	return name
}

// normalizeRData returns a copy of d with empty slices set to nil. It
// leaves d itself alone, since the caller may still be using it.
func normalizeRData(d RData) RData {
	switch d := d.(type) {
	case *CNAME:
		return &CNAME{Target: normalizeName(d.Target)}
	case *NS:
		return &NS{Target: normalizeName(d.Target)}
	case *PTR:
		return &PTR{Target: normalizeName(d.Target)}
	case *MX:
		return &MX{Preference: d.Preference, Exchange: normalizeName(d.Exchange)}
	case *SOA:
		c := *d
		c.MName = normalizeName(d.MName)
		c.RName = normalizeName(d.RName)
		return &c
	case *Unknown:
		if len(d.Bytes) == 0 {
			return &Unknown{}
		}
	}
	return d
}

// formatMessage prints a message one field or record per line, so two
// of them can be compared by eye.
func formatMessage(m Message) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  ID=0x%04x Response=%t OpCode=%d AA=%t TC=%t RD=%t RA=%t ResponseCode=%d\n",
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
			fmt.Fprintf(&b, "  %s %s type=%d class=%d ttl=%d data=%s\n",
				s.name, formatName(rr.Name), rr.Type, rr.Class, rr.TTL, formatRData(rr.Data))
		}
	}
	return b.String()
}

func formatRData(d RData) string {
	switch d := d.(type) {
	case nil:
		return "nil"
	case *A:
		return fmt.Sprintf("A{%d.%d.%d.%d}", d.Addr[0], d.Addr[1], d.Addr[2], d.Addr[3])
	case *AAAA:
		return "AAAA{" + hex.EncodeToString(d.Addr[:]) + "}"
	case *CNAME:
		return "CNAME{" + formatName(d.Target) + "}"
	case *NS:
		return "NS{" + formatName(d.Target) + "}"
	case *PTR:
		return "PTR{" + formatName(d.Target) + "}"
	case *MX:
		return fmt.Sprintf("MX{%d %s}", d.Preference, formatName(d.Exchange))
	case *TXT:
		s := fmt.Sprintf("%q", d.Data)
		if len(s) > 80 {
			s = fmt.Sprintf("%s... (%d strings)", s[:80], len(d.Data))
		}
		return "TXT{" + s + "}"
	case *SOA:
		return fmt.Sprintf("SOA{%s %s %d %d %d %d %d}", formatName(d.MName), formatName(d.RName),
			d.Serial, d.Refresh, d.Retry, d.Expire, d.Minimum)
	case *Unknown:
		data := hex.EncodeToString(d.Bytes)
		if len(data) > 64 {
			data = fmt.Sprintf("%s... (%d bytes)", data[:64], len(d.Bytes))
		}
		return "Unknown{" + data + "}"
	}
	return fmt.Sprintf("%T%+v", d, d)
}

// doc6 is 2001:db8::1, from the IPv6 documentation prefix (RFC 3849).
var doc6 = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}

func formatName(name []string) string {
	if len(name) == 0 {
		return "."
	}
	return fmt.Sprintf("%q", name)
}
