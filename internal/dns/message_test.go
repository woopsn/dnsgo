package dns

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A standard recursive query for example.com A IN, as dig would send it
// (without the EDNS OPT record dig adds by default).
func TestEncodeQuery(t *testing.T) {
	msg := Message{
		ID:               0x1234,
		OpCode:           OpQuery,
		RecursionDesired: true,
		Questions: []Question{
			{Name: []string{"example", "com"}, Type: 1, Class: 1}, // A, IN
		},
	}

	want := []byte{
		// Header
		0x12, 0x34, // ID
		0x01, 0x00, // QR=0 OPCODE=0 AA=0 TC=0 RD=1 RA=0 Z=0 RCODE=0
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT

		// Question
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,          // root label
		0x00, 0x01, // QTYPE  = A
		0x00, 0x01, // QCLASS = IN
	}

	assertBytes(t, mustEncode(t, msg), want)
}

// The matching response, with a single A record answer.
func TestEncodeResponseWithAnswer(t *testing.T) {
	msg := Message{
		ID:                 0x1234,
		Response:           true,
		OpCode:             OpQuery,
		RecursionDesired:   true,
		RecursionAvailable: true,
		ResponseCode:       RSuccess,
		Questions: []Question{
			{Name: []string{"example", "com"}, Type: 1, Class: 1},
		},
		Answers: []ResourceRecord{
			{
				Name:  []string{"example", "com"},
				Type:  1,
				Class: 1,
				TTL:   300,
				Data:  &A{Addr: [4]byte{93, 184, 216, 34}},
			},
		},
	}

	want := []byte{
		// Header
		0x12, 0x34, // ID
		0x81, 0x80, // QR=1 OPCODE=0 AA=0 TC=0 RD=1 RA=1 Z=0 RCODE=0
		0x00, 0x01, // QDCOUNT
		0x00, 0x01, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT

		// Question
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // QTYPE  = A
		0x00, 0x01, // QCLASS = IN

		// Answer (name written in full: no compression)
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // TYPE  = A
		0x00, 0x01, // CLASS = IN
		0x00, 0x00, 0x01, 0x2c, // TTL = 300
		0x00, 0x04, // RDLENGTH
		93, 184, 216, 34, // RDATA = 93.184.216.34
	}

	assertBytes(t, mustEncode(t, msg), want)
}

// Each header field on its own, so a wrong shift points at the field
// responsible. Only bytes 2-3 (the flags word) are checked.
func TestEncodeHeaderFlags(t *testing.T) {
	tests := []struct {
		name string
		msg  Message
		want uint16
	}{
		{"empty query", Message{}, 0x0000},
		{"QR", Message{Response: true}, 0x8000},
		{"OPCODE inverse", Message{OpCode: OpInverseQuery}, 0x0800},
		{"OPCODE status", Message{OpCode: OpStatus}, 0x1000},
		{"OPCODE max", Message{OpCode: 15}, 0x7800},
		{"AA", Message{Authoritative: true}, 0x0400},
		{"TC", Message{Truncated: true}, 0x0200},
		{"RD", Message{RecursionDesired: true}, 0x0100},
		{"RA", Message{RecursionAvailable: true}, 0x0080},
		{"RCODE refused", Message{ResponseCode: RRefused}, 0x0005},
		{"RCODE max", Message{ResponseCode: 15}, 0x000f},
		{"everything", Message{
			Response:           true,
			OpCode:             15,
			Authoritative:      true,
			Truncated:          true,
			RecursionDesired:   true,
			RecursionAvailable: true,
			ResponseCode:       15,
		}, 0xff8f}, // all bits except Z
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := mustEncode(t, tt.msg)
			if len(buf) < 12 {
				t.Fatalf("encoded length %d, want at least 12 (header)", len(buf))
			}
			got := uint16(buf[2])<<8 | uint16(buf[3])
			if got != tt.want {
				t.Errorf("flags = %016b (0x%04x)\n          want %016b (0x%04x)",
					got, got, tt.want, tt.want)
			}
		})
	}
}

func assertBytes(t *testing.T, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("encoded message mismatch\ngot:\n%s\nwant:\n%s",
			hex.Dump(got), hex.Dump(want))
	}
}

// An authoritative response that uses every section, with a different
// record in each, so a section that is skipped, written twice or written
// out of order shows up as a mismatch.
func TestEncodeAllSections(t *testing.T) {
	msg := Message{
		ID:               0xbeef,
		Response:         true,
		OpCode:           OpQuery,
		Authoritative:    true,
		RecursionDesired: true,
		ResponseCode:     RSuccess,
		Questions: []Question{
			{Name: []string{"example", "com"}, Type: 1, Class: 1}, // A, IN
		},
		Answers: []ResourceRecord{
			{
				Name:  []string{"example", "com"},
				Type:  1, // A
				Class: 1,
				TTL:   300,
				Data:  &A{Addr: [4]byte{93, 184, 216, 34}},
			},
		},
		Authorities: []ResourceRecord{
			{
				Name:  []string{"example", "com"},
				Type:  2, // NS
				Class: 1,
				TTL:   3600,
				Data:  &NS{Target: []string{"ns1", "example", "com"}},
			},
		},
		Additional: []ResourceRecord{
			{
				Name:  []string{"ns1", "example", "com"},
				Type:  1, // A (glue for the name server)
				Class: 1,
				TTL:   3600,
				Data:  &A{Addr: [4]byte{192, 0, 2, 1}},
			},
		},
	}

	want := []byte{
		// Header
		0xbe, 0xef, // ID
		0x85, 0x00, // QR=1 OPCODE=0 AA=1 TC=0 RD=1 RA=0 Z=0 RCODE=0
		0x00, 0x01, // QDCOUNT
		0x00, 0x01, // ANCOUNT
		0x00, 0x01, // NSCOUNT
		0x00, 0x01, // ARCOUNT

		// Question: example.com A IN
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // QTYPE  = A
		0x00, 0x01, // QCLASS = IN

		// Answer: example.com 300 IN A 93.184.216.34
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // TYPE  = A
		0x00, 0x01, // CLASS = IN
		0x00, 0x00, 0x01, 0x2c, // TTL = 300
		0x00, 0x04, // RDLENGTH
		93, 184, 216, 34,

		// Authority: example.com 3600 IN NS ns1.example.com
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x02, // TYPE  = NS
		0x00, 0x01, // CLASS = IN
		0x00, 0x00, 0x0e, 0x10, // TTL = 3600
		0x00, 0x11, // RDLENGTH = 17
		3, 'n', 's', '1',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,

		// Additional: ns1.example.com 3600 IN A 192.0.2.1
		3, 'n', 's', '1',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
		0x00, 0x01, // TYPE  = A
		0x00, 0x01, // CLASS = IN
		0x00, 0x00, 0x0e, 0x10, // TTL = 3600
		0x00, 0x04, // RDLENGTH
		192, 0, 2, 1,
	}

	assertBytes(t, mustEncode(t, msg), want)
}

// A different number of entries in each section, so two count fields
// that are swapped in the header can't go unnoticed (with one record per
// section they would all read 1).
func TestEncodeSectionCounts(t *testing.T) {
	msg := Message{
		Questions:   make([]Question, 1),
		Answers:     make([]ResourceRecord, 2),
		Authorities: make([]ResourceRecord, 3),
		Additional:  make([]ResourceRecord, 4),
	}

	buf := mustEncode(t, msg)
	if len(buf) < 12 {
		t.Fatalf("encoded length %d, want at least 12 (header)", len(buf))
	}

	counts := []struct {
		field  string
		offset int
		want   uint16
	}{
		{"QDCOUNT", 4, 1},
		{"ANCOUNT", 6, 2},
		{"NSCOUNT", 8, 3},
		{"ARCOUNT", 10, 4},
	}
	for _, c := range counts {
		got := uint16(buf[c.offset])<<8 | uint16(buf[c.offset+1])
		if got != c.want {
			t.Errorf("%s = %d, want %d", c.field, got, c.want)
		}
	}

	// Each zero-value question is a root name (1 byte) + TYPE + CLASS = 5
	// bytes. Each zero-value RR is a root name + TYPE + CLASS + TTL +
	// RDLENGTH = 11 bytes: a nil Data is written as no RDATA.
	wantLen := 12 + 1*5 + (2+3+4)*11
	if len(buf) != wantLen {
		t.Errorf("encoded length = %d, want %d", len(buf), wantLen)
	}
}

func mustEncode(t *testing.T, msg Message) []byte {
	t.Helper()
	buf, err := msg.Encode()
	if err != nil {
		t.Fatalf("Encode() returned error: %v", err)
	}
	return buf
}

// label returns a label of n copies of 'a'.
func label(n int) string {
	return strings.Repeat("a", n)
}

// Name rules from RFC 1035 2.3.4: labels are 1-63 octets, and the whole
// name is at most 255 octets on the wire, counting each label's length
// byte and the zero byte that ends the name.
func TestEncodeNameValidation(t *testing.T) {
	tests := []struct {
		name    string
		qname   []string
		wantErr error
	}{
		{"root name", nil, nil},
		{"ordinary name", []string{"example", "com"}, nil},
		{"one-octet label", []string{"a"}, nil},
		{"63-octet label", []string{label(63), "com"}, nil},
		{"64-octet label", []string{label(64), "com"}, ErrLabel},
		{"empty first label", []string{"", "com"}, ErrLabel},
		{"empty middle label", []string{"example", "", "com"}, ErrLabel},
		{"empty last label", []string{"example", "com", ""}, ErrLabel},

		// 63+63+63+61 = 250 label octets, + 4 length bytes + 1 root
		// byte = 255 octets on the wire: the longest name allowed.
		{"255 octets on the wire", []string{label(63), label(63), label(63), label(61)}, nil},
		// One more octet: 256 on the wire, though the labels alone are
		// only 251 characters.
		{"256 octets on the wire", []string{label(63), label(63), label(63), label(62)}, ErrName},
		// Many short labels: 127 labels of 1 octet = 127*2 + 1 = 255.
		{"255 octets of short labels", repeatLabel("a", 127), nil},
		{"257 octets of short labels", repeatLabel("a", 128), ErrName},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := Message{
				Questions: []Question{{Name: tt.qname, Type: 1, Class: 1}},
			}
			buf, err := msg.Encode()
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Encode() error = %v, want %v", err, tt.wantErr)
				}
				if buf != nil {
					t.Errorf("Encode() returned %d bytes along with error %v, want nil", len(buf), err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Encode() returned error: %v", err)
			}
			// Header (12) + name + QTYPE (2) + QCLASS (2).
			if got, want := len(buf)-12-4, wireLen(tt.qname); got != want {
				t.Errorf("encoded name is %d octets, want %d", got, want)
			}
		})
	}
}

// An invalid name in any section is rejected, not only in the question.
func TestEncodeNameValidationEverySection(t *testing.T) {
	bad := []string{"example", "", "com"}
	rr := ResourceRecord{Name: bad, Type: 1, Class: 1, Data: &A{Addr: [4]byte{192, 0, 2, 1}}}

	tests := []struct {
		name string
		msg  Message
	}{
		{"question", Message{Questions: []Question{{Name: bad, Type: 1, Class: 1}}}},
		{"answer", Message{Answers: []ResourceRecord{rr}}},
		{"authority", Message{Authorities: []ResourceRecord{rr}}},
		{"additional", Message{Additional: []ResourceRecord{rr}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.msg.Encode(); !errors.Is(err, ErrLabel) {
				t.Errorf("Encode() error = %v with an empty label in the %s section, want %v", err, tt.name, ErrLabel)
			}
		})
	}
}

func repeatLabel(l string, n int) []string {
	name := make([]string, n)
	for i := range name {
		name[i] = l
	}
	return name
}

// wireLen is the length of an uncompressed name on the wire.
func wireLen(name []string) int {
	n := 1 // root label
	for _, l := range name {
		n += 1 + len(l)
	}
	return n
}

// RDLENGTH is 16 bits, so RDATA can be at most 65535 octets. Checked in
// every record section.
func TestEncodeDataLength(t *testing.T) {
	sections := []struct {
		name string
		set  func(*Message, []ResourceRecord)
	}{
		{"answer", func(m *Message, rrs []ResourceRecord) { m.Answers = rrs }},
		{"authority", func(m *Message, rrs []ResourceRecord) { m.Authorities = rrs }},
		{"additional", func(m *Message, rrs []ResourceRecord) { m.Additional = rrs }},
	}
	sizes := []struct {
		n       int
		wantErr error
	}{
		{0, nil},
		{65535, nil},
		{65536, ErrData},
		// Well past 16 bits but under the 64 MiB mistake: 65536*2 + 4
		// would wrap to an RDLENGTH of 4.
		{65536*2 + 4, ErrData},
	}

	for _, s := range sections {
		for _, sz := range sizes {
			t.Run(fmt.Sprintf("%s/%d", s.name, sz.n), func(t *testing.T) {
				var msg Message
				s.set(&msg, []ResourceRecord{
					{Name: []string{"example", "com"}, Type: 0xff00, Class: 1, Data: &Unknown{Bytes: make([]byte, sz.n)}}, // a private-use type
				})

				buf, err := msg.Encode()
				if sz.wantErr != nil {
					if !errors.Is(err, sz.wantErr) {
						t.Fatalf("Encode() error = %v, want %v", err, sz.wantErr)
					}
					if buf != nil {
						t.Errorf("Encode() returned %d bytes along with error %v, want nil", len(buf), err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Encode() returned error: %v", err)
				}

				// RDLENGTH sits just before the RDATA at the end.
				off := len(buf) - sz.n - 2
				got := int(buf[off])<<8 | int(buf[off+1])
				if got != sz.n {
					t.Errorf("RDLENGTH = %d, want %d", got, sz.n)
				}
			})
		}
	}
}

// The RDATA Encode writes for each type, and the RDLENGTH in front of
// it. Names in RDATA are written uncompressed, ending in the root label.
func TestEncodeRData(t *testing.T) {
	tests := []struct {
		name string
		typ  uint16
		data RData
		want []byte
	}{
		{"A", 1, &A{Addr: [4]byte{192, 0, 2, 1}}, []byte{192, 0, 2, 1}},
		{"AAAA", 28, &AAAA{Addr: doc6}, doc6[:]},
		{"MX", 15, &MX{Preference: 10, Exchange: []string{"mail", "example", "com"}},
			concat([]byte{0, 10}, wireName("mail", "example", "com"))},
		{"MX preference is big-endian", 15, &MX{Preference: 0x1234, Exchange: []string{"mail"}},
			concat([]byte{0x12, 0x34}, wireName("mail"))},
		{"null MX", 15, &MX{}, []byte{0, 0, 0}},
		{"TXT", 16, &TXT{Data: []string{"v=spf1 -all"}}, []byte("\x0bv=spf1 -all")},
		{"TXT of two strings", 16, &TXT{Data: []string{"abc", "def"}}, []byte("\x03abc\x03def")},
		{"TXT of an empty string", 16, &TXT{Data: []string{""}}, []byte{0}},
		{"TXT with empty strings around one", 16, &TXT{Data: []string{"", "a", ""}}, []byte{0, 1, 'a', 0}},
		{"TXT of a 255-byte string", 16, &TXT{Data: []string{strings.Repeat("x", 255)}},
			concat([]byte{255}, []byte(strings.Repeat("x", 255)))},
		{"TXT bytes that aren't UTF-8", 16, &TXT{Data: []string{"\xff\x00"}}, []byte{2, 0xff, 0x00}},
		{"CNAME", 5, &CNAME{Target: []string{"www", "example", "com"}}, wireName("www", "example", "com")},
		{"CNAME to the root", 5, &CNAME{Target: nil}, []byte{0}},
		{"NS", 2, &NS{Target: []string{"ns1", "example", "com"}}, wireName("ns1", "example", "com")},
		{"PTR", 12, &PTR{Target: []string{"example", "com"}}, wireName("example", "com")},
		{"SOA", 6, &SOA{
			MName:   []string{"ns1", "example", "com"},
			RName:   []string{"hostmaster", "example", "com"},
			Serial:  2026121101,
			Refresh: 7200,
			Retry:   3600,
			Expire:  1209600,
			Minimum: 300,
		}, concat(
			wireName("ns1", "example", "com"),
			wireName("hostmaster", "example", "com"),
			[]byte{
				0x78, 0xc4, 0x27, 0x8d, // SERIAL
				0x00, 0x00, 0x1c, 0x20, // REFRESH
				0x00, 0x00, 0x0e, 0x10, // RETRY
				0x00, 0x12, 0x75, 0x00, // EXPIRE
				0x00, 0x00, 0x01, 0x2c, // MINIMUM
			},
		)},
		{"SOA with root names", 6, &SOA{Serial: 1, Refresh: 2, Retry: 3, Expire: 4, Minimum: 5}, []byte{
			0, 0,
			0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
		}},
		{"Unknown", 0xff00, &Unknown{Bytes: []byte{0xc0, 0x0c, 0xff}}, []byte{0xc0, 0x0c, 0xff}},
		{"empty Unknown", 41, &Unknown{}, nil},
		{"nil Data", 41, nil, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := Message{Answers: []ResourceRecord{{Name: nil, Type: tt.typ, Class: 1, Data: tt.data}}}
			buf := mustEncode(t, msg)

			// Header (12), root owner name (1), TYPE, CLASS, TTL (8), then
			// RDLENGTH and RDATA.
			const rdlengthAt = 12 + 1 + 8
			if len(buf) < rdlengthAt+2 {
				t.Fatalf("encoded message is %d bytes, too short to hold a record:\n%s", len(buf), hex.Dump(buf))
			}
			rdata := buf[rdlengthAt+2:]
			if !bytes.Equal(rdata, tt.want) {
				t.Errorf("RDATA mismatch\ngot:\n%s\nwant:\n%s", hex.Dump(rdata), hex.Dump(tt.want))
			}
			if got := int(buf[rdlengthAt])<<8 | int(buf[rdlengthAt+1]); got != len(tt.want) {
				t.Errorf("RDLENGTH = %d, want %d", got, len(tt.want))
			}
		})
	}
}

// Names inside RDATA follow the same rules as owner names, and Encode
// rejects a record whose RDATA holds a bad one, in any section.
// Encode refuses a TXT record it couldn't write, or that Decode would
// refuse: no strings at all, a string over 255 bytes (its length must fit
// in one byte), or more RDATA than RDLENGTH can count.
func TestEncodeTXTValidation(t *testing.T) {
	full := strings.Repeat("x", 255)
	tests := []struct {
		name string
		data *TXT
	}{
		{"nil Data", &TXT{}},
		{"empty Data", &TXT{Data: []string{}}},
		{"256-byte string", &TXT{Data: []string{strings.Repeat("x", 256)}}},
		{"256-byte string after a good one", &TXT{Data: []string{"ok", strings.Repeat("x", 256)}}},
		{"far too long string", &TXT{Data: []string{strings.Repeat("x", 1000)}}},
		// 257 strings of 1+255 bytes is 65792 bytes of RDATA.
		{"RDATA over 65535 bytes", &TXT{Data: slices.Repeat([]string{full}, 257)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := Message{Answers: []ResourceRecord{{Name: []string{"example", "com"}, Type: 16, Class: 1, Data: tt.data}}}
			buf, err := msg.Encode()
			if !errors.Is(err, ErrData) {
				t.Errorf("Encode() error = %v, want %v", err, ErrData)
			}
			if buf != nil {
				t.Errorf("Encode() returned %d bytes along with error %v, want nil", len(buf), err)
			}
		})
	}

	// The largest TXT that fits: 256 full strings would be 65536 bytes,
	// so 255 full strings and one of 254 bytes is exactly 65535.
	largest := &TXT{Data: append(slices.Repeat([]string{full}, 255), full[:254])}
	msg := Message{Answers: []ResourceRecord{{Name: []string{"example", "com"}, Type: 16, Class: 1, Data: largest}}}
	if _, err := msg.Encode(); err != nil {
		t.Errorf("Encode() of a TXT with 65535 bytes of RDATA: error %v", err)
	}
}

func TestEncodeRDataNameValidation(t *testing.T) {
	emptyLabel := []string{"example", "", "com"}
	longLabel := []string{label(64), "com"}
	longName := []string{label(63), label(63), label(63), label(62)} // 256 octets
	good := []string{"example", "com"}

	tests := []struct {
		name    string
		typ     uint16
		data    RData
		wantErr error
	}{
		{"CNAME with an empty label", 5, &CNAME{Target: emptyLabel}, ErrLabel},
		{"CNAME with a 64-octet label", 5, &CNAME{Target: longLabel}, ErrLabel},
		{"CNAME of 256 octets", 5, &CNAME{Target: longName}, ErrName},
		{"NS with an empty label", 2, &NS{Target: emptyLabel}, ErrLabel},
		{"PTR with an empty label", 12, &PTR{Target: emptyLabel}, ErrLabel},
		{"SOA MNAME with an empty label", 6, &SOA{MName: emptyLabel, RName: good}, ErrLabel},
		{"SOA RNAME with an empty label", 6, &SOA{MName: good, RName: emptyLabel}, ErrLabel},
		{"SOA RNAME of 256 octets", 6, &SOA{MName: good, RName: longName}, ErrName},
		{"MX with an empty label", 15, &MX{Preference: 10, Exchange: emptyLabel}, ErrLabel},
		{"MX of 256 octets", 15, &MX{Preference: 10, Exchange: longName}, ErrName},
	}

	sections := []struct {
		name string
		set  func(*Message, []ResourceRecord)
	}{
		{"answer", func(m *Message, rrs []ResourceRecord) { m.Answers = rrs }},
		{"authority", func(m *Message, rrs []ResourceRecord) { m.Authorities = rrs }},
		{"additional", func(m *Message, rrs []ResourceRecord) { m.Additional = rrs }},
	}

	for _, tt := range tests {
		for _, s := range sections {
			t.Run(tt.name+"/"+s.name, func(t *testing.T) {
				var msg Message
				s.set(&msg, []ResourceRecord{{Name: good, Type: tt.typ, Class: 1, Data: tt.data}})
				buf, err := msg.Encode()
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("Encode() error = %v, want %v", err, tt.wantErr)
				}
				if buf != nil {
					t.Errorf("Encode() returned %d bytes along with error %v, want nil", len(buf), err)
				}
			})
		}
	}
}
