package dns

import (
	"slices"
	"testing"
)

// FuzzParseName feeds ParseName arbitrary strings. To fuzz:
//
//	go test ./internal/dns/ -run '^$' -fuzz FuzzParseName -fuzztime 1m
//
// For every input:
//   - ParseName must return without panicking.
//
// For every input ParseName accepts:
//   - The labels follow RFC 1035 2.3.4: 1-63 octets each, and at most 255
//     octets on the wire for the whole name.
//   - PresentName then ParseName gives the same labels back. The string
//     can differ from the input (`\x` and `x` are the same label), but
//     the labels can't.
func FuzzParseName(f *testing.F) {
	for _, s := range []string{
		"example.com", "example.com.", ".", "", "..", "a..b",
		`a\.b.com`, `a\\b`, `a\.`, `a\..`, `abc\`, `\046x`, `\256`, `\04x`, `\0651`,
		"café.com",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		name, err := ParseName(s)
		if err != nil {
			return
		}

		for _, l := range name {
			if len(l) < 1 || len(l) > 63 {
				t.Fatalf("ParseName(%q) = %s: a label of %d octets", s, labels(name), len(l))
			}
		}
		if n := wireLen(name); n > 255 {
			t.Fatalf("ParseName(%q) = %s: %d octets on the wire, over 255", s, labels(name), n)
		}

		p := PresentName(name)
		again, err := ParseName(p)
		if err != nil {
			t.Fatalf("ParseName(%q) = %s, but ParseName(PresentName(...)) = ParseName(%q): error %v",
				s, labels(name), p, err)
		}
		if !slices.Equal(again, name) {
			t.Fatalf("ParseName(%q) = %s, but ParseName(PresentName(...)) = ParseName(%q) = %s",
				s, labels(name), p, labels(again))
		}
	})
}

// FuzzPresentName builds a valid name out of arbitrary bytes and checks
// that ParseName(PresentName(name)) gives it back.
//
//	go test ./internal/dns/ -run '^$' -fuzz FuzzPresentName -fuzztime 1m
func FuzzPresentName(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("\x07example\x03com"))
	f.Add([]byte("\x01.\x01\\\x01\x00\x03a b\x02\xc3\xa9"))
	f.Add([]byte("\x05\\.\\.."))

	f.Fuzz(func(t *testing.T, data []byte) {
		name := nameFromBytes(data)
		p := PresentName(name)
		got, err := ParseName(p)
		if err != nil {
			t.Fatalf("ParseName(PresentName(%s)) = ParseName(%q): error %v", labels(name), p, err)
		}
		if !slices.Equal(got, name) {
			t.Fatalf("ParseName(PresentName(%s)) = ParseName(%q) = %s", labels(name), p, labels(got))
		}
	})
}

// nameFromBytes reads data as a series of length-prefixed labels, like a
// name on the wire, but with every length made to fit: a length byte n
// means a label of n%63 + 1 octets (cut short if data runs out). It stops
// before the name would go over 255 octets. Any data gives a valid name;
// no data gives the root.
func nameFromBytes(data []byte) []string {
	var name []string
	wire := 1
	for len(data) > 0 {
		n := int(data[0])%63 + 1
		data = data[1:]
		n = min(n, len(data))
		if n == 0 || wire+1+n > 255 {
			break
		}
		name = append(name, string(data[:n]))
		wire += 1 + n
		data = data[n:]
	}
	return name
}
