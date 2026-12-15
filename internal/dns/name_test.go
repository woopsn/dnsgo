package dns

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Tests for
//
//	func ParseName(s string) ([]string, error)
//	func PresentName(name []string) string
//
// ParseName reads a name in presentation format (RFC 1035 5.1) and
// returns its labels. PresentName does the reverse. A trailing dot is
// optional for ParseName (the CLI treats every name as absolute) and
// always written by PresentName.

func TestParseName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"relative", "example.com", []string{"example", "com"}},
		{"absolute", "example.com.", []string{"example", "com"}},
		{"one label", "com", []string{"com"}},
		{"one label, absolute", "com.", []string{"com"}},
		{"root", ".", nil},
		{"case kept", "Example.COM", []string{"Example", "COM"}},
		{"underscore and hyphen", "_dmarc.my-host.example", []string{"_dmarc", "my-host", "example"}},
		// No IDNA (RFC 5891) conversion: UTF-8 bytes go through as they are.
		{"UTF-8", "café.com", []string{"caf\xc3\xa9", "com"}},
		// A label is bytes, not text: input that isn't valid UTF-8 is
		// copied byte for byte, not replaced with U+FFFD.
		{"bytes that aren't UTF-8", "a\xffb.\x80", []string{"a\xffb", "\x80"}},
		{"escaped byte that isn't UTF-8", "\\\xff", []string{"\xff"}},

		// \X, where X isn't a digit, is X itself (RFC 1035 5.1).
		{"escaped dot", `a\.b.com`, []string{"a.b", "com"}},
		{"escaped backslash", `a\\b.com`, []string{`a\b`, "com"}},
		{"escaped letter", `\x.com`, []string{"x", "com"}},
		{"escaped space", `a\ b`, []string{"a b"}},
		{"label that is only a dot", `\..com`, []string{".", "com"}},
		{"label that is only a backslash", `\\.com`, []string{`\`, "com"}},
		{"escaped dot, then the label ends", `a\..com`, []string{"a.", "com"}},
		// The final dot is escaped, so it belongs to the label and the
		// name is relative.
		{"escaped dot at the end", `a\.`, []string{"a."}},
		{"escaped dot, then a final dot", `a\..`, []string{"a."}},
		{"escaped backslash at the end", `a\\`, []string{`a\`}},
		{"escaped backslash, then a final dot", `a\\.`, []string{`a\`}},

		// \DDD is the byte with decimal value DDD: always three digits.
		{"decimal escape", `\046x.com`, []string{".x", "com"}},
		{"decimal escapes at the extremes", `\000\255.com`, []string{"\x00\xff", "com"}},
		{"decimal escape for a letter", `\065bc`, []string{"Abc"}},
		{"digit after a decimal escape", `\0651`, []string{"A1"}},
		{"decimal escape at the end", `a\046`, []string{"a."}},

		// Length limits apply to the bytes after unescaping.
		{"63-octet label", label(63) + ".com", []string{label(63), "com"}},
		{"63-octet label of escapes", strings.Repeat(`\.`, 63), []string{strings.Repeat(".", 63)}},
		{"255-octet name", strings.Join([]string{label(63), label(63), label(63), label(61)}, "."),
			[]string{label(63), label(63), label(63), label(61)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseName(tt.in)
			if err != nil {
				t.Fatalf("ParseName(%q) returned error: %v", tt.in, err)
			}
			if !slices.Equal(got, tt.want) || (got == nil) != (tt.want == nil) {
				t.Errorf("ParseName(%q) = %s, want %s", tt.in, labels(got), labels(tt.want))
			}
		})
	}
}

func TestParseNameErrors(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		// Nothing at all isn't the root: the root is written ".".
		{"empty string", ""},
		{"two dots", ".."},
		{"empty first label", ".com"},
		{"empty middle label", "example..com"},
		{"empty last label", "example.com.."},
		{"backslash at the end", `abc\`},
		{"backslash at the end of a label", `abc\.com\`},
		{"decimal escape over 255", `\256`},
		{"decimal escape of 999", `\999.com`},
		{"decimal escape of two digits", `\04x.com`},
		{"decimal escape of two digits at the end", `a\04`},
		{"decimal escape of one digit at the end", `a\0`},
		{"64-octet label", label(64) + ".com"},
		{"64-octet label of escapes", strings.Repeat(`\.`, 64)},
		{"64-octet label of decimal escapes", strings.Repeat(`\000`, 64)},
		{"256-octet name", strings.Join([]string{label(63), label(63), label(63), label(62)}, ".")},
		{"257 octets of short labels", strings.Join(repeatLabel("a", 128), ".")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseName(tt.in)
			if err == nil {
				t.Fatalf("ParseName(%q) = %s, want an error", tt.in, labels(got))
			}
			if got != nil {
				t.Errorf("ParseName(%q) returned %s along with error %v, want nil", tt.in, labels(got), err)
			}
		})
	}
}

func TestPresentName(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want string
	}{
		{"root", nil, "."},
		{"root, empty slice", []string{}, "."},
		{"ordinary", []string{"example", "com"}, "example.com."},
		{"one label", []string{"com"}, "com."},
		{"case kept", []string{"Example", "COM"}, "Example.COM."},
		{"underscore and hyphen", []string{"_dmarc", "my-host", "example"}, "_dmarc.my-host.example."},
		{"dot in a label", []string{"a.b", "com"}, `a\.b.com.`},
		{"label that is only a dot", []string{".", "com"}, `\..com.`},
		{"backslash in a label", []string{`a\b`, "com"}, `a\\b.com.`},
		{"backslash then dot", []string{`\.`}, `\\\..`},
		// Bytes that aren't printable ASCII are written as \DDD, always
		// with three digits. So is space, which would otherwise end the
		// name in a zone file.
		{"zero byte", []string{"\x00", "com"}, `\000.com.`},
		{"tab", []string{"\t"}, `\009.`},
		{"space", []string{"a b"}, `a\032b.`},
		{"DEL", []string{"\x7f"}, `\127.`},
		{"byte 255", []string{"\xff"}, `\255.`},
		{"UTF-8", []string{"caf\xc3\xa9"}, `caf\195\169.`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PresentName(tt.in); got != tt.want {
				t.Errorf("PresentName(%s) = %s, want %s", labels(tt.in), got, tt.want)
			}
		})
	}
}

// Every possible byte, alone in a label and between letters, comes back
// unchanged through PresentName and then ParseName. This covers the bytes
// TestPresentName doesn't pin down, such as the zone-file specials
// " ( ) ; @ $, which can be written as \X or \DDD.
//
// PresentName's output is also checked to be printable ASCII with no
// spaces, so it can be pasted into a shell or a zone file.
func TestPresentNameRoundTripEveryByte(t *testing.T) {
	for b := range 256 {
		for _, l := range []string{string([]byte{byte(b)}), "a" + string([]byte{byte(b)}) + "z"} {
			name := []string{l, "com"}
			s := PresentName(name)

			for i := 0; i < len(s); i++ {
				if s[i] <= ' ' || s[i] >= 0x7f {
					t.Errorf("PresentName(%s) = %q, which contains byte %d", labels(name), s, s[i])
					break
				}
			}

			got, err := ParseName(s)
			if err != nil {
				t.Errorf("ParseName(PresentName(%s)) = ParseName(%s): error %v", labels(name), s, err)
				continue
			}
			if !slices.Equal(got, name) {
				t.Errorf("ParseName(PresentName(%s)) = ParseName(%s) = %s", labels(name), s, labels(got))
			}
		}
	}
}

// labels prints a name's labels with Go quoting, so escapes in test
// output aren't confused with the presentation format being tested.
func labels(name []string) string {
	if name == nil {
		return "nil"
	}
	return fmt.Sprintf("%q", name)
}
