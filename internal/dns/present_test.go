package dns

import (
	"strings"
	"testing"
)

// Each record is one line in dig's layout: owner, TTL, class and type
// separated by tabs, then the RDATA, whose own fields are separated by
// single spaces, and a newline.
func TestPresentRR(t *testing.T) {
	exampleCom := []string{"example", "com"}

	tests := []struct {
		name string
		rr   ResourceRecord
		want string
	}{
		{"A", ResourceRecord{Name: exampleCom, Type: 1, Class: 1, TTL: 300,
			Data: &A{Addr: [4]byte{192, 0, 2, 1}}},
			"example.com.\t300\tIN\tA\t192.0.2.1\n"},
		{"AAAA", ResourceRecord{Name: exampleCom, Type: 28, Class: 1, TTL: 300,
			Data: &AAAA{Addr: doc6}},
			"example.com.\t300\tIN\tAAAA\t2001:db8::1\n"},
		{"CNAME", ResourceRecord{Name: []string{"www", "example", "com"}, Type: 5, Class: 1, TTL: 60,
			Data: &CNAME{Target: exampleCom}},
			"www.example.com.\t60\tIN\tCNAME\texample.com.\n"},
		{"NS", ResourceRecord{Name: exampleCom, Type: 2, Class: 1, TTL: 86400,
			Data: &NS{Target: []string{"ns1", "example", "com"}}},
			"example.com.\t86400\tIN\tNS\tns1.example.com.\n"},
		{"NS for the root", ResourceRecord{Name: nil, Type: 2, Class: 1, TTL: 518400,
			Data: &NS{Target: []string{"a", "root-servers", "net"}}},
			".\t518400\tIN\tNS\ta.root-servers.net.\n"},
		{"PTR", ResourceRecord{Name: []string{"1", "2", "0", "192", "in-addr", "arpa"}, Type: 12, Class: 1, TTL: 3600,
			Data: &PTR{Target: []string{"host", "example", "com"}}},
			"1.2.0.192.in-addr.arpa.\t3600\tIN\tPTR\thost.example.com.\n"},
		{"MX", ResourceRecord{Name: exampleCom, Type: 15, Class: 1, TTL: 3600,
			Data: &MX{Preference: 10, Exchange: []string{"mail", "example", "com"}}},
			"example.com.\t3600\tIN\tMX\t10 mail.example.com.\n"},
		{"null MX", ResourceRecord{Name: exampleCom, Type: 15, Class: 1, TTL: 300,
			Data: &MX{}},
			"example.com.\t300\tIN\tMX\t0 .\n"},
		// Each string is quoted, and strings are separated by spaces.
		// Inside the quotes only " and \ are escaped; dots, spaces and
		// zone-file specials like ; stay as they are. Bytes outside
		// printable ASCII are \DDD, as in names.
		{"TXT", txtRR("v=spf1 -all"),
			"example.com.\t300\tIN\tTXT\t\"v=spf1 -all\"\n"},
		{"TXT with specials that need no escape in quotes", txtRR("v=DMARC1; p=none; rua=mailto:a@example.com (x) $"),
			"example.com.\t300\tIN\tTXT\t\"v=DMARC1; p=none; rua=mailto:a@example.com (x) $\"\n"},
		{"TXT of two strings", txtRR("abc", "def"),
			"example.com.\t300\tIN\tTXT\t\"abc\" \"def\"\n"},
		{"TXT of an empty string", txtRR(""),
			"example.com.\t300\tIN\tTXT\t\"\"\n"},
		{"TXT with empty strings around one", txtRR("", "a", ""),
			"example.com.\t300\tIN\tTXT\t\"\" \"a\" \"\"\n"},
		{"TXT quote and backslash", txtRR(`say "hi" \o/`),
			"example.com.\t300\tIN\tTXT\t\"say \\\"hi\\\" \\\\o/\"\n"},
		{"TXT bytes outside printable ASCII", txtRR("\x00\t\x1f\x7f\xff"),
			"example.com.\t300\tIN\tTXT\t\"\\000\\009\\031\\127\\255\"\n"},
		{"TXT UTF-8", txtRR("caf\xc3\xa9"),
			"example.com.\t300\tIN\tTXT\t\"caf\\195\\169\"\n"},
		{"SOA", ResourceRecord{Name: exampleCom, Type: 6, Class: 1, TTL: 3600,
			Data: &SOA{
				MName: []string{"ns1", "example", "com"}, RName: []string{"hostmaster", "example", "com"},
				Serial: 2026121101, Refresh: 7200, Retry: 3600, Expire: 1209600, Minimum: 300,
			}},
			"example.com.\t3600\tIN\tSOA\tns1.example.com. hostmaster.example.com. 2026121101 7200 3600 1209600 300\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			if err := presentRR(&b, Message{}, tt.rr); err != nil {
				t.Fatalf("presentRR() error = %v", err)
			}
			if got := b.String(); got != tt.want {
				t.Errorf("presentRR() =\n  %q\nwant\n  %q", got, tt.want)
			}
		})
	}
}

// txtRR returns example.com. 300 IN TXT with the given strings.
func txtRR(strs ...string) ResourceRecord {
	return ResourceRecord{Name: []string{"example", "com"}, Type: 16, Class: 1, TTL: 300, Data: &TXT{Data: strs}}
}

// Two records in a row stay on separate lines.
func TestPresentRRLines(t *testing.T) {
	rrs := []ResourceRecord{
		{Name: []string{"gmail", "com"}, Type: 15, Class: 1, TTL: 36,
			Data: &MX{Preference: 5, Exchange: []string{"gmail-smtp-in", "l", "google", "com"}}},
		{Name: []string{"gmail", "com"}, Type: 15, Class: 1, TTL: 36,
			Data: &MX{Preference: 10, Exchange: []string{"alt1", "gmail-smtp-in", "l", "google", "com"}}},
	}
	var b strings.Builder
	for _, rr := range rrs {
		if err := presentRR(&b, Message{}, rr); err != nil {
			t.Fatalf("presentRR() error = %v", err)
		}
	}
	if n := strings.Count(b.String(), "\n"); n != 2 {
		t.Errorf("two records gave %d lines:\n%s", n, b.String())
	}
}
