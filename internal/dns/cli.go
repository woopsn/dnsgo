package dns

// TypeSupport returns the record types this package can query and decode,
// e.g. "A", "MX", etc.
func TypeSupport() map[string]uint16 {
	return map[string]uint16{
		"A":     TypeA,
		"NS":    TypeNS,
		"CNAME": TypeCNAME,
		"SOA":   TypeSOA,
		"PTR":   TypePTR,
		"MX":    TypeMX,
		"TXT":   TypeTXT,
		"AAAA":  TypeAAAA,
	}
}
