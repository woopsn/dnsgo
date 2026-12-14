package dns

// Return a map of supported QTYPE names/values
func TypeSupport() map[string]uint16 {
	qtypes := make(map[string]uint16)

	qtypes["A"] = TypeA
	// qtypes["NS"] = TypeNS
	qtypes["CNAME"] = TypeCNAME
	qtypes["SOA"] = TypeSOA
	// qtypes["PTR"] = TypePTR
	// qtypes["MX"] = TypeMX
	// qtypes["TXT"] = TypeTXT
	qtypes["AAAA"] = TypeAAAA

	return qtypes
}
