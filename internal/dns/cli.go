package dns

import (
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	QType_A     uint16 = 1
	QType_NS    uint16 = 2
	QType_CNAME uint16 = 5
	QType_SOA   uint16 = 6
	QType_PTR   uint16 = 12
	QType_MX    uint16 = 15
	QType_TXT   uint16 = 16
)

// Return a map of supported QTYPE names/values
func QTypeSupport() map[string]uint16 {
	qtypes := make(map[string]uint16)

	qtypes["A"] = QType_A
	// qtypes["NS"] = QType_NS
	qtypes["CNAME"] = QType_CNAME
	// qtypes["SOA"] = QType_SOA
	// qtypes["PTR"] = QType_PTR
	// qtypes["MX"] = QType_MX
	// qtypes["TXT"] = QType_TXT

	return qtypes
}

func Present(w io.Writer, response Message) error {
	var opcode string
	switch response.OpCode {
	case OpQuery:
		opcode = "QUERY"
	case OpInverseQuery:
		opcode = "INVERSE QUERY"
	case OpStatus:
		opcode = "STATUS"
	}

	var status string
	switch response.ResponseCode {
	case RSuccess:
		status = "NOERROR"
	case RFormatError:
		status = "FORMAT ERROR"
	case RServerFailure:
		status = "SERVER FAILURE"
	case RNameError:
		status = "NAME ERROR"
	case RNotImplemented:
		status = "NOT IMPLEMENTED"
	case RRefused:
		status = "REFUSED"
	}

	fmt.Fprintf(w, ";; HEADER id=%d opcode=%s status=%s ", response.ID, opcode, status)

	fmt.Fprintf(w, "flags=")
	if response.Response {
		fmt.Fprintf(w, "qr ")
	}
	if response.Authoritative {
		fmt.Fprintf(w, "aa ")
	}
	if response.Truncated {
		fmt.Fprintf(w, "tc ")
	}
	if response.RecursionDesired {
		fmt.Fprintf(w, "rd ")
	}
	if response.RecursionAvailable {
		fmt.Fprintf(w, "ra ")
	}

	fmt.Fprintf(w, "\n;; answers=%d authorities=%d additional=%d\n",
		len(response.Answers), len(response.Authorities), len(response.Additional))

	for _, a := range response.Answers {
		if a.Class != 1 {
			fmt.Fprintf(w, "; unsupported CLASS %d\n", a.Class)
			continue
		}

		switch a.Type {
		case QType_A:
			fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s\n",
				strings.Join(a.Name, "."), a.TTL, "IN", "A", net.IP(a.Data).String())
		case QType_CNAME: // 1035 3.3.1
			cname, _, err := DecodeName(response.Raw, a.DataOffset)
			if err != nil {
				return err
			}

			fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s.\n",
				strings.Join(a.Name, "."), a.TTL, "IN", "CNAME", strings.Join(cname, "."))
		default:
			fmt.Fprintf(w, "; unsupported TYPE %d\n", a.Type)
		}
	}

	return nil
}
