package dns

import (
	"fmt"
	"io"
	"net"
	"strings"
)

// Return a map of supported QTYPE names/values
func TypeSupport() map[string]uint16 {
	qtypes := make(map[string]uint16)

	qtypes["A"] = Type_A
	// qtypes["NS"] = Type_NS
	qtypes["CNAME"] = Type_CNAME
	qtypes["SOA"] = Type_SOA
	// qtypes["PTR"] = Type_PTR
	// qtypes["MX"] = Type_MX
	// qtypes["TXT"] = Type_TXT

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
		status = "FORMERR"
	case RServerFailure:
		status = "SERVFAIL"
	case RNameError:
		status = "NXDOMAIN"
	case RNotImplemented:
		status = "NOTIMP"
	case RRefused:
		status = "REFUSED"
	default:
		status = fmt.Sprintf("RCODE%d", response.ResponseCode)
	}

	fmt.Fprintf(w, ";; HEADER:\n;; id=%d opcode=%s status=%s ", response.ID, opcode, status)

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

	fmt.Fprintf(w, "\n;; ANSWERS:\n")
	for _, rr := range response.Answers {
		err := presentRR(w, response, rr)
		if err != nil {
			return err
		}
	}

	fmt.Fprintf(w, "\n;; AUTHORITIES:\n")
	for _, rr := range response.Authorities {
		err := presentRR(w, response, rr)
		if err != nil {
			return err
		}
	}

	fmt.Fprintf(w, "\n;; ADDITIONAL:\n")
	for _, rr := range response.Additional {
		err := presentRR(w, response, rr)
		if err != nil {
			return err
		}
	}

	return nil
}

func presentRR(w io.Writer, response Message, rr ResourceRecord) error {
	if rr.Class != 1 {
		fmt.Fprintf(w, "; unsupported CLASS %d\n", rr.Class)
		return nil
	}

	switch rdata := rr.Data.(type) {
	case *A:
		fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s\n",
			strings.Join(rr.Name, "."), rr.TTL, "IN", "A", net.IP(rdata.Addr[:]).String())

	case *CNAME:
		fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s.\n",
			strings.Join(rr.Name, "."), rr.TTL, "IN", "CNAME", strings.Join(rdata.Target, "."))
	//
	// case Type_NS: // 1035 3.3.11
	// case Type_PTR: // 1035 3.3.12
	//
	case *SOA: // 1035 3.3.13
		fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s. %s. %d %d %d %d %d\n",
			strings.Join(rr.Name, "."), rr.TTL, "IN", "SOA",
			strings.Join(rdata.MName, "."), strings.Join(rdata.RName, "."),
			rdata.Serial, rdata.Refresh, rdata.Retry, rdata.Expire, rdata.Minimum)

	default:
		fmt.Fprintf(w, "; unsupported TYPE %d\n", rr.Type)
	}

	return nil
}
