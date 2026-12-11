package dns

import (
	"encoding/binary"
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
	qtypes["SOA"] = QType_SOA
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

	switch rr.Type {
	case QType_A:
		fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s\n",
			strings.Join(rr.Name, "."), rr.TTL, "IN", "A", net.IP(rr.Data).String())

	case QType_CNAME: // 1035 3.3.1
		cname, _, err := DecodeName(response.Raw, rr.DataOffset)
		if err != nil {
			return err
		}

		fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s.\n",
			strings.Join(rr.Name, "."), rr.TTL, "IN", "CNAME", strings.Join(cname, "."))

	// case QType_NS: // 1035 3.3.11
	// case QType_PTR: // 1035 3.3.12

	case QType_SOA: // 1035 3.3.13
		// TODO add bounds checks
		mname, mnc, err := DecodeName(response.Raw, rr.DataOffset)
		if err != nil {
			return err
		}

		rname, rnc, err := DecodeName(response.Raw, rr.DataOffset+mnc)

		off := mnc + rnc
		serial := binary.BigEndian.Uint32(rr.Data[off : off+4])
		refresh := binary.BigEndian.Uint32(rr.Data[off+4 : off+8])
		retry := binary.BigEndian.Uint32(rr.Data[off+8 : off+12])
		expire := binary.BigEndian.Uint32(rr.Data[off+12 : off+16])
		minimum := binary.BigEndian.Uint32(rr.Data[off+16 : off+20])

		fmt.Fprintf(w, "%s.\t%d\t%s\t%s\t%s. %s. %d %d %d %d %d\n",
			strings.Join(rr.Name, "."), rr.TTL, "IN", "SOA",
			strings.Join(mname, "."), strings.Join(rname, "."),
			serial, refresh, retry, expire, minimum)

	default:
		fmt.Fprintf(w, "; unsupported TYPE %d\n", rr.Type)
	}

	return nil
}
