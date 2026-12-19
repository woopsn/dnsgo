package dns

import (
	"fmt"
	"io"
	"net"
	"strings"
)

// Name is a domain name as a list of labels, without the empty root label.
// The root itself is an empty Name.
type Name []string

// PresentName returns name in presentation format (RFC 1035 §5.1).
func PresentName(name Name) string {
	if len(name) == 0 {
		return "."
	}

	var b strings.Builder
	for _, label := range name {
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case strings.IndexByte(`.\"();@$`, c) >= 0:
				b.WriteByte('\\')
				b.WriteByte(c)
			case '!' <= c && c <= '~':
				b.WriteByte(c)
			default:
				fmt.Fprintf(&b, `\%03d`, c)
			}
		}
		b.WriteByte('.')
	}
	return b.String()
}

// PresentTXT is like PresentName but with slightly different escape rules.
func PresentTXT(txt string) string {
	if len(txt) == 0 {
		return ""
	}

	var b strings.Builder
	for i := 0; i < len(txt); i++ {
		c := txt[i]
		switch {
		case strings.IndexByte(`\"`, c) >= 0:
			b.WriteByte('\\')
			b.WriteByte(c)
		case ' ' <= c && c <= '~':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\%03d`, c)
		}
	}

	return b.String()
}

// ParseName reads a name in presentation format.
func ParseName(str string) (Name, error) {
	if str == "." {
		return nil, nil
	}

	var name []string
	var label []byte
	for i := 0; i < len(str); i++ {
		c := str[i]
		switch {
		case c == '.':
			if len(label) == 0 {
				return nil, fmt.Errorf("%w (empty label)", ErrName)
			}
			name = append(name, string(label))
			label = nil
		case c != '\\':
			label = append(label, c)
		case i+1 == len(str):
			return nil, fmt.Errorf("%w (backslash at end)", ErrName)
		case !isDigit(str[i+1]):
			label = append(label, str[i+1])
			i++
		default:
			if i+3 >= len(str) || !isDigit(str[i+2]) || !isDigit(str[i+3]) {
				return nil, fmt.Errorf(`%w (\DDD needs three digits)`, ErrName)
			}
			v := int(str[i+1]-'0')*100 + int(str[i+2]-'0')*10 + int(str[i+3]-'0')
			if v > 255 {
				return nil, fmt.Errorf(`%w (\%s is over 255)`, ErrName, str[i+1:i+4])
			}
			label = append(label, byte(v))
			i += 3
		}
	}

	if len(label) > 0 {
		name = append(name, string(label))
	}
	if len(name) == 0 {
		return nil, fmt.Errorf("%w (empty name)", ErrName)
	}
	if _, _, err := checkNameLength(name, 0); err != nil {
		return nil, err
	}
	return name, nil
}

// Present writes m to w as text: a summary of the header, then the records
// of each section in presentation format (RFC 1035 §5.1).
func (m Message) Present(w io.Writer) error {
	var opcode string
	switch m.OpCode {
	case OpQuery:
		opcode = "QUERY"
	case OpInverseQuery:
		opcode = "INVERSE QUERY"
	case OpStatus:
		opcode = "STATUS"
	}

	var status string
	switch m.ResponseCode {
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
		status = fmt.Sprintf("RCODE%d", m.ResponseCode)
	}

	fmt.Fprintf(w, ";; HEADER:\n;; id=%d opcode=%s status=%s ", m.ID, opcode, status)

	fmt.Fprintf(w, "flags=")
	if m.Response {
		fmt.Fprintf(w, "qr ")
	}
	if m.Authoritative {
		fmt.Fprintf(w, "aa ")
	}
	if m.Truncated {
		fmt.Fprintf(w, "tc ")
	}
	if m.RecursionDesired {
		fmt.Fprintf(w, "rd ")
	}
	if m.RecursionAvailable {
		fmt.Fprintf(w, "ra ")
	}

	fmt.Fprintf(w, "\n;; answers=%d authorities=%d additional=%d\n",
		len(m.Answers), len(m.Authorities), len(m.Additional))

	fmt.Fprintf(w, "\n;; ANSWERS:\n")
	for _, rr := range m.Answers {
		if err := presentRR(w, m, rr); err != nil {
			return err
		}
	}

	fmt.Fprintf(w, "\n;; AUTHORITIES:\n")
	for _, rr := range m.Authorities {
		if err := presentRR(w, m, rr); err != nil {
			return err
		}
	}

	fmt.Fprintf(w, "\n;; ADDITIONAL:\n")
	for _, rr := range m.Additional {
		if err := presentRR(w, m, rr); err != nil {
			return err
		}
	}

	return nil
}

func presentRR(w io.Writer, response Message, rr ResourceRecord) error {
	if rr.Class != ClassIN {
		fmt.Fprintf(w, "; unsupported CLASS %d\n", rr.Class)
		return nil
	}

	switch rdata := rr.Data.(type) {
	case *A:
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n",
			PresentName(rr.Name), rr.TTL, "IN", "A", net.IP(rdata.Addr[:]).String())

	case *CNAME:
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n",
			PresentName(rr.Name), rr.TTL, "IN", "CNAME", PresentName(rdata.Target))

	case *MX: // 1035 3.3.9
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%d %s\n",
			PresentName(rr.Name), rr.TTL, "IN", "MX", rdata.Preference, PresentName(rdata.Exchange))

	case *NS: // 1035 3.3.11
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n",
			PresentName(rr.Name), rr.TTL, "IN", "NS", PresentName(rdata.Target))

	case *PTR: // 1035 3.3.12
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n",
			PresentName(rr.Name), rr.TTL, "IN", "PTR", PresentName(rdata.Target))

	case *SOA: // 1035 3.3.13
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s %s %d %d %d %d %d\n",
			PresentName(rr.Name), rr.TTL, "IN", "SOA",
			PresentName(rdata.MName), PresentName(rdata.RName),
			rdata.Serial, rdata.Refresh, rdata.Retry, rdata.Expire, rdata.Minimum)

	case *TXT: // 1035 3.3.14
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t",
			PresentName(rr.Name), rr.TTL, "IN", "TXT")

		for i, s := range rdata.Data {
			if i == 0 {
				fmt.Fprintf(w, `"%s"`, PresentTXT(s))
			} else {
				fmt.Fprintf(w, ` "%s"`, PresentTXT(s))
			}
		}
		fmt.Fprintf(w, "\n")

	case *AAAA: // RFC 3596 2.2
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\n",
			PresentName(rr.Name), rr.TTL, "IN", "AAAA", net.IP(rdata.Addr[:]).String())

	default:
		fmt.Fprintf(w, "; unsupported TYPE %d\n", rr.Type)
	}

	return nil
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }
