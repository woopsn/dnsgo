package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
)

// See RFC 1035 Section 4.1
type OpCode uint16

const (
	OpQuery        OpCode = 0
	OpInverseQuery OpCode = 1
	OpStatus       OpCode = 2
)

type ResponseCode uint16

const (
	RSuccess        ResponseCode = 0
	RFormatError    ResponseCode = 1
	RServerFailure  ResponseCode = 2
	RNameError      ResponseCode = 3
	RNotImplemented ResponseCode = 4
	RRefused        ResponseCode = 5
)

type Message struct {
	ID                 uint16
	Response           bool
	OpCode             OpCode
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	ResponseCode       ResponseCode

	Questions   []Question
	Answers     []ResourceRecord
	Authorities []ResourceRecord
	Additional  []ResourceRecord
}

type Question struct {
	Name  Name
	Type  uint16
	Class uint16
}

type ResourceRecord struct {
	Name  Name
	Type  uint16
	Class uint16
	TTL   uint32
	Data  RData
}

const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
)

type RData interface{ encode() ([]byte, error) }
type A struct{ Addr [4]byte }
type CNAME struct{ Target Name }
type NS struct{ Target Name }
type PTR struct{ Target Name }
type SOA struct {
	MName, RName                            Name
	Serial, Refresh, Retry, Expire, Minimum uint32
}
type MX struct {
	Preference uint16
	Exchange   Name
}
type TXT struct {
	Data []string
}
type AAAA struct{ Addr [16]byte }
type Unknown struct{ Bytes []byte }

var ErrMessage = errors.New("dns: invalid message")
var ErrQuestion = errors.New("dns: invalid question")
var ErrResource = errors.New("dns: invalid resource")
var ErrLabel = errors.New("dns: invalid label")
var ErrName = errors.New("dns: invalid name")
var ErrData = errors.New("dns: invalid data")

func (m Message) Encode() ([]byte, error) {
	var err error
	buf := make([]byte, 0, 512)

	// 1035 Section 4.1.1
	buf = binary.BigEndian.AppendUint16(buf, m.ID)

	flags := uint16(0)

	if m.Response {
		flags = uint16(1 << 15)
	}

	flags = flags | uint16((m.OpCode&0x0F)<<11)

	if m.Authoritative {
		flags = flags | (1 << 10)
	}

	if m.Truncated {
		flags = flags | (1 << 9)
	}

	if m.RecursionDesired {
		flags = flags | (1 << 8)
	}

	if m.RecursionAvailable {
		flags = flags | (1 << 7)
	}

	// 3 empty bits for Z

	flags = flags | uint16(m.ResponseCode&0x0F)
	buf = binary.BigEndian.AppendUint16(buf, flags)

	if len(m.Questions) >= 64*1024 {
		return nil, fmt.Errorf("%w (too many questions)", ErrMessage)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(m.Questions)))

	if len(m.Answers) >= 64*1024 {
		return nil, fmt.Errorf("%w (too many answers)", ErrMessage)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(m.Answers)))

	if len(m.Authorities) >= 64*1024 {
		return nil, fmt.Errorf("%w (too many authorities)", ErrMessage)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(m.Authorities)))

	if len(m.Additional) >= 64*1024 {
		return nil, fmt.Errorf("%w (too many additional records)", ErrMessage)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(m.Additional)))

	// 1035 Section 4.1.2
	for _, q := range m.Questions {
		buf, err = appendName(buf, q.Name)
		if err != nil {
			return nil, err
		}

		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Class))
	}

	buf, err = appendRRs(buf, m.Answers)
	if err != nil {
		return nil, err
	}

	buf, err = appendRRs(buf, m.Authorities)
	if err != nil {
		return nil, err
	}

	buf, err = appendRRs(buf, m.Additional)
	if err != nil {
		return nil, err
	}

	_, err = Decode(buf)
	if err != nil {
		return nil, err
	}

	return buf, nil
}

func Decode(buf []byte) (Message, error) {
	message := Message{}

	if len(buf) < 12 {
		return message, fmt.Errorf("%w (ends without header)", ErrMessage)
	}

	message.ID = binary.BigEndian.Uint16(buf[0:2])
	flags := binary.BigEndian.Uint16(buf[2:4])

	message.Response = flags&(1<<15) != 0
	message.Authoritative = flags&(1<<10) != 0
	message.Truncated = flags&(1<<9) != 0
	message.RecursionDesired = flags&(1<<8) != 0
	message.RecursionAvailable = flags&(1<<7) != 0

	message.OpCode = OpCode((flags >> 11) & 0x0F)
	message.ResponseCode = ResponseCode(flags & 0x0F)

	qdcount := binary.BigEndian.Uint16(buf[4:6])
	ancount := binary.BigEndian.Uint16(buf[6:8])
	nscount := binary.BigEndian.Uint16(buf[8:10])
	arcount := binary.BigEndian.Uint16(buf[10:12])

	idx := 12

	for i := 0; i < int(qdcount); i++ {
		q := Question{}

		name, bc, err := decodeName(buf, idx)
		if err != nil {
			return message, err
		}

		q.Name = name
		idx += bc

		if idx+4 > len(buf) {
			return message, fmt.Errorf("%w (ends without header)", ErrQuestion)
		}

		q.Type = binary.BigEndian.Uint16(buf[idx : idx+2])
		q.Class = binary.BigEndian.Uint16(buf[idx+2 : idx+4])
		idx += 4

		message.Questions = append(message.Questions, q)
	}

	for i := 0; i < int(ancount); i++ {
		rr, bc, err := decodeRR(buf, idx)
		if err != nil {
			return message, err
		}

		idx += bc

		message.Answers = append(message.Answers, rr)
	}

	for i := 0; i < int(nscount); i++ {
		rr, bc, err := decodeRR(buf, idx)
		if err != nil {
			return message, err
		}

		idx += bc

		message.Authorities = append(message.Authorities, rr)
	}

	for i := 0; i < int(arcount); i++ {
		rr, bc, err := decodeRR(buf, idx)
		if err != nil {
			return message, err
		}

		idx += bc

		message.Additional = append(message.Additional, rr)
	}

	return message, nil
}

func decodeName(buf []byte, off int) (Name, int, error) {
	if off >= len(buf) {
		return nil, 0, fmt.Errorf("%w (ends before data)", ErrName)
	}

	var name Name

	pos := off

	for pos < len(buf) {
		length := int(buf[pos])
		pos += 1

		if length&0xC0 == 0xC0 && pos < len(buf) {
			offset := int(binary.BigEndian.Uint16(buf[pos-1:pos+1]) ^ 0xC000)
			pos += 1

			if offset >= off {
				return nil, 0, fmt.Errorf("%w (bad pointer)", ErrLabel)
			}

			ref, _, err := decodeName(buf, offset)
			if err != nil {
				return nil, 0, err
			}

			name = slices.Concat(name, ref)
			return checkNameLength(name, pos-off)
		} else if length&0xC0 != 0 {
			return nil, 0, fmt.Errorf("%w (length octet)", ErrLabel)
		} else if length == 0 {
			return checkNameLength(name, pos-off)
		} else if pos+length <= len(buf) {
			name = append(name, string(buf[pos:pos+length]))
			pos += length
		} else {
			return nil, 0, fmt.Errorf("%w (length exceeds message)", ErrName)
		}
	}

	return nil, 0, fmt.Errorf("%w", ErrName)
}

func checkNameLength(name Name, off int) (Name, int, error) {
	length := 1
	for _, l := range name {
		if len(l) == 0 {
			return nil, 0, fmt.Errorf("%w (invalid root)", ErrLabel)
		}

		if len(l) > 63 {
			return nil, 0, fmt.Errorf("%w (too long)", ErrLabel)
		}

		length += 1 + len(l)
	}

	if length > 255 {
		return nil, 0, fmt.Errorf("%w (too long)", ErrName)
	}

	return name, off, nil
}

func decodeRR(buf []byte, off int) (ResourceRecord, int, error) {
	rr := ResourceRecord{}
	name, bc, err := decodeName(buf, off)
	if err != nil {
		return rr, 0, err
	}

	rr.Name = name

	if len(buf) < off+bc+10 {
		return rr, 0, fmt.Errorf("%w (ends at %d without header at %d)", ErrResource, len(buf), off+bc+10)
	}

	rr.Type = binary.BigEndian.Uint16(buf[off+bc : off+bc+2])
	rr.Class = binary.BigEndian.Uint16(buf[off+bc+2 : off+bc+4])
	rr.TTL = binary.BigEndian.Uint32(buf[off+bc+4 : off+bc+8])

	length := int(binary.BigEndian.Uint16(buf[off+bc+8 : off+bc+10]))
	bc += 10

	if len(buf) < off+bc+length {
		return rr, 0, fmt.Errorf("%w (ends without data)", ErrResource)
	}

	err = decodeRData(&rr, buf[:off+bc+length], off+bc, length)
	if err != nil {
		return ResourceRecord{}, 0, err
	}

	return rr, bc + length, nil
}

func decodeRData(rr *ResourceRecord, buf []byte, off int, length int) error {
	if rr.Class != 1 {
		rr.Data = &Unknown{Bytes: bytes.Clone(buf[off : off+length])}
		return nil
	}

	switch rr.Type {
	case TypeA:
		if length != 4 {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		a := A{}
		a.Addr[0] = buf[off]
		a.Addr[1] = buf[off+1]
		a.Addr[2] = buf[off+2]
		a.Addr[3] = buf[off+3]
		rr.Data = &a

		return nil

	case TypeCNAME: // 1035 3.3.1
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		rr.Data = &CNAME{Target: name}

		return nil

	case TypeMX: // 1035 3.3.9
		if length < 3 {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		pref := binary.BigEndian.Uint16(buf[off : off+2])
		name, l, err := decodeName(buf, off+2)
		if err != nil {
			return err
		}

		if 2+l != length {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		mx := MX{Preference: pref, Exchange: name}
		rr.Data = &mx

		return nil

	case TypeNS: // 1035 3.3.11
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		rr.Data = &NS{Target: name}

		return nil

	case TypePTR: // 1035 3.3.12
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		rr.Data = &PTR{Target: name}

		return nil

	case TypeSOA: // 1035 3.3.13
		// TODO add bounds checks
		mname, mnc, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		rname, rnc, err := decodeName(buf, off+mnc)
		if err != nil {
			return err
		}

		if length != mnc+rnc+20 {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		off += mnc + rnc
		rr.Data = &SOA{
			MName:   mname,
			RName:   rname,
			Serial:  binary.BigEndian.Uint32(buf[off : off+4]),
			Refresh: binary.BigEndian.Uint32(buf[off+4 : off+8]),
			Retry:   binary.BigEndian.Uint32(buf[off+8 : off+12]),
			Expire:  binary.BigEndian.Uint32(buf[off+12 : off+16]),
			Minimum: binary.BigEndian.Uint32(buf[off+16 : off+20]),
		}

		return nil

	case TypeTXT: // 1035 3.3.13
		if length < 1 {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		txt := TXT{}

		var l int
		for ; off < len(buf); off += 1 + l {
			l = int(buf[off])
			if len(buf) < off+1+l {
				return fmt.Errorf("%w (incomplete RDATA)", ErrData)
			}

			txt.Data = append(txt.Data, string(buf[off+1:off+1+l]))
		}
		rr.Data = &txt

		return nil

	case TypeAAAA: // RFC 3596 2.2
		if length != 16 {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		a := AAAA{}
		copy(a.Addr[:], buf[off:off+16])
		rr.Data = &a

		return nil

	default:
		rr.Data = &Unknown{Bytes: bytes.Clone(buf[off : off+length])}

		return nil
	}
}

func appendName(buf []byte, name Name) ([]byte, error) {
	if _, _, err := checkNameLength(name, 0); err != nil {
		return nil, err
	}

	for _, l := range name {
		buf = append(buf, uint8(len(l)))
		buf = append(buf, l...)
	}

	buf = append(buf, 0) // zero-length root label

	return buf, nil
}

// 1035 Section 4.1.3
func appendRRs(buf []byte, rrs []ResourceRecord) ([]byte, error) {
	var err error

	for _, rr := range rrs {
		buf, err = appendName(buf, rr.Name)
		if err != nil {
			return nil, err
		}

		buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Class))
		buf = binary.BigEndian.AppendUint32(buf, uint32(rr.TTL))
		if rr.Data == nil {
			buf = binary.BigEndian.AppendUint16(buf, 0)
		} else {
			rdata, err := rr.Data.encode()
			if err != nil {
				return nil, err
			}

			if len(rdata) >= 64*1024 {
				return nil, fmt.Errorf("%w (>= 64K)", ErrData)
			}

			buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
			buf = append(buf, rdata...)
		}
	}

	return buf, nil
}

func (a *A) encode() ([]byte, error) {
	return a.Addr[:], nil
}

func (c *CNAME) encode() ([]byte, error) {
	var buf []byte

	buf, err := appendName(buf, c.Target)
	if err != nil {
		return nil, err
	}

	return buf, nil
}

func (c *NS) encode() ([]byte, error) {
	var buf []byte

	buf, err := appendName(buf, c.Target)
	if err != nil {
		return nil, err
	}

	return buf, nil
}

func (c *PTR) encode() ([]byte, error) {
	var buf []byte

	buf, err := appendName(buf, c.Target)
	if err != nil {
		return nil, err
	}

	return buf, nil
}

func (s *SOA) encode() ([]byte, error) {
	var buf []byte

	buf, err := appendName(buf, s.MName)
	if err != nil {
		return nil, err
	}

	buf, err = appendName(buf, s.RName)
	if err != nil {
		return nil, err
	}

	buf = binary.BigEndian.AppendUint32(buf, s.Serial)
	buf = binary.BigEndian.AppendUint32(buf, s.Refresh)
	buf = binary.BigEndian.AppendUint32(buf, s.Retry)
	buf = binary.BigEndian.AppendUint32(buf, s.Expire)
	buf = binary.BigEndian.AppendUint32(buf, s.Minimum)

	return buf, nil
}

func (m *MX) encode() ([]byte, error) {
	var buf []byte

	buf = binary.BigEndian.AppendUint16(buf, m.Preference)
	buf, err := appendName(buf, m.Exchange)
	if err != nil {
		return nil, err
	}

	return buf, nil
}

func (a *AAAA) encode() ([]byte, error) {
	return a.Addr[:], nil
}

func (a *TXT) encode() ([]byte, error) {
	var buf []byte

	for _, s := range a.Data {
		if len(s) >= 256 {
			return nil, fmt.Errorf("%w (string too long)", ErrData)
		}

		buf = append(buf, byte(len(s)))
		buf = append(buf, s[:]...)
	}

	return buf, nil
}

func (u *Unknown) encode() ([]byte, error) {
	return u.Bytes, nil
}

// Write a response to `w` in the presentation file format.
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
		err := presentRR(w, m, rr)
		if err != nil {
			return err
		}
	}

	fmt.Fprintf(w, "\n;; AUTHORITIES:\n")
	for _, rr := range m.Authorities {
		err := presentRR(w, m, rr)
		if err != nil {
			return err
		}
	}

	fmt.Fprintf(w, "\n;; ADDITIONAL:\n")
	for _, rr := range m.Additional {
		err := presentRR(w, m, rr)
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
