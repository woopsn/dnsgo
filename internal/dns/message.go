package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// OpCode is the kind of query in a message header (RFC 1035 4.1.1).
type OpCode uint16

const (
	OpQuery        OpCode = 0
	OpInverseQuery OpCode = 1
	OpStatus       OpCode = 2
)

// ResponseCode is the RCODE in a message header (RFC 1035 4.1.1).
type ResponseCode uint16

const (
	RSuccess        ResponseCode = 0
	RFormatError    ResponseCode = 1
	RServerFailure  ResponseCode = 2
	RNameError      ResponseCode = 3
	RNotImplemented ResponseCode = 4
	RRefused        ResponseCode = 5
)

// Message is a DNS message (RFC 1035 4.1).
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

// Question is an entry in the question section of a message (RFC 1035 4.1.2).
type Question struct {
	Name  Name
	Type  uint16
	Class uint16
}

// ResourceRecord is an entry in the answer, authority or additional section
// of a message (RFC 1035 4.1.3).
type ResourceRecord struct {
	Name  Name
	Type  uint16
	Class uint16
	TTL   uint32
	Data  RData
}

// Record types (RFC 1035 3.2.2, RFC 3596 2.1).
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

// ClassIN is the Internet class (RFC 1035 3.2.4), the only class whose
// RDATA this package decodes.
const ClassIN uint16 = 1

type (
	// RData is the RDATA of a resource record. Records of a class or type
	// this package does not decode hold *Unknown.
	RData interface{ encode() ([]byte, error) }

	// A is the RDATA of an A record: an IPv4 address (RFC 1035 3.4.1).
	A struct{ Addr [4]byte }

	// CNAME is the RDATA of a CNAME record (RFC 1035 3.3.1).
	CNAME struct{ Target Name }

	// NS is the RDATA of an NS record (RFC 1035 3.3.11).
	NS struct{ Target Name }

	// PTR is the RDATA of a PTR record (RFC 1035 3.3.12).
	PTR struct{ Target Name }

	// SOA is the RDATA of an SOA record (RFC 1035 3.3.13).
	SOA struct {
		MName, RName                            Name
		Serial, Refresh, Retry, Expire, Minimum uint32
	}

	// MX is the RDATA of an MX record (RFC 1035 3.3.9).
	MX struct {
		Preference uint16
		Exchange   Name
	}

	// TXT is the RDATA of a TXT record: one or more character strings
	// (RFC 1035 3.3.14).
	TXT struct {
		Data []string
	}

	// AAAA is the RDATA of an AAAA record: an IPv6 address (RFC 3596 2.2).
	AAAA struct{ Addr [16]byte }

	// Unknown is RDATA this package does not decode, kept as raw bytes.
	Unknown struct{ Bytes []byte }
)

// Errors returned by this package wrap one of these with more detail.
// Test for them with errors.Is.
var (
	ErrMessage  = errors.New("dns: invalid message")
	ErrQuestion = errors.New("dns: invalid question")
	ErrResource = errors.New("dns: invalid resource")
	ErrLabel    = errors.New("dns: invalid label")
	ErrName     = errors.New("dns: invalid name")
	ErrData     = errors.New("dns: invalid data")
)

// Encode returns m in wire format (RFC 1035 4.1). It checks the result by
// decoding it again.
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

	if _, err := Decode(buf); err != nil {
		return nil, err
	}

	return buf, nil
}

// Decode parses a message in wire format (RFC 1035 4.1).
func Decode(buf []byte) (Message, error) {
	message := Message{}

	if len(buf) < 12 {
		return Message{}, fmt.Errorf("%w (ends without header)", ErrMessage)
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
			return Message{}, err
		}

		q.Name = name
		idx += bc

		if idx+4 > len(buf) {
			return Message{}, fmt.Errorf("%w (ends without header)", ErrQuestion)
		}

		q.Type = binary.BigEndian.Uint16(buf[idx : idx+2])
		q.Class = binary.BigEndian.Uint16(buf[idx+2 : idx+4])
		idx += 4

		message.Questions = append(message.Questions, q)
	}

	for i := 0; i < int(ancount); i++ {
		rr, bc, err := decodeRR(buf, idx)
		if err != nil {
			return Message{}, err
		}

		idx += bc

		message.Answers = append(message.Answers, rr)
	}

	for i := 0; i < int(nscount); i++ {
		rr, bc, err := decodeRR(buf, idx)
		if err != nil {
			return Message{}, err
		}

		idx += bc

		message.Authorities = append(message.Authorities, rr)
	}

	for i := 0; i < int(arcount); i++ {
		rr, bc, err := decodeRR(buf, idx)
		if err != nil {
			return Message{}, err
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

		switch {
		case length&0xC0 == 0xC0 && pos < len(buf):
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
		case length&0xC0 != 0:
			return nil, 0, fmt.Errorf("%w (length octet)", ErrLabel)
		case length == 0:
			return checkNameLength(name, pos-off)
		case pos+length <= len(buf):
			name = append(name, string(buf[pos:pos+length]))
			pos += length
		default:
			return nil, 0, fmt.Errorf("%w (length exceeds message)", ErrName)
		}
	}

	return nil, 0, ErrName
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
		return ResourceRecord{}, 0, err
	}

	rr.Name = name

	if len(buf) < off+bc+10 {
		return ResourceRecord{}, 0, fmt.Errorf("%w (ends at %d without header at %d)", ErrResource, len(buf), off+bc+10)
	}

	rr.Type = binary.BigEndian.Uint16(buf[off+bc : off+bc+2])
	rr.Class = binary.BigEndian.Uint16(buf[off+bc+2 : off+bc+4])
	rr.TTL = binary.BigEndian.Uint32(buf[off+bc+4 : off+bc+8])

	length := int(binary.BigEndian.Uint16(buf[off+bc+8 : off+bc+10]))
	bc += 10

	if len(buf) < off+bc+length {
		return ResourceRecord{}, 0, fmt.Errorf("%w (ends without data)", ErrResource)
	}

	if err := decodeRData(&rr, buf[:off+bc+length], off+bc, length); err != nil {
		return ResourceRecord{}, 0, err
	}

	return rr, bc + length, nil
}

func decodeRData(rr *ResourceRecord, buf []byte, off int, length int) error {
	if rr.Class != ClassIN {
		rr.Data = &Unknown{Bytes: bytes.Clone(buf[off : off+length])}
		return nil
	}

	switch rr.Type {
	case TypeA:
		if length != 4 {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		a := A{}
		copy(a.Addr[:], buf[off:off+4])
		rr.Data = &a

	case TypeCNAME: // 1035 3.3.1
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		rr.Data = &CNAME{Target: name}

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

	case TypeNS: // 1035 3.3.11
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		rr.Data = &NS{Target: name}

	case TypePTR: // 1035 3.3.12
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		rr.Data = &PTR{Target: name}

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

	case TypeTXT: // 1035 3.3.14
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

	case TypeAAAA: // RFC 3596 2.2
		if length != 16 {
			return fmt.Errorf("%w (RDATA length)", ErrData)
		}

		a := AAAA{}
		copy(a.Addr[:], buf[off:off+16])
		rr.Data = &a

	default:
		rr.Data = &Unknown{Bytes: bytes.Clone(buf[off : off+length])}
	}

	return nil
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
	return appendName(nil, c.Target)
}

func (c *NS) encode() ([]byte, error) {
	return appendName(nil, c.Target)
}

func (c *PTR) encode() ([]byte, error) {
	return appendName(nil, c.Target)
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
	buf := binary.BigEndian.AppendUint16(nil, m.Preference)
	return appendName(buf, m.Exchange)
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
