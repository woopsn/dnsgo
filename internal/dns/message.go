package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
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
	Name  []string
	Type  uint16
	Class uint16
}

type ResourceRecord struct {
	Name  []string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  RData
}

const (
	Type_A     uint16 = 1
	Type_NS    uint16 = 2
	Type_CNAME uint16 = 5
	Type_SOA   uint16 = 6
	Type_PTR   uint16 = 12
	Type_MX    uint16 = 15
	Type_TXT   uint16 = 16
)

type RData interface{ encode() []byte }
type A struct{ Addr [4]byte }
type CNAME struct{ Target []string }
type NS struct{ Target []string }
type PTR struct{ Target []string }
type SOA struct {
	MName, RName                            []string
	Serial, Refresh, Retry, Expire, Minimum uint32
}
type Unknown struct{ Bytes []byte }

var ErrMessage = errors.New("dns: invalid message")
var ErrLabel = errors.New("dns: invalid label")
var ErrName = errors.New("dns: invalid name")
var ErrData = errors.New("dns: invalid data")

func (message *Message) Encode() ([]byte, error) {
	if err := message.Validate(); err != nil {
		return nil, err
	}

	buf := make([]byte, 0, 512)

	// 1035 Section 4.1.1
	buf = binary.BigEndian.AppendUint16(buf, message.ID)

	flags := uint16(0)

	if message.Response {
		flags = uint16(1 << 15)
	}

	flags = flags | uint16((message.OpCode&0x0F)<<11)

	if message.Authoritative {
		flags = flags | (1 << 10)
	}

	if message.Truncated {
		flags = flags | (1 << 9)
	}

	if message.RecursionDesired {
		flags = flags | (1 << 8)
	}

	if message.RecursionAvailable {
		flags = flags | (1 << 7)
	}

	// 3 empty bits for Z

	flags = flags | uint16(message.ResponseCode&0x0F)
	buf = binary.BigEndian.AppendUint16(buf, flags)

	buf = binary.BigEndian.AppendUint16(buf, uint16(len(message.Questions)))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(message.Answers)))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(message.Authorities)))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(message.Additional)))

	// 1035 Section 4.1.2
	for _, q := range message.Questions {
		buf = appendName(buf, q.Name)
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Class))
	}

	buf = appendRRs(buf, message.Answers)
	buf = appendRRs(buf, message.Authorities)
	buf = appendRRs(buf, message.Additional)

	return buf, nil
}

func Decode(buf []byte) (Message, error) {
	message := Message{}

	if 12 > len(buf) {
		return message, fmt.Errorf("%w: too short", ErrMessage)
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
			return message, fmt.Errorf("%w: too short", ErrMessage)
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

func decodeName(buf []byte, off int) ([]string, int, error) {
	if off >= len(buf) {
		return nil, 0, fmt.Errorf("%w: too short", ErrMessage)
	}

	var name []string

	pos := off

	for pos < len(buf) {
		length := int(buf[pos])
		pos += 1

		if length&0xC0 == 0xC0 && pos < len(buf) {
			offset := int(binary.BigEndian.Uint16(buf[pos-1:pos+1]) ^ 0xC000)
			pos += 1

			if offset >= off {
				return nil, 0, fmt.Errorf("%w: invalid pointer", ErrLabel)
			}

			ref, _, err := decodeName(buf, offset)
			if err != nil {
				return nil, 0, err
			}

			name = slices.Concat(name, ref)
			return checkNameLength(name, pos-off)
		} else if length&0xC0 != 0 {
			return nil, 0, fmt.Errorf("%w: invalid length octet", ErrLabel)
		} else if length == 0 {
			return checkNameLength(name, pos-off)
		} else if pos+length <= len(buf) {
			name = append(name, string(buf[pos:pos+length]))
			pos += length
		} else {
			return nil, 0, fmt.Errorf("%w: length exceeds message", ErrName)
		}
	}

	return nil, 0, fmt.Errorf("%w", ErrName)
}

func checkNameLength(name []string, off int) ([]string, int, error) {
	length := 1
	for _, l := range name {
		length += 1 + len(l)
	}

	if length > 255 {
		return nil, 0, fmt.Errorf("%w: too long", ErrName)
	}

	return name, off, nil
}

func decodeRR(buf []byte, off int) (ResourceRecord, int, error) {
	rr := ResourceRecord{}
	name, bc, _ := decodeName(buf, off)
	rr.Name = name

	if off+bc+10 > len(buf) {
		return rr, 0, fmt.Errorf("%w: too short", ErrMessage)
	}

	rr.Type = binary.BigEndian.Uint16(buf[off+bc : off+bc+2])
	rr.Class = binary.BigEndian.Uint16(buf[off+bc+2 : off+bc+4])
	rr.TTL = binary.BigEndian.Uint32(buf[off+bc+4 : off+bc+8])

	length := int(binary.BigEndian.Uint16(buf[off+bc+8 : off+bc+10]))
	bc += 10

	if off+bc+length > len(buf) {
		return rr, 0, fmt.Errorf("%w: too short", ErrMessage)
	}

	err := decodeRData(&rr, buf[:off+bc+length], off+bc, length)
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
	case Type_A:
		if length != 4 {
			return fmt.Errorf("%w: invalid RDATA length", ErrData)
		}

		a := A{}
		a.Addr[0] = buf[off]
		a.Addr[1] = buf[off+1]
		a.Addr[2] = buf[off+2]
		a.Addr[3] = buf[off+3]
		rr.Data = &a

		return nil

	case Type_CNAME: // 1035 3.3.1
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w: invalid RDATA length", ErrData)
		}

		rr.Data = &CNAME{Target: name}

		return nil

	case Type_NS: // 1035 3.3.11
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w: invalid RDATA length", ErrData)
		}

		rr.Data = &NS{Target: name}

		return nil

	case Type_PTR: // 1035 3.3.12
		name, l, err := decodeName(buf, off)
		if err != nil {
			return err
		}

		if length != l {
			return fmt.Errorf("%w: invalid RDATA length", ErrData)
		}

		rr.Data = &PTR{Target: name}

		return nil

	case Type_SOA: // 1035 3.3.13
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
			return fmt.Errorf("%w: invalid RDATA length", ErrData)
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

	default:
		rr.Data = &Unknown{Bytes: bytes.Clone(buf[off : off+length])}

		return nil
	}
}

func (message *Message) Validate() error {
	if len(message.Questions) >= 64*1024 {
		return fmt.Errorf("%w: too many questions", ErrMessage)
	}

	if len(message.Answers) >= 64*1024 {
		return fmt.Errorf("%w: too many answers", ErrMessage)
	}

	if len(message.Authorities) >= 64*1024 {
		return fmt.Errorf("%w: too many authorities", ErrMessage)
	}

	if len(message.Additional) >= 64*1024 {
		return fmt.Errorf("%w: too many additional records", ErrMessage)
	}

	for _, q := range message.Questions {
		if err := validateName(q.Name); err != nil {
			return err
		}
	}

	for _, rr := range message.Answers {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if err := validateRR(rr); err != nil {
			return err
		}
	}

	for _, rr := range message.Authorities {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if err := validateRR(rr); err != nil {
			return err
		}
	}

	for _, rr := range message.Additional {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if err := validateRR(rr); err != nil {
			return err
		}
	}

	return nil
}

func validateName(name []string) error {
	for _, l := range name {
		if len(l) == 0 || len(l) > 63 {
			return fmt.Errorf("%w: length %q", ErrLabel, l)
		}
	}

	// labels + 1 byte length octet + root byte
	if 2+len(strings.Join(name, ".")) > 255 {
		return fmt.Errorf("%w: length %q", ErrName, name)
	}

	return nil
}

func validateRR(rr ResourceRecord) error {
	if rr.Data == nil {
		return nil
	}

	rdataBuf := rr.Data.encode()
	if len(rdataBuf) > 64*1024 {
		return fmt.Errorf("%w: too long", ErrData)
	}

	switch rdata := rr.Data.(type) {
	case *A:
		// A [4]byte is always valid
		return nil

	case *CNAME:
		return validateName(rdata.Target)

	case *NS:
		return validateName(rdata.Target)

	case *PTR:
		return validateName(rdata.Target)

	case *SOA:
		if err := validateName(rdata.MName); err != nil {
			return err
		}

		if err := validateName(rdata.RName); err != nil {
			return err
		}

	case *Unknown:
		// Unknown data is always valid
		return nil
	}

	return nil
}

func appendName(buf []byte, name []string) []byte {
	for _, l := range name {
		buf = append(buf, uint8(len(l)))
		buf = append(buf, l...)
	}

	buf = append(buf, 0) // zero-length root label

	return buf
}

// 1035 Section 4.1.3
func appendRRs(buf []byte, rrs []ResourceRecord) []byte {
	for _, rr := range rrs {
		buf = appendName(buf, rr.Name)
		buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Class))
		buf = binary.BigEndian.AppendUint32(buf, uint32(rr.TTL))
		if rr.Data == nil {
			buf = binary.BigEndian.AppendUint16(buf, 0)
		} else {
			rdata := rr.Data.encode()
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
			buf = append(buf, rdata...)
		}
	}

	return buf
}

func (a *A) encode() []byte {
	return a.Addr[:]
}

func (c *CNAME) encode() []byte {
	var buf []byte

	for _, l := range c.Target {
		buf = append(buf, byte(len(l)))
		buf = append(buf, l[:]...)
	}
	buf = append(buf, 0)

	return buf
}

func (c *NS) encode() []byte {
	var buf []byte

	for _, l := range c.Target {
		buf = append(buf, byte(len(l)))
		buf = append(buf, l[:]...)
	}
	buf = append(buf, 0)

	return buf
}

func (c *PTR) encode() []byte {
	var buf []byte

	for _, l := range c.Target {
		buf = append(buf, byte(len(l)))
		buf = append(buf, l[:]...)
	}
	buf = append(buf, 0)

	return buf
}

func (s *SOA) encode() []byte {
	var buf []byte

	for _, l := range s.MName {
		buf = append(buf, byte(len(l)))
		buf = append(buf, l[:]...)
	}
	buf = append(buf, 0)

	for _, l := range s.RName {
		buf = append(buf, byte(len(l)))
		buf = append(buf, l[:]...)
	}
	buf = append(buf, 0)

	buf = binary.BigEndian.AppendUint32(buf, s.Serial)
	buf = binary.BigEndian.AppendUint32(buf, s.Refresh)
	buf = binary.BigEndian.AppendUint32(buf, s.Retry)
	buf = binary.BigEndian.AppendUint32(buf, s.Expire)
	buf = binary.BigEndian.AppendUint32(buf, s.Minimum)

	return buf
}

func (u *Unknown) encode() []byte {
	return u.Bytes
}
