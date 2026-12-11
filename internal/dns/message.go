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

type RCode uint16

const (
	RSuccess        RCode = 0
	RFormatError    RCode = 1
	RServerFailure  RCode = 2
	RNameError      RCode = 3
	RNotImplemented RCode = 4
	RRefused        RCode = 5
)

type Message struct {
	ID                 uint16
	Response           bool
	OpCode             OpCode
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	ResponseCode       RCode

	Questions   []Question
	Answers     []ResourceRecord
	Authorities []ResourceRecord
	Additional  []ResourceRecord

	Raw []byte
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
	Data  []byte

	DataOffset int
}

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
		buf = encodeName(buf, q.Name)
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Class))
	}

	buf = encodeRRs(buf, message.Answers)
	buf = encodeRRs(buf, message.Authorities)
	buf = encodeRRs(buf, message.Additional)

	return buf, nil
}

func Decode(buf []byte) (Message, error) {
	message := Message{Raw: bytes.Clone(buf)}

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
	message.ResponseCode = RCode(flags & 0x0F)

	qdcount := binary.BigEndian.Uint16(buf[4:6])
	ancount := binary.BigEndian.Uint16(buf[6:8])
	nscount := binary.BigEndian.Uint16(buf[8:10])
	arcount := binary.BigEndian.Uint16(buf[10:12])

	idx := 12

	for i := 0; i < int(qdcount); i++ {
		q := Question{}

		name, bc, err := DecodeName(buf, idx)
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

func DecodeName(buf []byte, off int) ([]string, int, error) {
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

			ref, _, err := DecodeName(buf, offset)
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
	name, bc, _ := DecodeName(buf, off)
	rr.Name = name

	if off+bc+10 > len(buf) {
		return rr, 0, fmt.Errorf("%w: too short", ErrMessage)
	}

	rr.Type = binary.BigEndian.Uint16(buf[off+bc : off+bc+2])
	rr.Class = binary.BigEndian.Uint16(buf[off+bc+2 : off+bc+4])
	rr.TTL = binary.BigEndian.Uint32(buf[off+bc+4 : off+bc+8])

	length := binary.BigEndian.Uint16(buf[off+bc+8 : off+bc+10])
	bc += 10

	if off+bc+int(length) > len(buf) {
		return rr, 0, fmt.Errorf("%w: too short", ErrMessage)
	}

	rr.Data = buf[off+bc : off+bc+int(length)]
	rr.DataOffset = off + bc
	bc += int(length)

	return rr, bc, nil
}

func (message *Message) Validate() error {
	for _, q := range message.Questions {
		if err := validateName(q.Name); err != nil {
			return err
		}
	}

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

	for _, rr := range message.Answers {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if len(rr.Data) >= 64*1024 {
			return fmt.Errorf("%w: answer data too long", ErrMessage)
		}
	}

	for _, rr := range message.Authorities {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if len(rr.Data) >= 64*1024 {
			return fmt.Errorf("%w: authority data too long", ErrMessage)
		}
	}

	for _, rr := range message.Additional {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if len(rr.Data) >= 64*1024 {
			return fmt.Errorf("%w: additional data too long", ErrMessage)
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

func encodeName(buf []byte, name []string) []byte {
	for _, l := range name {
		buf = append(buf, uint8(len(l)))
		buf = append(buf, l...)
	}

	buf = append(buf, 0) // zero-length root label

	return buf
}

// 1035 Section 4.1.3
func encodeRRs(buf []byte, rrs []ResourceRecord) []byte {
	for _, rr := range rrs {
		buf = encodeName(buf, rr.Name)
		buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Class))
		buf = binary.BigEndian.AppendUint32(buf, uint32(rr.TTL))
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(rr.Data)))
		buf = append(buf, rr.Data...)
	}

	return buf
}
