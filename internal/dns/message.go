package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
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
}

var ErrLabelLength = errors.New("dns: invalid label")
var ErrNameLength = errors.New("dns: name too long")
var ErrDataLength = errors.New("dns: data too long")
var ErrMessageLength = errors.New("dns: message too long")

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
	message := Message{}

	message.ID = binary.BigEndian.Uint16(buf[0:2])
	// flags := binary.BigEndian.Uint16(buf[2:4])

	qdcount := binary.BigEndian.Uint16(buf[4:6])
	ancount := binary.BigEndian.Uint16(buf[6:8])
	nscount := binary.BigEndian.Uint16(buf[8:10])
	arcount := binary.BigEndian.Uint16(buf[10:12])

	idx := 12

	for i := 0; i < int(qdcount); i++ {
		q := Question{}

		name, bc, _ := decodeName(buf, idx)
		q.Name = name
		idx += bc

		q.Type = binary.BigEndian.Uint16(buf[idx : idx+2])
		q.Class = binary.BigEndian.Uint16(buf[idx+2 : idx+4])
		idx += 4

		message.Questions = append(message.Questions, q)
	}

	for i := 0; i < int(ancount); i++ {
		rr, bc, _ := decodeRR(buf, idx)
		idx += bc

		message.Answers = append(message.Answers, rr)
	}

	for i := 0; i < int(nscount); i++ {
		rr, bc, _ := decodeRR(buf, idx)
		idx += bc

		message.Authorities = append(message.Authorities, rr)
	}

	for i := 0; i < int(arcount); i++ {
		rr, bc, _ := decodeRR(buf, idx)
		idx += bc

		message.Additional = append(message.Additional, rr)
	}

	return message, nil
}

func decodeName(buf []byte, off int) ([]string, int, error) {
	return nil, 0, nil
}

func decodeRR(buf []byte, off int) (ResourceRecord, int, error) {
	return ResourceRecord{}, 0, nil
}

func (message *Message) Validate() error {
	for _, q := range message.Questions {
		if err := validateName(q.Name); err != nil {
			return err
		}
	}

	if len(message.Questions) >= 64*1024 {
		return fmt.Errorf("%w: (questions section)", ErrMessageLength)
	}

	if len(message.Answers) >= 64*1024 {
		return fmt.Errorf("%w: (answers section)", ErrMessageLength)
	}

	if len(message.Authorities) >= 64*1024 {
		return fmt.Errorf("%w: (authorities section)", ErrMessageLength)
	}

	if len(message.Additional) >= 64*1024 {
		return fmt.Errorf("%w: (additional section)", ErrMessageLength)
	}

	for _, rr := range message.Answers {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if len(rr.Data) >= 64*1024 {
			return fmt.Errorf("%w (answer section)", ErrDataLength)
		}
	}

	for _, rr := range message.Authorities {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if len(rr.Data) >= 64*1024 {
			return fmt.Errorf("%w (authority section)", ErrDataLength)
		}
	}

	for _, rr := range message.Additional {
		if err := validateName(rr.Name); err != nil {
			return err
		}

		if len(rr.Data) >= 64*1024 {
			return fmt.Errorf("%w (additional section)", ErrDataLength)
		}
	}

	return nil
}

func validateName(name []string) error {
	for _, l := range name {
		if len(l) == 0 || len(l) > 63 {
			return fmt.Errorf("%w: %q", ErrLabelLength, l)
		}
	}

	// labels + 1 byte length octet + root byte
	if 2+len(strings.Join(name, ".")) > 255 {
		return fmt.Errorf("%w: %q", ErrNameLength, name)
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
