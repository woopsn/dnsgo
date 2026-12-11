package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"slices"
	"time"
)

// Query sends q to server ("host:port") over UDP and returns its reply.
// See RFC 1035 4.2.1 and 7.
func Query(ctx context.Context, server string, q Question) (Message, error) {
	query := Message{
		Response:         false,
		OpCode:           OpQuery,
		RecursionDesired: true,
		Questions:        []Question{q},
	}

	var id [2]byte
	rand.Read(id[:])
	query.ID = binary.BigEndian.Uint16(id[:])

	buf, err := query.Encode()
	if err != nil {
		return Message{}, err
	}

	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return Message{}, err
	}

	defer conn.Close()

	// allow context to cancel request
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	_, err = conn.Write(buf)
	if err != nil {
		if ctx.Err() != nil {
			return Message{}, ctx.Err()
		}
		return Message{}, err
	}

	response, err := waitOnResponse(ctx, conn, query, q)
	return response, err
}

func waitOnResponse(ctx context.Context, conn net.Conn, query Message, q Question) (Message, error) {
	buf := make([]byte, 512)

	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return Message{}, ctx.Err()
			}
			return Message{}, err
		}

		response, err := Decode(buf[:n])
		if err != nil {
			continue // continue waiting for valid packet
		}

		if response.Response && response.ID == query.ID {
			for _, rq := range response.Questions {
				if !slices.Equal(rq.Name, q.Name) {
					continue
				}

				if rq.Type != q.Type || rq.Class != q.Class {
					continue
				}

				return response, nil
			}
		}
	}
}
