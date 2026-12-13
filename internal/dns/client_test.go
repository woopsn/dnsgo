package dns

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"
)

// Tests for
//
//	func Query(ctx context.Context, server string, q Question) (Message, error)
//
// Query sends q to server ("host:port") over UDP and returns the server's
// reply (RFC 1035 4.2.1). Each test runs a fake name server on loopback.

var exampleA = Question{Name: []string{"example", "com"}, Type: 1, Class: 1} // A, IN

// The address in the real reply. Decoys carry other addresses, so a test
// can tell which datagram Query returned.
var goodIP = [4]byte{192, 0, 2, 1}

// handler answers one query. It sends any number of datagrams back to
// the client, in order, with send.
type handler func(t *testing.T, query Message, client net.Addr, send func([]byte) error)

// startServer runs a UDP name server on 127.0.0.1 and returns its address.
// It fails the test if a query doesn't decode or is over 512 bytes.
func startServer(t *testing.T, h handler) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("server: %v", err)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 64*1024)
		for {
			n, client, err := conn.ReadFrom(buf)
			if err != nil {
				return // closed by cleanup
			}
			if n > 512 {
				t.Errorf("server: query is %d bytes, over the 512-byte UDP limit (RFC 1035 2.3.4)", n)
			}
			query, err := Decode(buf[:n])
			if err != nil {
				t.Errorf("server: query does not decode: %v", err)
				continue
			}
			h(t, query, client, func(b []byte) error {
				_, err := conn.WriteTo(b, client)
				return err
			})
		}
	})
	t.Cleanup(func() {
		conn.Close()
		wg.Wait()
	})
	return conn.LocalAddr().String()
}

// response builds the reply to query: the same ID and question, with
// one A record answer for ip.
func response(query Message, ip [4]byte) Message {
	return Message{
		ID:                 query.ID,
		Response:           true,
		OpCode:             query.OpCode,
		RecursionDesired:   query.RecursionDesired,
		RecursionAvailable: true,
		Questions:          slices.Clone(query.Questions),
		Answers: []ResourceRecord{
			{Name: query.Questions[0].Name, Type: 1, Class: 1, TTL: 300, Data: &A{Addr: ip}},
		},
	}
}

// wire encodes m. Safe to call from the server goroutine.
func wire(t *testing.T, m Message) []byte {
	buf, err := m.Encode()
	if err != nil {
		t.Errorf("server: encoding reply: %v", err)
	}
	return buf
}

// replyWith is a handler that sends decoys (built from the query) and
// then the real reply.
func replyWith(decoys ...func(t *testing.T, query Message) []byte) handler {
	return func(t *testing.T, query Message, client net.Addr, send func([]byte) error) {
		for _, d := range decoys {
			send(d(t, query))
		}
		send(wire(t, response(query, goodIP)))
	}
}

// query calls Query, and fails the test if it hasn't returned within 3s,
// so a client stuck in Read fails quickly instead of hanging the run.
func query(t *testing.T, ctx context.Context, server string, q Question) (Message, error) {
	t.Helper()
	type result struct {
		msg Message
		err error
	}
	ch := make(chan result, 1)
	go func() {
		msg, err := Query(ctx, server, q)
		ch <- result{msg, err}
	}()
	select {
	case r := <-ch:
		return r.msg, r.err
	case <-time.After(3 * time.Second):
		t.Fatalf("Query did not return within 3s")
		return Message{}, nil
	}
}

func timeout(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), d)
	t.Cleanup(cancel)
	return ctx
}

// mustQuery calls Query with a 2s timeout and checks that it returned the
// real reply rather than a decoy.
func mustQuery(t *testing.T, server string) Message {
	t.Helper()
	msg, err := query(t, timeout(t, 2*time.Second), server, exampleA)
	if err != nil {
		t.Fatalf("Query() returned error: %v", err)
	}
	if len(msg.Answers) != 1 {
		t.Fatalf("Query() returned the wrong reply:\n%s", formatMessage(msg))
	}
	if a, ok := msg.Answers[0].Data.(*A); !ok || a.Addr != goodIP {
		t.Fatalf("Query() returned the wrong reply:\n%s", formatMessage(msg))
	}
	return msg
}

// The query on the wire: a standard query (QR=0, OPCODE=0) asking for
// recursion, with exactly the one question and nothing else.
func TestQuerySendsQuery(t *testing.T) {
	got := make(chan Message, 1)
	server := startServer(t, func(t *testing.T, q Message, c net.Addr, send func([]byte) error) {
		got <- q
		send(wire(t, response(q, goodIP)))
	})

	mustQuery(t, server)

	q := <-got
	if q.Response {
		t.Errorf("query has QR=1, want 0 (it's a query, not a response)")
	}
	if q.OpCode != OpQuery {
		t.Errorf("query OPCODE = %d, want %d (standard query)", q.OpCode, OpQuery)
	}
	if !q.RecursionDesired {
		t.Errorf("query has RD=0, want 1: a recursive resolver like 1.1.1.1 won't recurse without it")
	}
	if q.ResponseCode != RSuccess {
		t.Errorf("query RCODE = %d, want 0", q.ResponseCode)
	}
	if len(q.Questions) != 1 || !questionEqual(q.Questions[0], exampleA) {
		t.Errorf("query questions = %+v, want [%+v]", q.Questions, exampleA)
	}
	if len(q.Answers)+len(q.Authorities)+len(q.Additional) != 0 {
		t.Errorf("query has records in answer/authority/additional, want none:\n%s", formatMessage(q))
	}
}

func questionEqual(a, b Question) bool {
	return slices.Equal(a.Name, b.Name) && a.Type == b.Type && a.Class == b.Class
}

// The reply comes back whole: header flags, question and answer.
func TestQueryReturnsReply(t *testing.T) {
	sent := make(chan Message, 1)
	server := startServer(t, func(t *testing.T, q Message, c net.Addr, send func([]byte) error) {
		r := response(q, goodIP)
		r.Authoritative = true
		sent <- r
		send(wire(t, r))
	})

	got := mustQuery(t, server)
	assertMessage(t, got, <-sent)
}

// Each query gets a fresh random ID (RFC 1035 7.3; RFC 5452 explains why
// a predictable ID makes spoofing easy). Ten queries with the same ID
// means the ID isn't random.
func TestQueryRandomID(t *testing.T) {
	var mu sync.Mutex
	var ids []uint16
	server := startServer(t, func(t *testing.T, q Message, c net.Addr, send func([]byte) error) {
		mu.Lock()
		ids = append(ids, q.ID)
		mu.Unlock()
		send(wire(t, response(q, goodIP)))
	})

	for range 10 {
		mustQuery(t, server)
	}

	mu.Lock()
	defer mu.Unlock()
	slices.Sort(ids)
	if len(slices.Compact(ids)) == 1 {
		t.Errorf("10 queries all used ID 0x%04x, want random IDs", ids[0])
	}
}

// RFC 1035 7.3: a datagram that isn't the reply to our query gets thrown
// away, and Query keeps waiting for the real one. Each case sends one
// decoy and then the real reply.
func TestQueryIgnoresMismatchedReplies(t *testing.T) {
	decoy := func(change func(*Message)) func(*testing.T, Message) []byte {
		return func(t *testing.T, q Message) []byte {
			r := response(q, [4]byte{192, 0, 2, 66})
			change(&r)
			return wire(t, r)
		}
	}

	tests := []struct {
		name  string
		decoy func(*testing.T, Message) []byte
	}{
		{"wrong ID", decoy(func(r *Message) { r.ID++ })},
		{"QR=0 (a query, not a response)", decoy(func(r *Message) { r.Response = false })},
		{"no question", decoy(func(r *Message) { r.Questions = nil })},
		{"different name", decoy(func(r *Message) { r.Questions[0].Name = []string{"example", "org"} })},
		{"different type", decoy(func(r *Message) { r.Questions[0].Type = 28 })},  // AAAA
		{"different class", decoy(func(r *Message) { r.Questions[0].Class = 3 })}, // CH
		{"doesn't decode", func(*testing.T, Message) []byte { return []byte{0xde, 0xad} }},
		// One question whose name starts with 0x80, an invalid length
		// octet (RFC 1035 4.1.4). This doesn't decode whatever bytes
		// follow it, so it fails even for a client that decodes past
		// the end of the datagram.
		{"bad label", func(*testing.T, Message) []byte { return concat(header(1, 0x8180, 1, 0, 0, 0), []byte{0x80}) }},
		{"empty datagram", func(*testing.T, Message) []byte { return []byte{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startServer(t, replyWith(tt.decoy))
			mustQuery(t, server)
		})
	}
}

// Query decodes only the n bytes Read returned, not the whole buffer.
// The first decoy fills the buffer. The second is the right reply, cut
// off before its last 4 bytes (the answer's address). On its own it
// doesn't decode. Decoded with what's left of the first decoy after it,
// it becomes a complete reply with the right ID.
func TestQueryDecodesOnlyDatagram(t *testing.T) {
	bad := [4]byte{192, 0, 2, 66}
	server := startServer(t, replyWith(
		func(t *testing.T, q Message) []byte {
			r := response(q, bad)
			r.ID++
			return wire(t, r)
		},
		func(t *testing.T, q Message) []byte {
			b := wire(t, response(q, bad))
			return b[:len(b)-4]
		},
	))

	mustQuery(t, server)
}

// A well-formed reply with the right ID, sent from an address other than
// the server's, gets thrown away. Dialing the server (a connected UDP
// socket) makes the kernel drop these; reading with ReadFrom on an
// unconnected socket would accept it.
func TestQueryIgnoresOtherSources(t *testing.T) {
	spoofer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer spoofer.Close()

	server := startServer(t, func(t *testing.T, q Message, client net.Addr, send func([]byte) error) {
		if _, err := spoofer.WriteTo(wire(t, response(q, [4]byte{192, 0, 2, 66})), client); err != nil {
			t.Errorf("spoofer: %v", err)
		}
		time.Sleep(50 * time.Millisecond) // let the spoof arrive first
		send(wire(t, response(q, goodIP)))
	})

	mustQuery(t, server)
}

// NXDOMAIN (and any other RCODE) is an answer from the server, not a
// failure to get one: Query returns the message and a nil error, and the
// caller looks at ResponseCode.
func TestQueryReturnsErrorResponseCodes(t *testing.T) {
	for _, rcode := range []ResponseCode{RNameError, RServerFailure, RRefused} {
		server := startServer(t, func(t *testing.T, q Message, c net.Addr, send func([]byte) error) {
			r := response(q, [4]byte{})
			r.Answers = nil
			r.ResponseCode = rcode
			send(wire(t, r))
		})

		msg, err := query(t, timeout(t, 2*time.Second), server, exampleA)
		if err != nil {
			t.Errorf("RCODE %d: Query() returned error %v, want the message and nil", rcode, err)
			continue
		}
		if msg.ResponseCode != rcode {
			t.Errorf("RCODE %d: Query() returned RCODE %d", rcode, msg.ResponseCode)
		}
	}
}

// A reply of exactly 512 bytes, the most a UDP DNS message can be
// (RFC 1035 2.3.4), arrives whole. A smaller read buffer truncates it.
func TestQueryFull512ByteReply(t *testing.T) {
	sent := make(chan Message, 1)
	server := startServer(t, func(t *testing.T, q Message, c net.Addr, send func([]byte) error) {
		r := response(q, goodIP)
		filler := ResourceRecord{Name: q.Questions[0].Name, Type: 0xff00, Class: 1, TTL: 300, Data: &Unknown{}} // a private-use type
		r.Additional = []ResourceRecord{filler}
		base := len(wire(t, r))
		r.Additional[0].Data = &Unknown{Bytes: bytes.Repeat([]byte{'x'}, 512-base)}
		if n := len(wire(t, r)); n != 512 {
			t.Errorf("test bug: reply is %d bytes, want 512", n)
		}
		sent <- r
		send(wire(t, r))
	})

	got := mustQuery(t, server)
	assertMessage(t, got, <-sent)
}

// isTimeout reports whether err says the deadline passed. A client that
// sets the socket deadline from ctx.Deadline() gets
// os.ErrDeadlineExceeded from Read; returning ctx.Err() instead gives
// context.DeadlineExceeded. Either is fine.
func isTimeout(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)
}

// No reply at all (UDP lost it). Query gives up when ctx's deadline
// passes, not before and not much after.
func TestQueryTimeout(t *testing.T) {
	server := startServer(t, func(*testing.T, Message, net.Addr, func([]byte) error) {})

	start := time.Now()
	_, err := query(t, timeout(t, 200*time.Millisecond), server, exampleA)
	elapsed := time.Since(start)

	if !isTimeout(err) {
		t.Errorf("Query() error = %v, want a deadline error", err)
	}
	if elapsed < 150*time.Millisecond || elapsed > time.Second {
		t.Errorf("Query() returned after %v, want about 200ms", elapsed)
	}
}

// A stream of junk datagrams doesn't keep Query waiting past the deadline.
// This catches a client that sets a fresh timeout on every read instead
// of one deadline for the whole query.
func TestQueryTimeoutDuringJunk(t *testing.T) {
	server := startServer(t, func(t *testing.T, q Message, c net.Addr, send func([]byte) error) {
		junk := response(q, [4]byte{192, 0, 2, 66})
		junk.ID++
		for start := time.Now(); time.Since(start) < 2*time.Second; {
			if send(wire(t, junk)) != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	start := time.Now()
	_, err := query(t, timeout(t, 200*time.Millisecond), server, exampleA)
	elapsed := time.Since(start)

	if !isTimeout(err) {
		t.Errorf("Query() error = %v, want a deadline error", err)
	}
	if elapsed > time.Second {
		t.Errorf("Query() returned after %v, want about 200ms", elapsed)
	}
}

// Cancelling ctx stops a Query that's waiting for a reply, even with no
// deadline set. The error is context.Canceled.
//
// Hint: context.AfterFunc can run a function when ctx is done.
func TestQueryCancel(t *testing.T) {
	received := make(chan struct{})
	server := startServer(t, func(*testing.T, Message, net.Addr, func([]byte) error) {
		close(received)
	})

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		select {
		case <-received:
			time.Sleep(50 * time.Millisecond) // let Query get into Read
		case <-time.After(time.Second):
		}
		cancel()
	}()

	start := time.Now()
	_, err := query(t, ctx, server, exampleA)
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("Query() error = %v, want context.Canceled", err)
	}
	if elapsed > time.Second {
		t.Errorf("Query() returned %v after being cancelled", elapsed)
	}
}

// A ctx that's already done fails straight away.
func TestQueryAlreadyCancelled(t *testing.T) {
	server := startServer(t, replyWith())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := query(t, ctx, server, exampleA)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Query() error = %v, want context.Canceled", err)
	}
}

// A question that won't encode is an error, returned before anything is
// sent.
func TestQueryInvalidQuestion(t *testing.T) {
	server := startServer(t, func(t *testing.T, q Message, c net.Addr, send func([]byte) error) {
		t.Errorf("server received a query for an invalid question: %+v", q.Questions)
	})

	bad := Question{Name: []string{label(64), "com"}, Type: 1, Class: 1}
	_, err := query(t, timeout(t, 500*time.Millisecond), server, bad)
	if !errors.Is(err, ErrLabel) {
		t.Errorf("Query() error = %v, want ErrLabel", err)
	}
}

// An address that can't be dialled is an error, not a hang.
func TestQueryBadServer(t *testing.T) {
	_, err := query(t, timeout(t, 500*time.Millisecond), "not an address", exampleA)
	if err == nil {
		t.Errorf("Query() with server %q returned nil error", "not an address")
	}
}
