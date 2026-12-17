// Command dnsgo is a small DNS client.
//
// Usage:
//
//	dnsgo [-server addr] [-type A] name
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/woopsn/dnsgo/internal/dns"
)

func main() {
	server := flag.String("server", "1.1.1.1:53", "name server address (host:port)")
	qtype := flag.String("type", "A", "query type (A, NS, CNAME, MX, TXT, ...)")

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: dnsgo [flags] name\n")
		flag.PrintDefaults()
	}

	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	name, err := dns.ParseName(flag.Arg(0))
	if err != nil {
		log.Fatalf("fatal error: %v", err)
	}

	qtypes := dns.TypeSupport()
	qtypeV, supported := qtypes[*qtype]

	if !supported {
		log.Fatalf("QTYPE %s is unrecognized or not implemented yet", *qtype)
	}

	q := dns.Question{
		Name:  name,
		Type:  qtypeV,
		Class: 1, // restrict queries to IN
	}

	response, err := dns.Query(context.Background(), *server, q)
	if err != nil {
		log.Fatalf("fatal error: %v", err)
	}

	err = response.Present(os.Stdout)
	if err != nil {
		log.Fatalf("fatal error: %v", err)
	}

	os.Exit(0)
}
