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
	"strings"

	"dnsgo/internal/dns"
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

	name := flag.Arg(0)

	qtypes := dns.QTypeSupport()
	qtypeV, supported := qtypes[*qtype]

	if !supported {
		log.Fatalf("QTYPE %s is unrecognized or not implemented yet", *qtype)
	}

	q := dns.Question{
		Name:  strings.Split(strings.TrimSuffix(name, "."), "."),
		Type:  qtypeV,
		Class: 1, // restrict queries to IN
	}

	response, err := dns.Query(context.Background(), *server, q)
	if err != nil {
		log.Fatalf("fatal error: %v", err)
	}

	err = dns.Present(os.Stdout, response)
	if err != nil {
		log.Fatalf("fatal error: %v", err)
	}

	os.Exit(0)
}
