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
	"net"
	"os"
	"strings"

	"dnsgo/internal/dns"
)

func main() {
	server := flag.String("server", "1.1.1.1:53", "name server address (host:port)")
	qtypeName := flag.String("type", "A", "query type (A, NS, CNAME, MX, TXT, ...)")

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

	var qtype uint16

	switch *qtypeName {
	case "A":
		qtype = 1
	// case "NS":
	// 	qtype = 2
	// case "CNAME":
	// 	qtype = 5
	// case "SOA":
	// 	qtype = 6
	// case "PTR":
	// 	qtype = 12
	// case "MX":
	// 	qtype = 15
	// case "TXT":
	// 	qtype = 16
	default:
		log.Fatalf("QTYPE '%s' is unrecognized or not yet implemented", *qtypeName)
	}

	q := dns.Question{
		Name:  strings.Split(strings.TrimSuffix(name, "."), "."),
		Type:  qtype,
		Class: 1,
	}

	response, err := dns.Query(context.Background(), *server, q)
	if err != nil {
		log.Fatalf("fatal error: %v", err)
	}

	for _, a := range response.Answers {
		if a.Class == 1 && a.Type == 1 {
			fmt.Printf("%s\n", net.IP(a.Data).String())
		}
	}

	os.Exit(0)
}
