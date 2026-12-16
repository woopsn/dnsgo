# dnsgo

A small self-contained DNS client written in Go.

 - A
 - AAAA
 - NS
 - CNAME
 - SOA
 - PTR
 - MX
 - TXT

## Build

Needs Go 1.25 or later

```sh
go build -o dnsgo ./cmd/dnsgo    # binary in the current directory
go install ./cmd/dnsgo           # or into $(go env GOPATH)/bin
go test ./...                    # run the tests
```

Usage:

```
dnsgo [-server host:port] [-type TYPE] name
```

 - `-type` is one of the types above (default `A`)
 - `-server` needs the port (default `1.1.1.1:53`)

```sh
dnsgo www.github.com                          # A, following the CNAME
dnsgo -type MX gmail.com                      # mail servers and their preferences
dnsgo -type TXT _dmarc.gmail.com              # a DMARC policy
dnsgo -type NS .                              # the root name servers
dnsgo -type PTR 1.1.1.1.in-addr.arpa          # reverse lookup of 1.1.1.1
dnsgo -type SOA -server 8.8.8.8:53 github.com # ask a different resolver
```
