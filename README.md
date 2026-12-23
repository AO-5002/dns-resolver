# DNS Resolver

A recursive DNS resolver built from scratch in Go — no standard library resolver used. Sends raw UDP packets, parses binary DNS responses, and walks the delegation chain from root servers down to authoritative nameservers.

## How it works

Starting from a hardcoded root server (`198.41.0.4`), the resolver iteratively follows referrals:

1. Sends a DNS query over UDP to the current nameserver
2. If the response contains an **answer**, returns the IP
3. If the response contains a **nameserver IP** in the additionals, jumps to that server
4. If only a **nameserver domain** is returned, recursively resolves that name first, then continues
5. CNAME records are followed recursively up to a depth of 10

Resolved IPs are cached using the TTL from the DNS response. A second lookup for the same domain hits the cache and returns in microseconds.

## Project structure

| File | Purpose |
|------|---------|
| `dns.go` | Type definitions — `DNSHeader`, `DNSQuestion`, `DNSRecord`, `DNSPacket`, record type constants |
| `dns_query.go` | Build and send raw DNS queries over UDP |
| `dns_parsing.go` | Parse binary DNS responses including name compression (pointer offsets) |
| `dns_resolver.go` | Recursive resolution logic and TTL-based cache |
| `main.go` | Demo: resolves `github.com` twice and prints cache speedup |

## Running

```bash
go run .
```

Example output:
```
example.com -> a.iana-servers.net (199.43.135.53)
45.231ms
The IP for github.com is: 140.82.121.4
CACHE HIT
312µs
The IP for github.com is: 140.82.121.4
Cache hit was 147x faster
```

## Running tests

```bash
go test ./...
```

## Supported record types

| Type | Value | Description |
|------|-------|-------------|
| A | 1 | IPv4 address |
| NS | 2 | Nameserver |
| CNAME | 5 | Canonical name alias |
| MX | 15 | Mail exchange |
| TXT | 16 | Text record |
| AAAA | 28 | IPv6 address |
