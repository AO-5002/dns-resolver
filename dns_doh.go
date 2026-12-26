package main

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"net/http"
)

const cloudflareDoH = "https://cloudflare-dns.com/dns-query"

func sendQueryDoH(url, domainName string, recordType RecordType) (DNSPacket, error) {
	query, err := buildQuery(uint16(rand.Intn(65536)), domainName, recordType)
	if err != nil {
		return DNSPacket{}, fmt.Errorf("building query: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(query))
	if err != nil {
		return DNSPacket{}, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return DNSPacket{}, fmt.Errorf("sending DoH request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return DNSPacket{}, fmt.Errorf("DoH server returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return DNSPacket{}, fmt.Errorf("reading DoH response: %w", err)
	}

	return parseDNSPacket(body), nil
}
