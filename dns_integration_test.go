//go:build integration

package main

import (
	"net"
	"testing"
)

func TestLookupDomain(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	// fake DNS server: copy the query, add one answer
	go func() {
		buf := make([]byte, 1024)
		n, err := server.Read(buf)
		if err != nil {
			return
		}
		resp := buf[:n]
		resp[2], resp[3] = 0x81, 0x80 // flags: response
		resp[7] = 1                   // numAnswers = 1
		resp = append(resp, "\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x01\x02\x03\x04"...)
		server.Write(resp)
	}()

	packet, err := lookupDomain("google.com", A, client)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet.answers) != 1 {
		t.Fatalf("got %d answers, want 1", len(packet.answers))
	}
	if got := net.IP(packet.answers[0].data).String(); got != "1.2.3.4" {
		t.Errorf("got %s, want 1.2.3.4", got)
	}
}
