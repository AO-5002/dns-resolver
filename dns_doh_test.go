package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSendQueryDoH(t *testing.T) {
	// Mirror the wire format from TestSendQuery: query header echoed back with
	// QR=1 RA=1 and one A record answer pointing to 1.2.3.4.
	query, err := buildQuery(1, "google.com", A)
	if err != nil {
		t.Fatal(err)
	}

	resp := make([]byte, len(query))
	copy(resp, query)
	resp[2], resp[3] = 0x81, 0x80 // QR=1, RD=1, RA=1
	resp[7] = 1                    // numAnswers = 1
	resp = append(resp, "\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x01\x02\x03\x04"...)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("got method %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("got Content-Type %q, want application/dns-message", ct)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(resp)
	}))
	defer server.Close()

	packet, err := sendQueryDoH(server.URL, "google.com", A)
	if err != nil {
		t.Fatal(err)
	}

	if len(packet.answers) != 1 {
		t.Fatalf("got %d answers, want 1", len(packet.answers))
	}

	if got := net.IP(packet.answers[0].data).String(); got != "1.2.3.4" {
		t.Errorf("got IP %s, want 1.2.3.4", got)
	}
}

func TestSendQueryDoH_NonOKStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	_, err := sendQueryDoH(server.URL, "google.com", A)
	if err == nil {
		t.Fatal("expected error for non-200 status, got nil")
	}
}
