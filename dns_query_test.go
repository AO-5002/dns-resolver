package main

import (
	"bytes"
	"net"
	"testing"
)

// DNS Querying Methods
func TestEncodeDNSName(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		output []byte
	}{
		{
			name:   "Google",
			input:  "google.com",
			output: []byte("\x06google\x03com\x00"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ans, err := encodeDNSName(test.input)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(ans, test.output) {
				t.Errorf("got %q, want %q", ans, test.output)
			}
		})
	}
}

func TestConvertDNSQuestionToBytes(t *testing.T) {
	tests := []struct {
		name   string
		input  DNSQuestion
		output []byte
	}{
		{
			name: "Google",
			input: DNSQuestion{
				name:         []byte("\x06google\x03com\x00"),
				questionType: A,
				classType:    IN,
			},
			output: []byte("\x06google\x03com\x00\x00\x01\x00\x01"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ans := convertDNSQuestionToBytes(test.input)
			if !bytes.Equal(ans, test.output) {
				t.Errorf("got %q, want %q", ans, test.output)
			}
		})
	}
}

func TestConvertDNSHeaderToBytes(t *testing.T) {
	tests := []struct {
		name   string
		input  DNSHeader
		output []byte
	}{
		{
			name: "Only first three fields populated",
			input: DNSHeader{
				id:           1,
				flags:        1,
				numQuestions: 1,
			},
			output: []byte("\x00\x01\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ans := convertDNSHeaderToBytes(test.input)
			if !bytes.Equal(ans, test.output) {
				t.Errorf("got %q, want %q", ans, test.output)
			}
		})
	}
}

func TestBuildQuery(t *testing.T) {
	tests := []struct {
		name       string
		id         uint16
		domainName string
		recordType RecordType
		output     []byte
	}{
		{
			name:       "Build Query for Google",
			id:         1,
			domainName: "google.com",
			recordType: A,
			output:     []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ans, err := buildQuery(test.id, test.domainName, test.recordType)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(ans, test.output) {
				t.Errorf("got %q, want %q", ans, test.output)
			}
		})
	}
}

func TestSendQuery(t *testing.T) {

	// Setup fake udp-server on our local machine
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	// Run a goroutine that
	go func() {
		buf := make([]byte, 1024)
		n, addr, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}

		resp := buf[:n]
		resp[2], resp[3] = 0x81, 0x80
		resp[7] = 1
		resp = append(resp, "\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x01\x02\x03\x04"...)
		server.WriteTo(resp, addr)
	}()

	packet, err := sendQuery(server.LocalAddr().String(), "google.com", A)
	if err != nil {
		t.Fatal(err)
	}

	if len(packet.answers) != 1 {
		t.Fatalf("got %d, want %d", len(packet.answers), 1)
	}

	if got := net.IP(packet.answers[0].data).String(); got != "1.2.3.4" {
		t.Errorf("got %s, want 1.2.3.4", got)
	}
}
