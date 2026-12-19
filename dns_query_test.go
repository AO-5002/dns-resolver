package main

import (
	"bytes"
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
