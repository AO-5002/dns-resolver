package main

import (
	"reflect"
	"testing"
)

// DNS Parsing Methods

func TestDNSHeaderParsing(t *testing.T) {
	tests := []struct {
		name   string
		input  []byte
		output DNSHeader
	}{
		{
			name:  "Return Header",
			input: []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"),
			output: DNSHeader{
				id:             1,
				flags:          256,
				numQuestions:   1,
				numAnswers:     0,
				numAdditional:  0,
				numAuthorities: 0,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ans := parseDNSHeader(test.input)
			if !reflect.DeepEqual(ans, test.output) {
				t.Errorf("got %+v, want %+v", ans, test.output)
			}
		})
	}
}

func TestParseDNSDomain(t *testing.T) {
	tests := []struct {
		name         string
		data         []byte
		offset       int
		outputDomain string
		outputOffset int
	}{
		{
			name:         "Parse google.com from the payload",
			data:         []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"),
			offset:       12,
			outputDomain: "google.com",
			outputOffset: 24,
		},
		{
			name:         "Multiple labels",
			data:         []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08labelOne\x08labelTwo\x0aLabelThree\x03com\x00\x00\x01\x00\x01"),
			offset:       12,
			outputDomain: "labelOne.labelTwo.LabelThree.com",
			outputOffset: 46,
		},
		{
			name: "Pointer to google.com",
			data: []byte("\x0c\x2f\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + // header
				"\x06google\x03com\x00\x00\x01\x00\x01" + // question
				"\xc0\x0c\x00\x01\x00\x01"), // record: pointer, type, class
			offset:       28,
			outputDomain: "google.com",
			outputOffset: 30,
		},
		{
			name: "Label then pointer",
			data: []byte("\x0c\x2f\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" +
				"\x06google\x03com\x00\x00\x01\x00\x01" +
				"\x03www\xc0\x0c\x00\x01\x00\x01"),
			offset:       28,
			outputDomain: "www.google.com",
			outputOffset: 34,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ansDomain, ansOffset := parseDNSDomain(test.data, test.offset)

			if test.outputDomain != ansDomain && test.outputOffset != ansOffset {
				t.Errorf("got %q, want %q", ansDomain, test.outputDomain)
			}
		})
	}
}

func TestParseDNSQuestion(t *testing.T) {
	tests := []struct {
		name         string
		data         []byte
		offset       int
		output       DNSQuestion
		outputOffset int
	}{
		{
			name:   "google.com A record",
			data:   []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"),
			offset: 12,
			output: DNSQuestion{
				name:         []byte("google.com"),
				questionType: A,
				classType:    IN,
			},
			outputOffset: 28,
		},
		{
			name:   "www.google.com MX record",
			data:   []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x06google\x03com\x00\x00\x0f\x00\x01"),
			offset: 12,
			output: DNSQuestion{
				name:         []byte("www.google.com"),
				questionType: MX,
				classType:    IN,
			},
			outputOffset: 32,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ans, newOffset := parseDNSQuestion(test.data, test.offset)
			if !reflect.DeepEqual(ans, test.output) {
				t.Errorf("got %+v, want %+v", ans, test.output)
			}
			if newOffset != test.outputOffset {
				t.Errorf("offset: got %d, want %d", newOffset, test.outputOffset)
			}
		})
	}
}

func TestParseDNSRecord(t *testing.T) {
	// two records back to back
	data := []byte(
		"\x06google\x03com\x00" + "\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\xb3\x16\x65" +
			"\x06google\x03com\x00" + "\x00\x01\x00\x01\x00\x01\x51\x80\x00\x04\xc0\xb3\x16\x66")

	tests := []struct {
		name         string
		offset       int
		output       DNSRecord
		outputOffset int
	}{
		{
			name:   "first record",
			offset: 0,
			output: DNSRecord{
				name:         []byte("google.com"),
				questionType: A,
				classType:    IN,
				ttl:          300,
				data:         []byte{192, 179, 22, 101},
			},
			outputOffset: 26,
		},
		{
			name:   "second record",
			offset: 26,
			output: DNSRecord{
				name:         []byte("google.com"),
				questionType: A,
				classType:    IN,
				ttl:          86400,
				data:         []byte{192, 179, 22, 102},
			},
			outputOffset: 52,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ans, newOffset := parseDNSRecord(data, test.offset)
			if !reflect.DeepEqual(ans, test.output) {
				t.Errorf("got %+v, want %+v", ans, test.output)
			}
			if newOffset != test.outputOffset {
				t.Errorf("offset: got %d, want %d", newOffset, test.outputOffset)
			}
		})
	}
}
