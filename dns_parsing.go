package main

import (
	"encoding/binary"
	"strings"
)

func parseDNSHeader(data []byte) DNSHeader {
	// Fixed header size of 12-bytes
	return DNSHeader{
		id:             binary.BigEndian.Uint16(data[0:2]),
		flags:          binary.BigEndian.Uint16(data[2:4]),
		numQuestions:   binary.BigEndian.Uint16(data[4:6]),
		numAnswers:     binary.BigEndian.Uint16(data[6:8]),
		numAuthorities: binary.BigEndian.Uint16(data[8:10]),
		numAdditional:  binary.BigEndian.Uint16(data[10:12]),
	}
}

func parseDNSDomain(data []byte, offset int) (string, int) {

	// Unknown amount of labels to our domain therefore we need to loop

	var list []string
	limiter := int(data[offset])

	for {
		if limiter == 0 {
			break
		} else {
			list = append(list, string(data[offset+1:limiter+1+offset]))
			offset += limiter + 1
			limiter = int(data[offset])
		}
	}

	return strings.Join(list, "."), offset + 1
}

func parseDNSQuestion(data []byte, offset int) (DNSQuestion, int) {
	domainName, newOffset := parseDNSDomain(data, offset)
	return DNSQuestion{
		name:         []byte(domainName),
		questionType: RecordType(binary.BigEndian.Uint16(data[newOffset : newOffset+2])),
		classType:    ClassType(binary.BigEndian.Uint16(data[newOffset+2 : newOffset+4])),
	}, newOffset + 4
}

func parseDNSRecord(data []byte, offset int) (DNSRecord, int) {
	domainName, newOffset := parseDNSDomain(data, offset)
	length := int(binary.BigEndian.Uint16(data[newOffset+8 : newOffset+10]))

	return DNSRecord{
		name:         []byte(domainName),
		questionType: RecordType(binary.BigEndian.Uint16(data[newOffset : newOffset+2])),
		classType:    ClassType(binary.BigEndian.Uint16(data[newOffset+2 : newOffset+4])),
		ttl:          binary.BigEndian.Uint32(data[newOffset+4 : newOffset+8]),
		data:         data[newOffset+10 : newOffset+length+10],
	}, newOffset + length + 10
}
