package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"
)

func convertDNSQuestionToBytes(h DNSQuestion) []byte {
	buf := new(bytes.Buffer)
	buf.Write(h.name)
	err := binary.Write(buf, binary.BigEndian, h.questionType)
	if err != nil {
		return nil
	}

	err = binary.Write(buf, binary.BigEndian, h.classType)
	if err != nil {
		return nil
	}

	return buf.Bytes()
}

func convertDNSHeaderToBytes(h DNSHeader) []byte {
	buf := new(bytes.Buffer)
	err := binary.Write(buf, binary.BigEndian, h)
	if err != nil {
		fmt.Println("binary.Write failed:", err)
		return nil
	}
	b := buf.Bytes()
	return b
}

func encodeDNSName(domainName string) ([]byte, error) {
	var b []byte
	var s strings.Builder
	for _, c := range domainName {
		if c == '.' {
			b = append(b, byte(len(s.String())))
			b = append(b, s.String()...)
			s = strings.Builder{}
		} else {
			s.WriteRune(c)
		}
	}

	b = append(b, byte(len(s.String())))
	b = append(b, s.String()...)
	b = append(b, byte(0))
	return b, nil
}

func buildQuery(id uint16, domainName string, recordType RecordType) ([]byte, error) {

	// Encode the domain name
	name, err := encodeDNSName(domainName)
	if err != nil {
		fmt.Println("Error encoding: ", err)
		return nil, err
	}

	// Construct header
	header := DNSHeader{
		id:           id,
		flags:        recursionDesired,
		numQuestions: 1,
	}

	// Construct question
	question := DNSQuestion{
		name:         name,
		questionType: recordType,
		classType:    IN,
	}

	// Convert both & return the byte payload
	return append(convertDNSHeaderToBytes(header), convertDNSQuestionToBytes(question)...), nil
}

func sendQuery(ipAddress string, domainName string, recordType RecordType) (DNSPacket, error) {
	query, err := buildQuery(uint16(rand.Intn(65536)), domainName, recordType)
	if err != nil {
		fmt.Println("Error building the query: ", err)
		return DNSPacket{}, err
	}

	// Create UDP connection
	conn, err := net.Dial("udp", ipAddress)
	if err != nil {
		fmt.Println(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		fmt.Println(err)
	}

	// Send our query
	if _, err := conn.Write(query); err != nil {
		return DNSPacket{}, err
	}

	// Receive our data & then parse it into a packet
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return DNSPacket{}, err
	}

	return parseDNSPacket(buf[:n]), nil
}
