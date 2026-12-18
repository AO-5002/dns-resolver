package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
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
		id:           uint16(id),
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

func main() {

	// Create our query

	query, err := buildQuery(uint16(rand.Intn(6586)), "google.com", A)
	if err != nil {
		fmt.Println("Error building query:", err)
	}

	// Create UDP connection
	conn, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		fmt.Println(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Test our query

	if _, err := conn.Write(query); err != nil {
		log.Fatal(err)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%x\n", buf[:n])
}
