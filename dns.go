package main

const rootServer string = "198.41.0.4:53"
const recursionDesired uint16 = 0x0100

type DNSHeader struct {
	id             uint16
	flags          uint16
	numQuestions   uint16
	numAnswers     uint16
	numAuthorities uint16
	numAdditional  uint16
}

type DNSQuestion struct {
	name         []byte
	questionType RecordType
	classType    ClassType
}

type DNSRecord struct {
	name         []byte
	questionType RecordType
	classType    ClassType
	ttl          uint32
	data         []byte
}

type DNSPacket struct {
	header      DNSHeader
	questions   []DNSQuestion
	answers     []DNSRecord
	authorities []DNSRecord
	additionals []DNSRecord
}

type RecordType uint16

const (
	A     RecordType = 1
	NS    RecordType = 2
	CNAME RecordType = 5
	MX    RecordType = 15
	TXT   RecordType = 16
	AAAA  RecordType = 28
)

type ClassType uint16

const (
	IN ClassType = 1
)
