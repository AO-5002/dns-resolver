package main

import (
	"fmt"
	"log"
	"math/rand"
	"net"
	"time"
)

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
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		fmt.Println(err)
	}

	// Test our query

	if _, err := conn.Write(query); err != nil {
		log.Fatal(err)
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatal(err)
	}

	packet := parseDNSPacket(buf[:n])
	for _, r := range packet.answers {
		fmt.Println(string(r.name), net.IP(r.data))
	}

	fmt.Printf("%v+", packet)
}
