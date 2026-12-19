package main

import (
	"fmt"
	"log"
	"net"
	"time"
)

func main() {

	// Create UDP connection

	conn, err := net.Dial("udp", "8.8.8.8:53")
	if err != nil {
		fmt.Println(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		fmt.Println(err)
	}

	// Lookup query

	packet, err := lookupDomain("www.facebook.com", A, conn)
	if err != nil {
		log.Fatal(err)
	}

	// Print out answers

	for _, v := range packet.answers {
		fmt.Println(string(v.name), v.ttl, net.IP(v.data))
	}

	fmt.Printf("%+v", packet)
}
