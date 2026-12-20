package main

import (
	"errors"
	"fmt"
	"log"
	"net"
)

// Helper methods
func getNameserver(resp DNSPacket) (string, error) {
	for _, r := range resp.authorities {
		if r.questionType == NS { // NS, not A
			return string(r.data), nil // a name, not an IP
		}
	}
	return "", errors.New("no nameserver found")
}

func getNameserverIP(resp DNSPacket) (net.IP, error) {
	for _, r := range resp.additionals { // additionals, not authorities
		if r.questionType == A {
			return r.data, nil
		}
	}
	return nil, errors.New("no nameserver IP found")
}

func outputQueryState(resp DNSPacket) {

	// Map domain-name to IP
	ips := make(map[string]net.IP)
	for _, a := range resp.additionals {
		if a.questionType == A {
			ips[string(a.name)] = net.IP(a.data)
		}
	}

	for _, a := range resp.authorities {
		fmt.Printf("%s -> %s (%s)\n", a.name, a.data, ips[string(a.data)])
	}
}

// Main method
func resolve(domainName string, recordType RecordType) (net.IP, error) {
	var nameServer = rootServer
	for range 20 {

		// Query nameserver for domainName
		resp, err := sendQuery(nameServer, domainName, recordType)
		if err != nil {
			log.Println(err)
			return nil, err
		}

		// Output query
		outputQueryState(resp)

		// Check if there's answers & if they are a record type of 'A'
		if len(resp.answers) > 0 {
			for _, r := range resp.answers {
				if r.questionType == A {
					return r.data, nil
				}
			}
		} else if nsIP, err := getNameserverIP(resp); err == nil {
			nameServer = nsIP.String() + ":53"
		} else if nsDomain, err := getNameserver(resp); err == nil {
			ip, err := resolve(nsDomain, A)
			if err != nil {
				return nil, err
			}

			nameServer = ip.String() + ":53"
		} else {
			return nil, errors.New("cannot find IP address")
		}
	}

	return nil, errors.New("too many steps")
}
