package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"time"
)

type CacheEntry struct {
	ip         net.IP
	expiryTime time.Time
}

// Cache related methods
var cache = make(map[string]CacheEntry)

func createKey(domainName string, recordType RecordType) string {
	return fmt.Sprintf("%s/%s", domainName, strconv.Itoa(int(recordType)))
}

func checkCache(domainName string, recordType RecordType) (net.IP, error) {

	// Errors for debugging purposes
	s := createKey(domainName, recordType)
	_, ok := cache[s]

	if ok {

		// Check that it's not expired
		if time.Now().After(cache[s].expiryTime) {
			delete(cache, s)
			return nil, errors.New("cache expired")
		}

		return cache[s].ip, nil
	}

	return nil, errors.New("no cache")
}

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
			ips[string(a.name)] = a.data
		}
	}

	for _, a := range resp.authorities {
		fmt.Printf("%s -> %s", a.name, a.data)

		if ip := ips[string(a.data)]; len(ip) > 0 {
			fmt.Printf(" (%s)\n", ip)
		} else {
			fmt.Printf("\n")
		}
	}
}

// Main method
func resolve(domainName string, recordType RecordType, outputFlag int, depth int) (net.IP, error) {

	if depth > 10 {
		return nil, errors.New("CNAME chain too deep")
	}

	// Check cache before querying
	ip, _ := checkCache(domainName, recordType)
	if ip != nil {
		fmt.Printf("CACHE HIT\n")
		return ip, nil
	}

	var nameServer = rootServer
	for range 20 {

		// Query nameserver for domainName
		resp, err := sendQuery(nameServer, domainName, recordType)
		if err != nil {
			log.Println(err)
			return nil, err
		}

		// Output query
		if outputFlag > 0 {
			outputQueryState(resp)
		}

		// Check if there's answers & if they are a record type of 'A'
		if len(resp.answers) > 0 {
			for _, r := range resp.answers {
				if r.questionType == CNAME {
					ip, err := resolve(string(r.data), A, outputFlag, depth+1)
					if err != nil {
						return nil, err
					}

					return ip, nil
				} else if r.questionType == A {

					// Create an entry in the cache
					currentTime := time.Now()
					v := CacheEntry{
						ip:         r.data,
						expiryTime: currentTime.Add(time.Duration(r.ttl) * time.Second),
					}

					cache[createKey(domainName, recordType)] = v

					return r.data, nil
				}
			}
		} else if nsIP, err := getNameserverIP(resp); err == nil {
			nameServer = nsIP.String() + ":53"
		} else if nsDomain, err := getNameserver(resp); err == nil {
			ip, err := resolve(nsDomain, A, outputFlag, depth+1)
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
