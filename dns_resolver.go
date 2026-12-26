package main

import (
	"errors"
	"fmt"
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

	resp, err := sendQueryDoH(cloudflareDoH, domainName, recordType)
	if err != nil {
		return nil, err
	}

	for _, r := range resp.answers {
		if r.questionType == CNAME {
			return resolve(string(r.data), A, outputFlag, depth+1)
		} else if r.questionType == A {
			cache[createKey(domainName, recordType)] = CacheEntry{
				ip:         r.data,
				expiryTime: time.Now().Add(time.Duration(r.ttl) * time.Second),
			}
			return r.data, nil
		}
	}

	return nil, errors.New("cannot find IP address")
}
