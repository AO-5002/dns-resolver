package main

import (
	"fmt"
)

func main() {

	// Param args for Resolve
	domainName := "google.com"
	recordType := A

	// Resolver
	resp, err := resolve(domainName, recordType)
	if err != nil {
		fmt.Println(err)
	}

	fmt.Printf("The IP for %s is: %s", domainName, resp)
}
