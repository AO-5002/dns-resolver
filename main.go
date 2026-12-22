package main

import (
	"fmt"
	"time"
)

func main() {

	// Param args for Resolve
	domainName := "google.com"
	recordType := A

	// Resolver

	for range 2 {
		initTime := time.Now()
		resp, err := resolve(domainName, recordType)
		if err != nil {
			fmt.Println(err)
		}

		finalTime := time.Since(initTime)
		fmt.Println(finalTime)
		fmt.Printf("The IP for %s is: %s\n", domainName, resp)
		time.Sleep(1 * time.Second)
	}
}
